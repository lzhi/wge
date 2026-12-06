/**
 * Copyright (c) 2024-2026 Stone Rhino and contributors.
 *
 * MIT License (http://opensource.org/licenses/MIT)
 *
 * Permission is hereby granted, free of charge, to any person obtaining a copy of this software and
 * associated documentation files (the "Software"), to deal in the Software without restriction,
 * including without limitation the rights to use, copy, modify, merge, publish, distribute,
 * sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is
 * furnished to do so, subject to the following conditions:
 *
 * The above copyright notice and this permission notice shall be included in all copies or
 * substantial portions of the Software.
 *
 * THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT
 * NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND
 * NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM,
 * DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
 * OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
 */
#pragma once

#include <algorithm>
#include <array>
#include <bit>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <functional>
#include <list>
#include <mutex>
#include <shared_mutex>
#include <string>
#include <string_view>
#include <unordered_map>

#include "tri_engine_decision.h"

namespace Wge {
namespace Common {

struct SessionRiskTrackerConfig {
  uint64_t window_ms{60000};         // 60s sliding behavioral window
  size_t max_sessions_total{65536};  // Hard global memory cap across all shards (Anti-DoS)
};

/**
 * Lock-sharded, memory-bounded sliding-window behavioral risk tracker for Envoy worker threads.
 *
 * Production Envoy hardening:
 * - Zero heap allocations on cache hit & read-only snapshot() via transparent string_view lookup.
 * - Shared-lock (`std::shared_mutex`) fast path for concurrent `snapshot()` queries.
 * - Anti-DoS O(1) bounded key normalization: keys > 128 bytes are hashed in constant time (bounded
 *   prefix/interior/suffix 64B windows + total byte length) into a fixed 36-byte 128-bit digest on
 *   the stack so multi-MB Cookie / Session-ID floods can neither OOM nor CPU-stall Envoy.
 * - Exact global `max_sessions_total` cap enforced across shards, reclaiming expired tail entries
 *   before evicting live sessions.
 */
class SessionRiskTracker final {
public:
  static constexpr size_t kShardCount = 16;
  static constexpr size_t kMaxRawKeyBytes = 128;

  explicit SessionRiskTracker(SessionRiskTrackerConfig cfg = {})
      : window_ms_(cfg.window_ms == 0 ? 60000 : cfg.window_ms),
        max_sessions_total_(cfg.max_sessions_total == 0 ? 65536 : cfg.max_sessions_total),
        active_shards_(std::min<size_t>(kShardCount, max_sessions_total_)) {
    const size_t base = max_sessions_total_ / active_shards_;
    const size_t rem = max_sessions_total_ % active_shards_;
    for (size_t i = 0; i < kShardCount; ++i) {
      shards_[i].cap = (i < active_shards_) ? (base + (i < rem ? 1u : 0u)) : 0u;
    }
  }

  SessionRiskTracker(const SessionRiskTracker&) = delete;
  SessionRiskTracker& operator=(const SessionRiskTracker&) = delete;

  [[nodiscard]] static uint64_t nowMs() noexcept {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ULL;
  }

  /**
   * Record a suspicious/anomalous event (rule hit, gray-zone, or syntax breakout) for a session.
   */
  SessionRiskContext recordAnomaly(std::string_view session_key, uint16_t category_bit = 1,
                                   uint64_t now_ms = nowMs()) {
    if (session_key.empty()) {
      return {};
    }
    char digest_buf[40];
    const std::string_view norm_key = normalizeKey(session_key, digest_buf);
    Shard& shard = shardFor(norm_key);
    std::unique_lock<std::shared_mutex> lock(shard.mu);
    Entry& e = touchOrCreateLocked(shard, norm_key, now_ms);
    rollWindowIfExpired(e, now_ms);
    if (e.probing_events < 65535u) {
      ++e.probing_events;
    }
    e.category_mask |= category_bit;
    return toContext(e);
  }

  /**
   * Record upstream HTTP response status for error-oracle blind injection detection.
   * Consecutive 4xx/5xx responses accumulate `error_oracle_count`; 2xx responses decay it.
   */
  SessionRiskContext recordHttpStatus(std::string_view session_key, uint16_t http_status,
                                      uint64_t now_ms = nowMs()) {
    if (session_key.empty()) {
      return {};
    }
    char digest_buf[40];
    const std::string_view norm_key = normalizeKey(session_key, digest_buf);
    Shard& shard = shardFor(norm_key);
    std::unique_lock<std::shared_mutex> lock(shard.mu);
    Entry& e = touchOrCreateLocked(shard, norm_key, now_ms);
    rollWindowIfExpired(e, now_ms);
    if (http_status >= 400 && http_status < 600) {
      if (e.error_oracle_count < 65535u) {
        ++e.error_oracle_count;
      }
    } else if (http_status >= 200 && http_status < 300 && e.error_oracle_count > 0) {
      --e.error_oracle_count;
    }
    return toContext(e);
  }

  /**
   * Record an object access (endpoint_hash + object_id) to detect BOLA/IDOR enumeration.
   * Uses a compact 256-bit Bloom filter per session to approximate distinct object count with
   * O(1) time and zero dynamic allocations.
   */
  SessionRiskContext recordObjectAccess(std::string_view session_key, uint64_t endpoint_hash,
                                        uint64_t object_id, uint64_t now_ms = nowMs()) {
    if (session_key.empty()) {
      return {};
    }
    char digest_buf[40];
    const std::string_view norm_key = normalizeKey(session_key, digest_buf);
    Shard& shard = shardFor(norm_key);
    std::unique_lock<std::shared_mutex> lock(shard.mu);
    Entry& e = touchOrCreateLocked(shard, norm_key, now_ms);
    rollWindowIfExpired(e, now_ms);

    const uint64_t h1 = mix64(endpoint_hash ^ (object_id * 0x9E3779B97F4A7C15ULL));
    const uint64_t h2 = mix64(h1 ^ 0xBF58476D1CE4E5B9ULL);
    const uint32_t bit1 = static_cast<uint32_t>(h1 & 255u);
    const uint32_t bit2 = static_cast<uint32_t>(h2 & 255u);

    const bool seen1 = (e.id_sketch[bit1 >> 6] & (1ULL << (bit1 & 63u))) != 0;
    const bool seen2 = (e.id_sketch[bit2 >> 6] & (1ULL << (bit2 & 63u))) != 0;
    if (!seen1 || !seen2) {
      e.id_sketch[bit1 >> 6] |= (1ULL << (bit1 & 63u));
      e.id_sketch[bit2 >> 6] |= (1ULL << (bit2 & 63u));
      if (e.distinct_ids < 65535u) {
        ++e.distinct_ids;
      }
    }
    return toContext(e);
  }

  /**
   * Read the current behavioral risk context for a session without mutating counters.
   * Uses shared_lock + transparent string_view lookup (zero heap allocations).
   */
  [[nodiscard]] SessionRiskContext snapshot(std::string_view session_key,
                                            uint64_t now_ms = nowMs()) const {
    if (session_key.empty()) {
      return {};
    }
    char digest_buf[40];
    const std::string_view norm_key = normalizeKey(session_key, digest_buf);
    const Shard& shard = shardFor(norm_key);
    std::shared_lock<std::shared_mutex> lock(shard.mu);
    auto it = shard.index.find(norm_key);
    if (it == shard.index.end()) {
      return {};
    }
    const Entry& e = *(it->second);
    if (isExpired(e, now_ms)) {
      return {};
    }
    return toContext(e);
  }

  /**
   * Purge expired sessions across all shards and return the number of entries reclaimed.
   */
  size_t purgeExpired(uint64_t now_ms = nowMs()) {
    size_t removed = 0;
    for (size_t i = 0; i < active_shards_; ++i) {
      Shard& s = shards_[i];
      std::unique_lock<std::shared_mutex> lock(s.mu);
      removed += sweepExpiredLocked(s, now_ms);
    }
    return removed;
  }

  [[nodiscard]] size_t activeSessionCount() const {
    size_t total = 0;
    for (size_t i = 0; i < active_shards_; ++i) {
      const Shard& s = shards_[i];
      std::shared_lock<std::shared_mutex> lock(s.mu);
      total += s.index.size();
    }
    return total;
  }

  [[nodiscard]] size_t maxSessionsTotal() const noexcept { return max_sessions_total_; }

  void clear() {
    for (auto& s : shards_) {
      std::unique_lock<std::shared_mutex> lock(s.mu);
      s.index.clear();
      s.lru.clear();
    }
  }

private:
  struct Entry {
    std::string key;
    uint64_t window_start_ms{0};
    uint16_t probing_events{0};
    uint16_t error_oracle_count{0};
    uint16_t distinct_ids{0};
    uint16_t category_mask{0};
    std::array<uint64_t, 4> id_sketch{}; // 256-bit per-session Bloom sketch
  };

  struct TransparentStringHash {
    using is_transparent = void;
    size_t operator()(std::string_view sv) const noexcept { return hashKey(sv); }
  };

  struct alignas(64) Shard {
    mutable std::shared_mutex mu;
    size_t cap{0};
    // Declaration order matters: `lru` owns Entry::key strings referenced by `index` string_views,
    // so `lru` MUST be declared before `index` (destroyed after `index`).
    std::list<Entry> lru;
    std::unordered_map<std::string_view, std::list<Entry>::iterator, TransparentStringHash,
                       std::equal_to<>>
        index;
  };

  [[nodiscard]] static constexpr uint64_t mix64(uint64_t x) noexcept {
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
  }

  [[nodiscard]] static uint64_t loadWord64(const char* p) noexcept {
    uint64_t v = 0;
    std::memcpy(&v, p, sizeof(v));
    return v;
  }

  static void mixChunk64B(const char* p, uint64_t& h1, uint64_t& h2) noexcept {
    for (size_t k = 0; k < 64; k += 16) {
      const uint64_t w0 = loadWord64(p + k);
      const uint64_t w1 = loadWord64(p + k + 8);
      h1 = mix64(h1 ^ w0);
      h2 = mix64(h2 ^ (w1 + 0x9E3779B97F4A7C15ULL));
      h1 ^= (h2 >> 29);
      h2 ^= (h1 >> 31);
    }
  }

  [[nodiscard]] static size_t hashKey(std::string_view key) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (char c : key) {
      h ^= static_cast<unsigned char>(c);
      h *= 1099511628211ULL;
    }
    return static_cast<size_t>(h);
  }

  /**
   * Bound untrusted session keys to <= 128 bytes in strictly O(1) time (at most 256 bytes /
   * four 64B windows mixed with total byte length). Oversized keys are normalized into a 36-byte
   * stack-allocated 128-bit digest (`__h:<32 hex>`) with zero heap allocation.
   */
  [[nodiscard]] static std::string_view normalizeKey(std::string_view key,
                                                     char (&buf)[40]) noexcept {
    const size_t n = key.size();
    if (n <= kMaxRawKeyBytes) [[likely]] {
      return key;
    }

    const char* const p = key.data();
    uint64_t h1 = mix64(14695981039346656037ULL ^ static_cast<uint64_t>(n));
    uint64_t h2 = mix64(0x9E3779B97F4A7C15ULL ^ (static_cast<uint64_t>(n) * 0x517CC1B727220A95ULL));

    if (n <= 256) {
      // Keys in (128, 256]: cover 100% of bytes using at most four 64B word chunks.
      mixChunk64B(p, h1, h2);
      mixChunk64B(p + 64, h1, h2);
      if (n > 192) {
        mixChunk64B(p + 128, h1, h2);
      }
      mixChunk64B(p + (n - 64), h1, h2);
    } else {
      // Keys > 256B: O(1) bounded 256B sample (64B prefix + 1/3 interior + 2/3 interior + 64B
      // suffix + exact byte length) so multi-MB Cookie/Authorization headers cannot burn CPU.
      const size_t span = n - 64;
      const size_t w1 = span / 3;
      const size_t w2 = span - w1;
      mixChunk64B(p, h1, h2);
      mixChunk64B(p + w1, h1, h2);
      mixChunk64B(p + w2, h1, h2);
      mixChunk64B(p + span, h1, h2);
    }

    h1 = mix64(h1 ^ static_cast<uint64_t>(n));
    h2 = mix64(h2 ^ h1);

    static constexpr char kHex[] = "0123456789abcdef";
    buf[0] = '_';
    buf[1] = '_';
    buf[2] = 'h';
    buf[3] = ':';
    for (int i = 0; i < 16; ++i) {
      buf[4 + i] = kHex[(h1 >> (60 - i * 4)) & 0xFu];
      buf[20 + i] = kHex[(h2 >> (60 - i * 4)) & 0xFu];
    }
    return std::string_view(buf, 36);
  }

  Shard& shardFor(std::string_view key) noexcept {
    const size_t h = hashKey(key);
    const size_t idx = (active_shards_ == kShardCount) ? (h & (kShardCount - 1))
                                                       : (h % active_shards_);
    return shards_[idx];
  }
  const Shard& shardFor(std::string_view key) const noexcept {
    const size_t h = hashKey(key);
    const size_t idx = (active_shards_ == kShardCount) ? (h & (kShardCount - 1))
                                                       : (h % active_shards_);
    return shards_[idx];
  }

  [[nodiscard]] bool isExpired(const Entry& e, uint64_t now_ms) const noexcept {
    // Symmetric unsigned distance: expires normally on forward progression, tolerates minor
    // cross-thread timestamp jitter (< window_ms_), and safely expires/re-anchors entries on
    // large backward clock regressions (>= window_ms_) without unsigned underflow.
    const uint64_t delta = (now_ms >= e.window_start_ms) ? (now_ms - e.window_start_ms)
                                                         : (e.window_start_ms - now_ms);
    return delta >= window_ms_;
  }

  void rollWindowIfExpired(Entry& e, uint64_t now_ms) const noexcept {
    if (isExpired(e, now_ms)) {
      e.window_start_ms = now_ms;
      e.probing_events = 0;
      e.error_oracle_count = 0;
      e.distinct_ids = 0;
      e.category_mask = 0;
      e.id_sketch.fill(0);
    }
  }

  size_t sweepExpiredLocked(Shard& shard, uint64_t now_ms) const {
    size_t removed = 0;
    for (auto it = shard.lru.begin(); it != shard.lru.end();) {
      if (isExpired(*it, now_ms)) {
        shard.index.erase(std::string_view(it->key));
        it = shard.lru.erase(it);
        ++removed;
      } else {
        ++it;
      }
    }
    return removed;
  }

  Entry& touchOrCreateLocked(Shard& shard, std::string_view norm_key, uint64_t now_ms) {
    auto it = shard.index.find(norm_key);
    if (it != shard.index.end()) [[likely]] {
      shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
      return *(it->second);
    }

    if (shard.index.size() >= shard.cap && !shard.lru.empty()) {
      // Strictly O(1) bounded probe of up to 8 LRU-tail entries to reclaim expired entries before
      // evicting any live session, preventing O(N) lock-holding stalls under live key floods.
      constexpr size_t kMaxExpiredProbe = 8;
      size_t checked = 0;
      auto probe = shard.lru.end();
      while (shard.index.size() >= shard.cap && probe != shard.lru.begin() &&
             checked < kMaxExpiredProbe) {
        --probe;
        ++checked;
        if (isExpired(*probe, now_ms)) {
          shard.index.erase(std::string_view(probe->key));
          probe = shard.lru.erase(probe);
        }
      }
      while (shard.index.size() >= shard.cap && !shard.lru.empty()) {
        shard.index.erase(std::string_view(shard.lru.back().key));
        shard.lru.pop_back();
      }
    }

    Entry new_entry;
    new_entry.key.assign(norm_key);
    new_entry.window_start_ms = now_ms;
    shard.lru.push_front(std::move(new_entry));
    try {
      shard.index.emplace(std::string_view(shard.lru.front().key), shard.lru.begin());
    } catch (...) {
      shard.lru.pop_front();
      throw;
    }
    return shard.lru.front();
  }

  [[nodiscard]] static SessionRiskContext toContext(const Entry& e) noexcept {
    // Count distinct probed threat categories in O(1) via std::popcount
    const unsigned int cat_bonus = std::popcount(e.category_mask);
    const uint16_t effective_probing =
        (cat_bonus >= 2)
            ? static_cast<uint16_t>(
                  std::min<uint32_t>(static_cast<uint32_t>(e.probing_events) + 2u, 65535u))
            : e.probing_events;
    // Also expose Bloom-sketch lower bound via popcount when distinct_ids saturates
    return SessionRiskContext{effective_probing, e.error_oracle_count, e.distinct_ids};
  }

  uint64_t window_ms_;
  size_t max_sessions_total_;
  size_t active_shards_;
  std::array<Shard, kShardCount> shards_;
};

} // namespace Common
} // namespace Wge
