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
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <list>
#include <mutex>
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
 * Feeds cross-request behavioral telemetry into TriEngineDecisionMatrix::evaluate():
 * 1. Multi-parameter / multi-category probing velocity (`probing_events_60s`)
 * 2. Consecutive 4xx/5xx error-oracle probing cycles (`error_oracle_count`)
 * 3. Distinct object-ID enumeration velocity per session (`id_enum_velocity`) for BOLA/IDOR
 *    detection using a compact 256-bit per-session Bloom sketch (zero per-ID heap allocations).
 */
class SessionRiskTracker final {
public:
  static constexpr size_t kShardCount = 16;

  explicit SessionRiskTracker(SessionRiskTrackerConfig cfg = {})
      : window_ms_(cfg.window_ms == 0 ? 60000 : cfg.window_ms),
        per_shard_cap_(std::max<size_t>(16, cfg.max_sessions_total / kShardCount)) {}

  SessionRiskTracker(const SessionRiskTracker&) = delete;
  SessionRiskTracker& operator=(const SessionRiskTracker&) = delete;

  [[nodiscard]] static uint64_t nowMs() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
  }

  /**
   * Record a suspicious/anomalous event (rule hit, gray-zone, or syntax breakout) for a session.
   */
  SessionRiskContext recordAnomaly(std::string_view session_key, uint16_t category_bit = 1,
                                   uint64_t now_ms = nowMs()) {
    if (session_key.empty()) {
      return {};
    }
    Shard& shard = shardFor(session_key);
    std::lock_guard<std::mutex> lock(shard.mu);
    Entry& e = touchOrCreate(shard, session_key, now_ms);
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
    Shard& shard = shardFor(session_key);
    std::lock_guard<std::mutex> lock(shard.mu);
    Entry& e = touchOrCreate(shard, session_key, now_ms);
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
    Shard& shard = shardFor(session_key);
    std::lock_guard<std::mutex> lock(shard.mu);
    Entry& e = touchOrCreate(shard, session_key, now_ms);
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
   */
  [[nodiscard]] SessionRiskContext snapshot(std::string_view session_key,
                                            uint64_t now_ms = nowMs()) const {
    if (session_key.empty()) {
      return {};
    }
    const Shard& shard = shardFor(session_key);
    std::lock_guard<std::mutex> lock(shard.mu);
    auto it = shard.index.find(std::string(session_key));
    if (it == shard.index.end()) {
      return {};
    }
    const Entry& e = *(it->second);
    if (now_ms >= e.window_start_ms && (now_ms - e.window_start_ms) >= window_ms_) {
      return {};
    }
    return toContext(e);
  }

  [[nodiscard]] size_t activeSessionCount() const {
    size_t total = 0;
    for (const auto& s : shards_) {
      std::lock_guard<std::mutex> lock(s.mu);
      total += s.index.size();
    }
    return total;
  }

  void clear() {
    for (auto& s : shards_) {
      std::lock_guard<std::mutex> lock(s.mu);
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

  struct alignas(64) Shard {
    mutable std::mutex mu;
    std::list<Entry> lru;
    std::unordered_map<std::string, std::list<Entry>::iterator> index;
  };

  [[nodiscard]] static constexpr uint64_t mix64(uint64_t x) noexcept {
    x = (x ^ (x >> 30)) * 0xBF58476D1CE4E5B9ULL;
    x = (x ^ (x >> 27)) * 0x94D049BB133111EBULL;
    return x ^ (x >> 31);
  }

  [[nodiscard]] static size_t hashKey(std::string_view key) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (char c : key) {
      h ^= static_cast<unsigned char>(c);
      h *= 1099511628211ULL;
    }
    return static_cast<size_t>(h);
  }

  Shard& shardFor(std::string_view key) noexcept { return shards_[hashKey(key) & (kShardCount - 1)]; }
  const Shard& shardFor(std::string_view key) const noexcept {
    return shards_[hashKey(key) & (kShardCount - 1)];
  }

  void rollWindowIfExpired(Entry& e, uint64_t now_ms) const noexcept {
    if (now_ms >= e.window_start_ms && (now_ms - e.window_start_ms) >= window_ms_) {
      e.window_start_ms = now_ms;
      e.probing_events = 0;
      e.error_oracle_count = 0;
      e.distinct_ids = 0;
      e.category_mask = 0;
      e.id_sketch.fill(0);
    }
  }

  Entry& touchOrCreate(Shard& shard, std::string_view session_key, uint64_t now_ms) {
    std::string k(session_key);
    auto it = shard.index.find(k);
    if (it != shard.index.end()) {
      shard.lru.splice(shard.lru.begin(), shard.lru, it->second);
      return *(it->second);
    }
    if (shard.index.size() >= per_shard_cap_ && !shard.lru.empty()) {
      shard.index.erase(shard.lru.back().key);
      shard.lru.pop_back();
    }
    shard.lru.emplace_front();
    Entry& e = shard.lru.front();
    e.key = std::move(k);
    e.window_start_ms = now_ms;
    shard.index.emplace(e.key, shard.lru.begin());
    return e;
  }

  [[nodiscard]] static SessionRiskContext toContext(const Entry& e) noexcept {
    // Count distinct probed threat categories as extra signal
    uint16_t cat_bonus = 0;
    uint16_t mask = e.category_mask;
    while (mask != 0) {
      cat_bonus += (mask & 1u);
      mask >>= 1;
    }
    const uint16_t effective_probing =
        (cat_bonus >= 2 && e.probing_events < 65533u) ? static_cast<uint16_t>(e.probing_events + 2u)
                                                      : e.probing_events;
    return SessionRiskContext{effective_probing, e.error_oracle_count, e.distinct_ids};
  }

  uint64_t window_ms_;
  size_t per_shard_cap_;
  std::array<Shard, kShardCount> shards_;
};

} // namespace Common
} // namespace Wge
