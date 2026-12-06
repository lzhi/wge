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

#include <atomic>
#include <chrono>
#include <cstdint>
#include <expected>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <type_traits>
#include <utility>
#include <vector>

#if defined(__GLIBC__)
#include <malloc.h>
#endif

#include "engine.h"

namespace Wge {

namespace detail {

#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
extern "C" {
// Weak runtime probes for alternative allocators / sanitizers that may interpose malloc in host
// processes (e.g. Envoy linked with gperftools or Abseil TCMalloc, jemalloc, ASan, or TSan).
__attribute__((weak)) const char* tc_version(int*, int*, const char**);
__attribute__((weak)) void* TCMallocInternalMalloc(size_t);
__attribute__((weak)) int mallctl(const char*, void*, size_t*, void*, size_t);
__attribute__((weak)) void __asan_init(void);
__attribute__((weak)) void __tsan_init(void);
}
#endif

/**
 * Check whether the active process uses native glibc malloc without TCMalloc, jemalloc, ASan, or
 * TSan interposition.
 */
[[nodiscard]] inline bool canTrimHeap() noexcept {
#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
#if defined(__has_feature)
#if __has_feature(address_sanitizer) || __has_feature(thread_sanitizer)
  return false;
#endif
#endif
  if (reinterpret_cast<const void*>(&tc_version) != nullptr ||
      reinterpret_cast<const void*>(&TCMallocInternalMalloc) != nullptr ||
      reinterpret_cast<const void*>(&mallctl) != nullptr ||
      reinterpret_cast<const void*>(&__asan_init) != nullptr ||
      reinterpret_cast<const void*>(&__tsan_init) != nullptr) {
    return false;
  }
  return true;
#else
  return false;
#endif
}

/**
 * Safely release free glibc arena pages back to the OS via malloc_trim(0).
 * Automatically a no-op on non-glibc platforms, under ASan/TSan, or when the host binary links
 * TCMalloc or jemalloc.
 */
inline bool trimHeapIfSupported(size_t pad_bytes = 0) noexcept {
#if defined(__GLIBC__) && !defined(__SANITIZE_ADDRESS__) && !defined(__SANITIZE_THREAD__)
  if (!canTrimHeap()) {
    return false;
  }
  return ::malloc_trim(pad_bytes) != 0;
#else
  (void)pad_bytes;
  return false;
#endif
}

} // namespace detail

/**
 * Lock-free RCU-style hot-reload manager for immutable Engine snapshots.
 *
 * Designed for Envoy inline proxies where worker threads serve live traffic concurrently while the
 * control plane compiles and publishes updated SecLang rulesets:
 * - Worker hot path calls load() or acquireTransaction() using an atomic shared_ptr load with zero
 *   mutex contention.
 * - In-flight transactions safely retain a shared_ptr<const Engine> via TransactionLease (or manual
 *   EnginePtr pin) so old engines stay alive until the last in-flight transaction finishes.
 * - Control-plane reloads are serialized via reload_mutex_, fail atomically without disturbing the
 *   active snapshot, and retire replaced snapshots outside reload_mutex_ (offloading ~Engine()
 *   destruction from hot worker threads and gating glibc malloc_trim on actual snapshot
 *   destruction + a minimum interval cooldown to prevent arena lock contention).
 */
class EngineSnapshotManager final {
public:
  using EnginePtr = std::shared_ptr<const Engine>;
  static constexpr size_t kMaxRetiredSnapshots = 2;

  struct Config {
    // Release freed glibc arena pages on the control-plane thread after retiring an old Engine
    // snapshot outside reload_mutex_. Automatically a no-op on non-glibc, TCMalloc, jemalloc, and
    // sanitizer builds.
    bool trim_heap_on_reload{true};
    // Minimum cooldown between automatic malloc_trim calls (ms) to avoid glibc arena lock
    // storms during sub-second reload bursts while keeping per-reload RSS smooth. 0 allows
    // trimming on every destroyed snapshot.
    uint64_t min_trim_interval_ms{1000};
    // Bounded control-plane quiesce wait (ms) when in-flight workers still hold `prev` at swap
    // time, allowing workers to rotate onto the new snapshot without running ~Engine() on the
    // request hot path. If still held afterwards, `prev` is queued in a bounded retired ring.
    uint32_t retire_quiesce_ms{50};
  };

  struct SnapshotInfo {
    uint64_t version{0};
    uint64_t reload_success_count{0};
    uint64_t reload_failure_count{0};
  };

  /**
   * RAII transaction lease that pins the owning Engine snapshot for the full lifetime of the
   * Transaction. Because Transaction stores a `const Engine&`, destroying `tx_` before `engine_`
   * guarantees zero use-after-free even across concurrent ruleset hot-reloads.
   */
  class TransactionLease final {
  public:
    TransactionLease() = default;
    TransactionLease(EnginePtr engine, TransactionPtr tx) noexcept
        : engine_(std::move(engine)), tx_(std::move(tx)) {}

    ~TransactionLease() {
      // Explicitly destroy Transaction before releasing the Engine snapshot reference.
      tx_.reset();
      engine_.reset();
    }

    TransactionLease(const TransactionLease&) = delete;
    TransactionLease& operator=(const TransactionLease&) = delete;

    TransactionLease(TransactionLease&& other) noexcept
        : engine_(std::move(other.engine_)), tx_(std::move(other.tx_)) {}

    TransactionLease& operator=(TransactionLease&& other) noexcept {
      if (this != &other) {
        tx_.reset();
        engine_.reset();
        engine_ = std::move(other.engine_);
        tx_ = std::move(other.tx_);
      }
      return *this;
    }

    [[nodiscard]] explicit operator bool() const noexcept { return tx_ != nullptr; }
    [[nodiscard]] Transaction* get() const noexcept { return tx_.get(); }
    [[nodiscard]] Transaction* operator->() const noexcept { return tx_.get(); }
    [[nodiscard]] Transaction& operator*() const noexcept { return *tx_; }
    [[nodiscard]] const EnginePtr& engine() const noexcept { return engine_; }

  private:
    // Declaration order ensures tx_ is destroyed before engine_.
    EnginePtr engine_;
    TransactionPtr tx_;
  };

public:
  EngineSnapshotManager() = default;

  explicit EngineSnapshotManager(Config cfg) noexcept
      : trim_heap_on_reload_(cfg.trim_heap_on_reload),
        min_trim_interval_ns_(cfg.min_trim_interval_ms * 1'000'000ULL),
        retire_quiesce_ms_(cfg.retire_quiesce_ms) {}

  explicit EngineSnapshotManager(EnginePtr initial_engine) noexcept
      : EngineSnapshotManager(std::move(initial_engine), Config{}) {}

  EngineSnapshotManager(EnginePtr initial_engine, Config cfg) noexcept
      : trim_heap_on_reload_(cfg.trim_heap_on_reload),
        min_trim_interval_ns_(cfg.min_trim_interval_ms * 1'000'000ULL),
        retire_quiesce_ms_(cfg.retire_quiesce_ms) {
    if (initial_engine) {
      current_.store(std::move(initial_engine), std::memory_order_release);
      version_.store(1, std::memory_order_release);
    }
  }

  EngineSnapshotManager(const EngineSnapshotManager&) = delete;
  EngineSnapshotManager& operator=(const EngineSnapshotManager&) = delete;
  EngineSnapshotManager(EngineSnapshotManager&&) = delete;
  EngineSnapshotManager& operator=(EngineSnapshotManager&&) = delete;

public:
  /**
   * Lock-free atomic load of the currently active Engine snapshot.
   */
  [[nodiscard]] EnginePtr load() const noexcept { return current_.load(std::memory_order_acquire); }

  /**
   * Lock-free acquisition of a Transaction pinned to the current Engine snapshot.
   * Returns an empty TransactionLease if no Engine snapshot is currently loaded.
   */
  [[nodiscard]] TransactionLease acquireTransaction() const {
    EnginePtr eng = load();
    if (!eng) {
      return {};
    }
    TransactionPtr tx = eng->makeTransaction();
    if (!tx) {
      return {};
    }
    return TransactionLease(std::move(eng), std::move(tx));
  }

  /**
   * Atomically swap in a pre-built Engine snapshot and return the previous snapshot.
   */
  EnginePtr swap(EnginePtr next_engine) noexcept {
    EnginePtr prev = current_.exchange(std::move(next_engine), std::memory_order_acq_rel);
    version_.fetch_add(1, std::memory_order_acq_rel);
    return prev;
  }

  /**
   * Clear the active snapshot to nullptr and return the previous snapshot.
   */
  EnginePtr reset() noexcept { return swap(nullptr); }

  /**
   * Enable or disable automatic post-retirement glibc heap trimming on control-plane reloads.
   */
  void setTrimHeapOnReload(bool enable) noexcept {
    trim_heap_on_reload_.store(enable, std::memory_order_relaxed);
  }

  [[nodiscard]] bool trimHeapOnReload() const noexcept {
    return trim_heap_on_reload_.load(std::memory_order_relaxed);
  }

  void setMinTrimIntervalMs(uint64_t interval_ms) noexcept {
    min_trim_interval_ns_.store(interval_ms * 1'000'000ULL, std::memory_order_relaxed);
  }

  [[nodiscard]] uint64_t minTrimIntervalMs() const noexcept {
    return min_trim_interval_ns_.load(std::memory_order_relaxed) / 1'000'000ULL;
  }

  void setRetireQuiesceMs(uint32_t quiesce_ms) noexcept {
    retire_quiesce_ms_.store(quiesce_ms, std::memory_order_relaxed);
  }

  [[nodiscard]] uint32_t retireQuiesceMs() const noexcept {
    return retire_quiesce_ms_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] uint64_t retiredDestroyedCount() const noexcept {
    return retired_destroyed_count_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] uint64_t heapTrimGateCount() const noexcept {
    return heap_trim_gate_count_.load(std::memory_order_relaxed);
  }

  [[nodiscard]] size_t deferredRetiredCount() const {
    std::lock_guard<std::mutex> lock(reload_mutex_);
    return retired_.size();
  }

  /**
   * Reclaim any deferred retired snapshots that are no longer referenced by worker threads.
   * Destruction and optional cooldown-gated heap trimming always execute outside `reload_mutex_`.
   * @return Number of retired snapshots actually destroyed on this call.
   */
  size_t drainRetired() {
    std::vector<EnginePtr> reclaim;
    {
      std::lock_guard<std::mutex> lock(reload_mutex_);
      extractUniquelyOwnedRetiredLocked(reclaim);
    }
    size_t destroyed = 0;
    for (auto& eng : reclaim) {
      if (destroyAndCheckExpired(eng)) {
        ++destroyed;
      }
    }
    if (destroyed > 0) {
      retired_destroyed_count_.fetch_add(destroyed, std::memory_order_relaxed);
      if (trim_heap_on_reload_.load(std::memory_order_relaxed)) {
        maybeTrimHeapWithCooldown();
      }
    }
    return destroyed;
  }

  /**
   * Explicitly trigger allocator-safe heap trimming (no-op on non-glibc/TCMalloc/jemalloc/sanitizers).
   */
  static bool trimHeap() noexcept { return detail::trimHeapIfSupported(); }

  /**
   * Build and atomically publish a new Engine snapshot using `builder`.
   *
   * `builder` must be invocable with zero arguments and return either
   * `std::expected<std::shared_ptr<Engine>, std::string>` or
   * `std::expected<std::shared_ptr<const Engine>, std::string>`.
   *
   * On failure, null result, or exception, the previously active Engine snapshot remains intact.
   * Replaced snapshots are released outside `reload_mutex_` so large Engine destruction and
   * cooldown-gated glibc arena trimming never stall concurrent control-plane reloads or hot worker
   * threads.
   * @return New monotonically increasing snapshot version on success, or error string on failure.
   */
  template <typename Builder>
  std::expected<uint64_t, std::string> reloadFrom(Builder&& builder) {
    EnginePtr prev;
    std::vector<EnginePtr> reclaim;
    uint64_t new_version = 0;
    {
      std::lock_guard<std::mutex> lock(reload_mutex_);

      bool succeeded = false;
      struct FailureCounterGuard {
        std::atomic<uint64_t>& counter;
        bool& succeeded;
        ~FailureCounterGuard() {
          if (!succeeded) {
            counter.fetch_add(1, std::memory_order_relaxed);
          }
        }
      } failure_guard{reload_failure_count_, succeeded};

      auto built = builder();
      if (!built.has_value()) {
        return std::unexpected<std::string>(std::move(built.error()));
      }

      EnginePtr next = std::move(*built);
      if (!next) {
        return std::unexpected<std::string>("Engine snapshot builder returned nullptr");
      }

      extractUniquelyOwnedRetiredLocked(reclaim);
      prev = current_.exchange(std::move(next), std::memory_order_acq_rel);
      new_version = version_.fetch_add(1, std::memory_order_acq_rel) + 1;
      reload_success_count_.fetch_add(1, std::memory_order_relaxed);
      succeeded = true;
    }

    // Retire previously drained snapshots and `prev` strictly outside reload_mutex_.
    size_t destroyed = 0;
    for (auto& old_eng : reclaim) {
      if (destroyAndCheckExpired(old_eng)) {
        ++destroyed;
      }
    }
    reclaim.clear();

    if (prev) {
      waitForWorkerQuiesce(prev);
      if (prev.use_count() == 1) {
        if (destroyAndCheckExpired(prev)) {
          ++destroyed;
        }
      } else {
        EnginePtr evicted;
        {
          std::lock_guard<std::mutex> lock(reload_mutex_);
          extractUniquelyOwnedRetiredLocked(reclaim);
          if (prev.use_count() > 1) {
            if (retired_.size() >= kMaxRetiredSnapshots) {
              evicted = std::move(retired_.front());
              retired_.erase(retired_.begin());
            }
            retired_.push_back(std::move(prev));
          }
        }
        // Destroy any newly-unreferenced or evicted snapshots outside reload_mutex_.
        for (auto& old_eng : reclaim) {
          if (destroyAndCheckExpired(old_eng)) {
            ++destroyed;
          }
        }
        if (prev && destroyAndCheckExpired(prev)) {
          ++destroyed;
        }
        if (evicted && destroyAndCheckExpired(evicted)) {
          ++destroyed;
        }
      }
    }

    if (destroyed > 0) {
      retired_destroyed_count_.fetch_add(destroyed, std::memory_order_relaxed);
      if (trim_heap_on_reload_.load(std::memory_order_relaxed)) {
        maybeTrimHeapWithCooldown();
      }
    }
    return new_version;
  }

  /**
   * Convenience control-plane helper: construct a new Engine, load SecLang directives, initialize
   * it, and atomically publish it as the active snapshot.
   */
  std::expected<uint64_t, std::string>
  reloadFromDirectives(const std::string& directives,
                       spdlog::level::level_enum log_level = spdlog::level::off,
                       const std::string& log_file = "") {
    return reloadFrom([&]() -> std::expected<std::shared_ptr<Engine>, std::string> {
      auto engine = std::make_shared<Engine>(log_level, log_file);
      auto res = engine->load(directives);
      if (!res.has_value()) {
        return std::unexpected<std::string>(std::move(res.error()));
      }
      engine->init();
      return engine;
    });
  }

  /**
   * Convenience control-plane helper: construct a new Engine, load SecLang directives from file,
   * initialize it, and atomically publish it as the active snapshot.
   */
  std::expected<uint64_t, std::string>
  reloadFromFile(const std::string& file_path,
                 spdlog::level::level_enum log_level = spdlog::level::off,
                 const std::string& log_file = "") {
    return reloadFrom([&]() -> std::expected<std::shared_ptr<Engine>, std::string> {
      auto engine = std::make_shared<Engine>(log_level, log_file);
      auto res = engine->loadFromFile(file_path);
      if (!res.has_value()) {
        return std::unexpected<std::string>(std::move(res.error()));
      }
      engine->init();
      return engine;
    });
  }

  [[nodiscard]] bool hasEngine() const noexcept {
    return current_.load(std::memory_order_acquire) != nullptr;
  }

  [[nodiscard]] uint64_t version() const noexcept {
    return version_.load(std::memory_order_acquire);
  }

  [[nodiscard]] SnapshotInfo info() const noexcept {
    return SnapshotInfo{version_.load(std::memory_order_acquire),
                        reload_success_count_.load(std::memory_order_relaxed),
                        reload_failure_count_.load(std::memory_order_relaxed)};
  }

private:
  static bool destroyAndCheckExpired(EnginePtr& ptr) noexcept {
    if (!ptr) {
      return false;
    }
    std::weak_ptr<const Engine> wp(ptr);
    ptr.reset();
    return wp.expired();
  }

  void extractUniquelyOwnedRetiredLocked(std::vector<EnginePtr>& out) {
    for (auto it = retired_.begin(); it != retired_.end();) {
      if (!(*it)) {
        it = retired_.erase(it);
      } else if (it->use_count() == 1) {
        out.push_back(std::move(*it));
        it = retired_.erase(it);
      } else {
        ++it;
      }
    }
  }

  void waitForWorkerQuiesce(const EnginePtr& prev) const noexcept {
    if (!prev || prev.use_count() == 1) {
      return;
    }
    const uint32_t budget_ms = retire_quiesce_ms_.load(std::memory_order_relaxed);
    if (budget_ms == 0) {
      return;
    }
    const auto deadline =
        std::chrono::steady_clock::now() + std::chrono::milliseconds(budget_ms);
    // Short initial polls catch sub-millisecond worker lease rotations without stalling rapid tests.
    for (int fast = 0; fast < 4 && prev.use_count() > 1; ++fast) {
      if (std::chrono::steady_clock::now() >= deadline) {
        return;
      }
      std::this_thread::sleep_for(std::chrono::microseconds(250));
    }
    while (prev.use_count() > 1 && std::chrono::steady_clock::now() < deadline) {
      std::this_thread::sleep_for(std::chrono::milliseconds(1));
    }
  }

  void maybeTrimHeapWithCooldown() noexcept {
    const auto now_tp = std::chrono::steady_clock::now().time_since_epoch();
    const uint64_t now_ns =
        now_tp.count() > 0
            ? static_cast<uint64_t>(
                  std::chrono::duration_cast<std::chrono::nanoseconds>(now_tp).count())
            : 1ULL;
    const uint64_t min_ns = min_trim_interval_ns_.load(std::memory_order_relaxed);

    uint64_t last = last_trim_ns_.load(std::memory_order_relaxed);
    while (true) {
      if (last != 0 && min_ns > 0 && now_ns >= last && (now_ns - last) < min_ns) {
        return;
      }
      const uint64_t next_ts = (now_ns == 0) ? 1ULL : now_ns;
      if (last_trim_ns_.compare_exchange_weak(last, next_ts, std::memory_order_acq_rel,
                                              std::memory_order_relaxed)) {
        break;
      }
    }

    heap_trim_gate_count_.fetch_add(1, std::memory_order_relaxed);
    (void)detail::trimHeapIfSupported(0);
  }

  std::atomic<EnginePtr> current_;
  std::atomic<uint64_t> version_{0};
  std::atomic<uint64_t> reload_success_count_{0};
  std::atomic<uint64_t> reload_failure_count_{0};
  std::atomic<bool> trim_heap_on_reload_{true};
  std::atomic<uint64_t> min_trim_interval_ns_{1'000'000'000ULL};
  std::atomic<uint32_t> retire_quiesce_ms_{50};
  std::atomic<uint64_t> last_trim_ns_{0};
  std::atomic<uint64_t> retired_destroyed_count_{0};
  std::atomic<uint64_t> heap_trim_gate_count_{0};
  mutable std::mutex reload_mutex_;
  std::vector<EnginePtr> retired_;
};

} // namespace Wge
