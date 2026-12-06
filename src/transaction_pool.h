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
#include <atomic>
#include <cstddef>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <utility>
#include <vector>

#include "engine.h"
#include "transaction.h"

namespace Wge {

class LocalTransactionPool;
class TransactionPool;

/**
 * Snapshot of TransactionPool / LocalTransactionPool observability metrics.
 */
struct TransactionPoolStats {
  size_t current_pooled{0};
  size_t max_pooled{0};
  size_t high_water_mark{0};
  uint64_t hits{0};
  uint64_t misses{0};
  uint64_t dropped_overflow{0};
  uint64_t dropped_reset_error{0};
};

/**
 * RAII lease holding a pooled Transaction.
 * Automatically calls Transaction::reset() and returns the Transaction to its owning pool on
 * destruction (releasing any references to request-scoped buffers/callbacks immediately).
 *
 * When acquired from a pool constructed with std::shared_ptr<const Engine>, this handle also pins
 * a strong reference to that Engine snapshot for its entire lifetime (released only after the
 * underlying Transaction is returned or destroyed), making pooled transactions safe across
 * EngineSnapshotManager RCU hot-reloads.
 *
 * Lifetime contract: the owning LocalTransactionPool / TransactionPool must outlive all
 * PooledTransaction handles acquired from it.
 */
class PooledTransaction final {
public:
  PooledTransaction() noexcept = default;

  PooledTransaction(PooledTransaction&& other) noexcept
      : engine_pin_(std::move(other.engine_pin_)), tx_(std::move(other.tx_)),
        local_pool_(std::exchange(other.local_pool_, nullptr)),
        shared_pool_(std::exchange(other.shared_pool_, nullptr)) {}

  PooledTransaction& operator=(PooledTransaction&& other) noexcept {
    if (this != &other) {
      releaseToPool();
      engine_pin_ = std::move(other.engine_pin_);
      tx_ = std::move(other.tx_);
      local_pool_ = std::exchange(other.local_pool_, nullptr);
      shared_pool_ = std::exchange(other.shared_pool_, nullptr);
    }
    return *this;
  }

  PooledTransaction(const PooledTransaction&) = delete;
  PooledTransaction& operator=(const PooledTransaction&) = delete;

  ~PooledTransaction() { releaseToPool(); }

  Transaction* get() const noexcept { return tx_.get(); }
  Transaction* operator->() const noexcept { return tx_.get(); }
  Transaction& operator*() const noexcept { return *tx_; }
  explicit operator bool() const noexcept { return tx_ != nullptr; }

  /**
   * Returns the pinned Engine snapshot (non-null when acquired from a shared_ptr-owning pool).
   */
  const std::shared_ptr<const Engine>& pinnedEngine() const noexcept { return engine_pin_; }

  /**
   * Explicitly return the transaction to the pool before scope exit.
   */
  void release() noexcept { releaseToPool(); }

private:
  friend class LocalTransactionPool;
  friend class TransactionPool;

  PooledTransaction(TransactionPtr&& tx, LocalTransactionPool* pool,
                    std::shared_ptr<const Engine> engine_pin = nullptr) noexcept
      : engine_pin_(std::move(engine_pin)), tx_(std::move(tx)), local_pool_(pool) {}

  PooledTransaction(TransactionPtr&& tx, TransactionPool* pool,
                    std::shared_ptr<const Engine> engine_pin = nullptr) noexcept
      : engine_pin_(std::move(engine_pin)), tx_(std::move(tx)), shared_pool_(pool) {}

  inline void releaseToPool() noexcept;

  // Declared BEFORE tx_ so even if tx_ is destroyed directly, engine_pin_ outlives tx_.
  std::shared_ptr<const Engine> engine_pin_;
  TransactionPtr tx_;
  LocalTransactionPool* local_pool_{nullptr};
  TransactionPool* shared_pool_{nullptr};
};

/**
 * Single-threaded, zero-lock, zero-atomic Transaction pool ideal for per-worker-thread Envoy
 * event loops. Uses no thread_local storage (100% libwge.so unload safe).
 *
 * Transactions are reset on return to the pool so idle pooled instances never retain references
 * to completed request buffers or callbacks, and acquire() refreshes the PropertyStore snapshot
 * so pooled transactions always observe Engine::updatePropertyStore() changes immediately.
 *
 * Prefer the std::shared_ptr<const Engine> constructor when pairing with EngineSnapshotManager
 * so pooled and in-flight transactions safely pin the Engine snapshot across RCU hot-reloads.
 */
class LocalTransactionPool final {
public:
  explicit LocalTransactionPool(const Engine& engine, size_t max_pooled = 16)
      : owned_engine_(nullptr), engine_(engine), max_pooled_(max_pooled) {
    pool_.reserve(std::min<size_t>(max_pooled_, 64));
  }

  explicit LocalTransactionPool(std::shared_ptr<const Engine> engine, size_t max_pooled = 16)
      : owned_engine_(validateEngine(std::move(engine))), engine_(*owned_engine_),
        max_pooled_(max_pooled) {
    pool_.reserve(std::min<size_t>(max_pooled_, 64));
  }

  LocalTransactionPool(const LocalTransactionPool&) = delete;
  LocalTransactionPool& operator=(const LocalTransactionPool&) = delete;
  LocalTransactionPool(LocalTransactionPool&&) = delete;
  LocalTransactionPool& operator=(LocalTransactionPool&&) = delete;

  PooledTransaction acquire() {
    if (!pool_.empty())
      [[likely]] {
        TransactionPtr tx = std::move(pool_.back());
        pool_.pop_back();
        tx->refreshPropertyStore();
        ++hits_;
        return PooledTransaction(std::move(tx), this, owned_engine_);
      }
    TransactionPtr tx = engine_.makeTransaction();
    ++misses_;
    if (!tx) {
      return {};
    }
    return PooledTransaction(std::move(tx), this, owned_engine_);
  }

  void returnTransaction(TransactionPtr&& tx) noexcept {
    // Always consume ownership immediately so overflow or reset failures destroy tx cleanly.
    TransactionPtr returned = std::move(tx);
    if (!returned) {
      return;
    }
    if (pool_.size() < max_pooled_)
      [[likely]] {
        try {
          returned->reset();
          pool_.emplace_back(std::move(returned));
          if (pool_.size() > high_water_mark_) {
            high_water_mark_ = pool_.size();
          }
        } catch (...) {
          // Drop corrupted transaction instead of returning a half-reset instance or terminating.
          ++dropped_reset_error_;
          returned.reset();
        }
      }
    else {
      ++dropped_overflow_;
    }
  }

  /**
   * Evict oldest idle pooled transactions until at most `target_size` remain, curbing post-burst
   * high-water-mark memory retention while keeping the most-recently-used transactions warm.
   * @return Number of idle transactions evicted.
   */
  size_t trimTo(size_t target_size) noexcept {
    if (pool_.size() <= target_size) {
      return 0;
    }
    const size_t excess = pool_.size() - target_size;
    pool_.erase(pool_.begin(), pool_.begin() + static_cast<std::ptrdiff_t>(excess));
    return excess;
  }

  /**
   * Dynamically adjust the maximum pooled capacity and immediately evict any excess idle entries.
   * @return Number of idle transactions evicted.
   */
  size_t setMaxPooled(size_t new_max) noexcept {
    max_pooled_ = new_max;
    return trimTo(new_max);
  }

  void shrinkToFit() { pool_.shrink_to_fit(); }

  size_t size() const noexcept { return pool_.size(); }
  size_t maxPooled() const noexcept { return max_pooled_; }
  uint64_t hits() const noexcept { return hits_; }
  uint64_t misses() const noexcept { return misses_; }
  [[nodiscard]] TransactionPoolStats stats() const noexcept {
    return TransactionPoolStats{pool_.size(),         max_pooled_,       high_water_mark_, hits_,
                                misses_,              dropped_overflow_, dropped_reset_error_};
  }
  const std::shared_ptr<const Engine>& pinnedEngine() const noexcept { return owned_engine_; }
  void clear() noexcept { pool_.clear(); }

private:
  static std::shared_ptr<const Engine> validateEngine(std::shared_ptr<const Engine> engine) {
    if (!engine) {
      throw std::invalid_argument("LocalTransactionPool requires a non-null Engine snapshot");
    }
    return engine;
  }

  // Declared BEFORE engine_ and pool_ so all pooled Transactions are destroyed BEFORE owned_engine_.
  std::shared_ptr<const Engine> owned_engine_;
  const Engine& engine_;
  size_t max_pooled_;
  std::vector<TransactionPtr> pool_;
  size_t high_water_mark_{0};
  uint64_t hits_{0};
  uint64_t misses_{0};
  uint64_t dropped_overflow_{0};
  uint64_t dropped_reset_error_{0};
};

/**
 * Thread-safe bounded Transaction pool for multi-threaded services sharing one Engine.
 * Transaction::reset() and fallback Engine::makeTransaction() / destruction run outside the mutex
 * to minimize critical-section contention across worker threads. Uses no thread_local storage.
 *
 * Prefer the std::shared_ptr<const Engine> constructor when pairing with EngineSnapshotManager
 * so pooled and in-flight transactions safely pin the Engine snapshot across RCU hot-reloads.
 */
class TransactionPool final {
public:
  explicit TransactionPool(const Engine& engine, size_t max_pooled = 64)
      : owned_engine_(nullptr), engine_(engine), max_pooled_(max_pooled) {
    pool_.reserve(std::min<size_t>(max_pooled, 64));
  }

  explicit TransactionPool(std::shared_ptr<const Engine> engine, size_t max_pooled = 64)
      : owned_engine_(validateEngine(std::move(engine))), engine_(*owned_engine_),
        max_pooled_(max_pooled) {
    pool_.reserve(std::min<size_t>(max_pooled, 64));
  }

  TransactionPool(const TransactionPool&) = delete;
  TransactionPool& operator=(const TransactionPool&) = delete;
  TransactionPool(TransactionPool&&) = delete;
  TransactionPool& operator=(TransactionPool&&) = delete;

  PooledTransaction acquire() {
    TransactionPtr tx;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (!pool_.empty())
        [[likely]] {
          tx = std::move(pool_.back());
          pool_.pop_back();
        }
    }
    if (tx)
      [[likely]] {
        tx->refreshPropertyStore();
        hits_.fetch_add(1, std::memory_order_relaxed);
        return PooledTransaction(std::move(tx), this, owned_engine_);
      }
    tx = engine_.makeTransaction();
    misses_.fetch_add(1, std::memory_order_relaxed);
    if (!tx) {
      return {};
    }
    return PooledTransaction(std::move(tx), this, owned_engine_);
  }

  void returnTransaction(TransactionPtr&& tx) noexcept {
    // Always consume ownership immediately so overflow or reset failures destroy tx cleanly.
    TransactionPtr returned = std::move(tx);
    if (!returned) {
      return;
    }
    // Fast-path drop when pooling is disabled (max_pooled == 0); ~Transaction() flushes metrics.
    if (max_pooled_.load(std::memory_order_relaxed) == 0) {
      dropped_overflow_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    // Reset outside the mutex so parallel worker threads don't contend during reset.
    try {
      returned->reset();
    } catch (...) {
      // Drop corrupted transaction instead of pooling a half-reset instance or terminating.
      dropped_reset_error_.fetch_add(1, std::memory_order_relaxed);
      return;
    }
    TransactionPtr overflow_drop;
    try {
      std::lock_guard<std::mutex> lock(mutex_);
      const size_t cap = max_pooled_.load(std::memory_order_relaxed);
      if (pool_.size() < cap)
        [[likely]] {
          pool_.emplace_back(std::move(returned));
          if (pool_.size() > high_water_mark_) {
            high_water_mark_ = pool_.size();
          }
        }
      else {
        overflow_drop = std::move(returned);
        dropped_overflow_.fetch_add(1, std::memory_order_relaxed);
      }
    } catch (...) {
      // e.g. vector growth OOM under lock: drop transaction outside lock.
      overflow_drop = std::move(returned);
      dropped_reset_error_.fetch_add(1, std::memory_order_relaxed);
    }
    // overflow_drop destroyed outside the lock if pool was already at capacity.
  }

  /**
   * Evict oldest idle pooled transactions until at most `target_size` remain, destroying evicted
   * instances outside `mutex_`. Keeps the most-recently-used transactions warm in cache.
   * @return Number of idle transactions evicted.
   */
  size_t trimTo(size_t target_size) {
    std::vector<TransactionPtr> to_drop;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      if (pool_.size() > target_size) {
        const size_t excess = pool_.size() - target_size;
        to_drop.reserve(excess);
        for (size_t i = 0; i < excess; ++i) {
          to_drop.emplace_back(std::move(pool_[i]));
        }
        pool_.erase(pool_.begin(), pool_.begin() + static_cast<std::ptrdiff_t>(excess));
      }
    }
    return to_drop.size();
  }

  /**
   * Dynamically adjust the maximum pooled capacity and immediately evict excess idle transactions
   * outside `mutex_`.
   * @return Number of idle transactions evicted.
   */
  size_t setMaxPooled(size_t new_max) {
    std::vector<TransactionPtr> to_drop;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      max_pooled_.store(new_max, std::memory_order_relaxed);
      if (pool_.size() > new_max) {
        const size_t excess = pool_.size() - new_max;
        to_drop.reserve(excess);
        for (size_t i = 0; i < excess; ++i) {
          to_drop.emplace_back(std::move(pool_[i]));
        }
        pool_.erase(pool_.begin(), pool_.begin() + static_cast<std::ptrdiff_t>(excess));
      }
    }
    return to_drop.size();
  }

  void shrinkToFit() {
    std::lock_guard<std::mutex> lock(mutex_);
    pool_.shrink_to_fit();
  }

  size_t size() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return pool_.size();
  }
  size_t maxPooled() const noexcept { return max_pooled_.load(std::memory_order_relaxed); }
  uint64_t hits() const noexcept { return hits_.load(std::memory_order_relaxed); }
  uint64_t misses() const noexcept { return misses_.load(std::memory_order_relaxed); }
  [[nodiscard]] TransactionPoolStats stats() const {
    size_t pooled = 0;
    size_t hwm = 0;
    size_t max_cap = 0;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      pooled = pool_.size();
      hwm = high_water_mark_;
      max_cap = max_pooled_.load(std::memory_order_relaxed);
    }
    return TransactionPoolStats{pooled,
                                max_cap,
                                hwm,
                                hits_.load(std::memory_order_relaxed),
                                misses_.load(std::memory_order_relaxed),
                                dropped_overflow_.load(std::memory_order_relaxed),
                                dropped_reset_error_.load(std::memory_order_relaxed)};
  }
  const std::shared_ptr<const Engine>& pinnedEngine() const noexcept { return owned_engine_; }

  void clear() {
    std::vector<TransactionPtr> to_drop;
    {
      std::lock_guard<std::mutex> lock(mutex_);
      to_drop.swap(pool_);
    }
  }

private:
  static std::shared_ptr<const Engine> validateEngine(std::shared_ptr<const Engine> engine) {
    if (!engine) {
      throw std::invalid_argument("TransactionPool requires a non-null Engine snapshot");
    }
    return engine;
  }

  // Declared BEFORE engine_ and pool_ so all pooled Transactions are destroyed BEFORE owned_engine_.
  std::shared_ptr<const Engine> owned_engine_;
  const Engine& engine_;
  std::atomic<size_t> max_pooled_;
  mutable std::mutex mutex_;
  std::vector<TransactionPtr> pool_;
  size_t high_water_mark_{0};
  std::atomic<uint64_t> hits_{0};
  std::atomic<uint64_t> misses_{0};
  std::atomic<uint64_t> dropped_overflow_{0};
  std::atomic<uint64_t> dropped_reset_error_{0};
};

inline void PooledTransaction::releaseToPool() noexcept {
  LocalTransactionPool* lp = std::exchange(local_pool_, nullptr);
  TransactionPool* sp = std::exchange(shared_pool_, nullptr);
  TransactionPtr tx = std::move(tx_);
  if (tx) {
    if (lp) {
      lp->returnTransaction(std::move(tx));
    } else if (sp) {
      sp->returnTransaction(std::move(tx));
    } else {
      tx.reset();
    }
  }
  engine_pin_.reset();
}

} // namespace Wge
