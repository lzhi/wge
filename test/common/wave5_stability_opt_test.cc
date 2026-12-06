/**
 * Copyright (c) 2024-2026 Stone Rhino and contributors.
 *
 * MIT License (http://opensource.org/licenses/MIT)
 */
#include <gtest/gtest.h>

#include <atomic>
#include <chrono>
#include <cstdint>
#include <limits>
#include <memory>
#include <stdexcept>
#include <string>
#include <thread>
#include <vector>

#include "common/evaluation_budget.h"
#include "common/l2_semantic_bridge.h"
#include "common/session_risk_tracker.h"
#include "engine.h"
#include "engine_snapshot.h"
#include "transaction_pool.h"

namespace Wge {
namespace {

using namespace std::chrono_literals;
using namespace Wge::Common;

// ============================================================================
// 1. EngineSnapshotManager: Off-Lock Retirement, Exception Safety, Heap Trim
// ============================================================================

TEST(Wave5StabilityOptTest, EngineSnapshotManagerRetiresOldSnapshotOutsideReloadMutex) {
  EngineSnapshotManager manager(EngineSnapshotManager::Config{.trim_heap_on_reload = true});
  EXPECT_TRUE(manager.trimHeapOnReload());

  std::atomic<bool> deleter_ran{false};
  std::atomic<bool> reentrant_reload_ok{false};

  auto make_engine = [](const std::string& tag) {
    auto raw = new Engine(spdlog::level::off);
    auto res = raw->load("SecRuleEngine On\n"
                         "SecRule ARGS:q \"@streq ping\" \"id:5101,phase:1,pass,t:none,setvar:tx.v=" +
                         tag + "\"\n");
    EXPECT_TRUE(res.has_value());
    raw->init();
    return raw;
  };

  // Publish v1 with a custom deleter that performs a reload on a separate thread.
  // If reloadFrom() destroyed `prev` while holding reload_mutex_, joining this thread inside the
  // deleter would deadlock immediately.
  auto r1 = manager.reloadFrom([&]() -> std::expected<std::shared_ptr<const Engine>, std::string> {
    Engine* raw = make_engine("1");
    std::shared_ptr<const Engine> sp(raw, [&](const Engine* p) {
      delete p;
      deleter_ran.store(true, std::memory_order_release);
      // Acquire reload_mutex_ from another thread while v1's deleter is executing.
      std::thread nested([&]() {
        auto r3 = manager.reloadFromDirectives(
            "SecRuleEngine On\n"
            "SecRule ARGS:q \"@streq ping\" \"id:5101,phase:1,pass,t:none,setvar:tx.v=3\"\n");
        reentrant_reload_ok.store(r3.has_value(), std::memory_order_release);
      });
      nested.join();
    });
    return sp;
  });
  ASSERT_TRUE(r1.has_value()) << r1.error();
  EXPECT_EQ(*r1, 1u);

  // Reload to v2 -> triggers v1's deleter outside reload_mutex_, which publishes v3 cleanly.
  auto r2 = manager.reloadFromDirectives(
      "SecRuleEngine On\n"
      "SecRule ARGS:q \"@streq ping\" \"id:5101,phase:1,pass,t:none,setvar:tx.v=2\"\n");
  ASSERT_TRUE(r2.has_value()) << r2.error();
  EXPECT_EQ(*r2, 2u);
  EXPECT_TRUE(deleter_ran.load(std::memory_order_acquire));
  EXPECT_TRUE(reentrant_reload_ok.load(std::memory_order_acquire));
  EXPECT_EQ(manager.version(), 3u);

  auto tx = manager.acquireTransaction();
  ASSERT_TRUE(static_cast<bool>(tx));
  tx->processUri("/check?q=ping", "GET", "1.1");
  tx->processRequestHeaders(nullptr, nullptr, 0);
  ASSERT_TRUE(tx->hasVariable("", "v"));
  EXPECT_EQ(std::get<int64_t>(tx->getVariable("", "v")), 3);
}

TEST(Wave5StabilityOptTest, EngineSnapshotManagerThrowingBuilderAndTrimToggle) {
  EngineSnapshotManager manager(EngineSnapshotManager::Config{.trim_heap_on_reload = false});
  EXPECT_FALSE(manager.trimHeapOnReload());
  manager.setTrimHeapOnReload(true);
  EXPECT_TRUE(manager.trimHeapOnReload());

  auto v1 = manager.reloadFromDirectives("SecRuleEngine On\n");
  ASSERT_TRUE(v1.has_value());
  EXPECT_EQ(*v1, 1u);

  // Builder that throws must leave active snapshot untouched, release reload_mutex_, and count fail.
  EXPECT_THROW(
      (void)manager.reloadFrom([]() -> std::expected<std::shared_ptr<Engine>, std::string> {
        throw std::runtime_error("simulated parser OOM");
      }),
      std::runtime_error);

  EXPECT_EQ(manager.version(), 1u);
  EXPECT_TRUE(manager.hasEngine());
  auto info = manager.info();
  EXPECT_EQ(info.reload_success_count, 1u);
  EXPECT_EQ(info.reload_failure_count, 1u);

  // Nullptr return from builder also counts as failure without clobbering active snapshot.
  auto null_res = manager.reloadFrom([]() -> std::expected<std::shared_ptr<Engine>, std::string> {
    return std::shared_ptr<Engine>{};
  });
  EXPECT_FALSE(null_res.has_value());
  EXPECT_EQ(manager.info().reload_failure_count, 2u);

  // Subsequent valid reload succeeds cleanly (proving mutex was unlocked on exception).
  auto v2 = manager.reloadFromDirectives("SecRuleEngine On\n");
  ASSERT_TRUE(v2.has_value());
  EXPECT_EQ(*v2, 2u);
  (void)EngineSnapshotManager::trimHeap();
}

TEST(Wave5StabilityOptTest, EngineSnapshotManagerConcurrentWorkersAndRapidReloads) {
  auto rules = [](int ver) {
    return "SecRuleEngine On\n"
           "SecRule ARGS:k \"@rx ^tok_[0-9]+$\" \"id:5110,phase:1,pass,t:none,setvar:tx.rv=" +
           std::to_string(ver) + "\"\n";
  };

  EngineSnapshotManager manager;
  ASSERT_TRUE(manager.reloadFromDirectives(rules(1)).has_value());

  std::atomic<bool> stop{false};
  std::atomic<uint64_t> evals{0};
  std::vector<std::thread> workers;
  workers.reserve(6);
  for (int w = 0; w < 6; ++w) {
    workers.emplace_back([&, w]() {
      int iter = 0;
      while (!stop.load(std::memory_order_acquire) || iter < 25) {
        auto lease = manager.acquireTransaction();
        ASSERT_TRUE(static_cast<bool>(lease));
        const std::string uri = "/r?k=tok_" + std::to_string((w * 1000) + iter);
        lease->processUri(uri, "GET", "1.1");
        lease->processRequestHeaders(nullptr, nullptr, 0);
        ASSERT_TRUE(lease->hasVariable("", "rv"));
        const int64_t rv = std::get<int64_t>(lease->getVariable("", "rv"));
        EXPECT_GE(rv, 1);
        EXPECT_LE(rv, 16);
        evals.fetch_add(1, std::memory_order_relaxed);
        ++iter;
      }
    });
  }

  for (int ver = 2; ver <= 16; ++ver) {
    auto res = manager.reloadFromDirectives(rules(ver));
    ASSERT_TRUE(res.has_value()) << res.error();
  }
  stop.store(true, std::memory_order_release);
  for (auto& th : workers) th.join();

  EXPECT_EQ(manager.version(), 16u);
  EXPECT_EQ(manager.info().reload_success_count, 16u);
  EXPECT_GE(evals.load(), 150u);
}

// ============================================================================
// 2. TransactionPool & LocalTransactionPool: Stats, Trim, Cap, Move, Concurrency
// ============================================================================

TEST(Wave5StabilityOptTest, LocalTransactionPoolHighWaterMarkTrimCapAndMoves) {
  auto eng = std::make_shared<Engine>(spdlog::level::off);
  ASSERT_TRUE(eng->load("SecRuleEngine On\n"
                        "SecRule ARGS:a \"@streq 1\" \"id:5201,phase:1,pass,t:none,setvar:tx.hit=1\"")
                  .has_value());
  eng->init();

  LocalTransactionPool pool(eng, 4);

  // Hold 6 concurrent transactions -> return all 6 -> 4 pooled, 2 overflow dropped.
  {
    std::vector<PooledTransaction> burst;
    for (int i = 0; i < 6; ++i) {
      auto tx = pool.acquire();
      ASSERT_TRUE(static_cast<bool>(tx));
      EXPECT_EQ(tx.pinnedEngine(), eng);
      tx->processUri("/p?a=1", "GET", "1.1");
      tx->processRequestHeaders(nullptr, nullptr, 0);
      EXPECT_TRUE(tx->hasVariable("", "hit"));
      burst.emplace_back(std::move(tx));
    }
    // Verify move assignment, self-move, and idempotent release().
    PooledTransaction moved = std::move(burst[0]);
    EXPECT_FALSE(static_cast<bool>(burst[0]));
    EXPECT_TRUE(static_cast<bool>(moved));
    auto* moved_ptr = &moved;
    moved = std::move(*moved_ptr);
    EXPECT_TRUE(static_cast<bool>(moved));
    moved.release();
    moved.release();
    EXPECT_FALSE(static_cast<bool>(moved));
    EXPECT_EQ(moved.pinnedEngine(), nullptr);
  }

  auto st = pool.stats();
  EXPECT_EQ(st.current_pooled, 4u);
  EXPECT_EQ(st.max_pooled, 4u);
  EXPECT_EQ(st.high_water_mark, 4u);
  EXPECT_EQ(st.misses, 6u);
  EXPECT_EQ(st.hits, 0u);
  EXPECT_EQ(st.dropped_overflow, 2u);
  EXPECT_EQ(st.dropped_reset_error, 0u);

  // Trim down to 2 idle transactions.
  EXPECT_EQ(pool.trimTo(2), 2u);
  EXPECT_EQ(pool.size(), 2u);
  EXPECT_EQ(pool.trimTo(5), 0u);

  // Dynamically lower cap to 1 -> evicts 1 more.
  EXPECT_EQ(pool.setMaxPooled(1), 1u);
  EXPECT_EQ(pool.size(), 1u);
  EXPECT_EQ(pool.maxPooled(), 1u);
  pool.shrinkToFit();

  // Disable pooling (cap = 0) -> evicts remaining and drops subsequent returns.
  EXPECT_EQ(pool.setMaxPooled(0), 1u);
  EXPECT_EQ(pool.size(), 0u);
  {
    auto tx = pool.acquire();
    ASSERT_TRUE(static_cast<bool>(tx));
  }
  EXPECT_EQ(pool.size(), 0u);
  EXPECT_EQ(pool.stats().dropped_overflow, 3u);

  // Direct returnTransaction with overflow consumes the caller's unique_ptr unconditionally.
  TransactionPtr raw_tx = eng->makeTransaction();
  ASSERT_NE(raw_tx, nullptr);
  pool.returnTransaction(std::move(raw_tx));
  EXPECT_EQ(raw_tx, nullptr);
}

TEST(Wave5StabilityOptTest, TransactionPoolConcurrentStressTrimAndDynamicCap) {
  auto eng = std::make_shared<Engine>(spdlog::level::off);
  ASSERT_TRUE(eng->load("SecRuleEngine On\n"
                        "SecRule ARGS:x \"@streq ok\" \"id:5202,phase:1,pass,t:none,setvar:tx.ok=1\"")
                  .has_value());
  eng->init();

  TransactionPool pool(eng, 16);
  std::atomic<bool> stop{false};
  std::vector<std::thread> workers;
  workers.reserve(8);

  for (int w = 0; w < 8; ++w) {
    workers.emplace_back([&]() {
      for (int i = 0; i < 150; ++i) {
        auto tx = pool.acquire();
        ASSERT_TRUE(static_cast<bool>(tx));
        EXPECT_FALSE(tx->hasVariable("", "ok"));
        tx->processUri("/s?x=ok", "GET", "1.1");
        tx->processRequestHeaders(nullptr, nullptr, 0);
        EXPECT_TRUE(tx->hasVariable("", "ok"));
      }
    });
  }

  // Concurrently trim and adjust max_pooled while workers hammer acquire/return.
  std::thread maintainer([&]() {
    size_t step = 0;
    while (!stop.load(std::memory_order_acquire)) {
      const size_t caps[] = {16, 4, 0, 8, 2};
      (void)pool.setMaxPooled(caps[step % 5]);
      (void)pool.trimTo(caps[(step + 1) % 5]);
      if (step % 4 == 0) {
        pool.shrinkToFit();
      }
      auto s = pool.stats();
      EXPECT_LE(s.current_pooled, std::max<size_t>(s.max_pooled, 16u));
      ++step;
      std::this_thread::yield();
    }
  });

  for (auto& w : workers) w.join();
  stop.store(true, std::memory_order_release);
  maintainer.join();

  (void)pool.setMaxPooled(4);
  const auto final_stats = pool.stats();
  EXPECT_LE(final_stats.current_pooled, 4u);
  EXPECT_EQ(final_stats.hits + final_stats.misses, 8u * 150u);
  EXPECT_EQ(final_stats.dropped_reset_error, 0u);
}

// ============================================================================
// 3. SessionRiskTracker: Clock Regression, Saturation, Adversarial Flood O(1)
// ============================================================================

TEST(Wave5StabilityOptTest, SessionRiskTrackerClockRegressionAndExtremeTimestamps) {
  SessionRiskTracker tracker({.window_ms = 60000, .max_sessions_total = 64});

  const uint64_t t0 = 1'000'000;
  tracker.recordAnomaly("sess-clk", 1u << 0, t0);
  tracker.recordHttpStatus("sess-clk", 500, t0 + 10);

  // Minor backward timestamp jitter (< window_ms) across worker threads MUST preserve state.
  auto jitter_ctx = tracker.snapshot("sess-clk", t0 - 50);
  EXPECT_EQ(jitter_ctx.probing_events_60s, 1u);
  EXPECT_EQ(jitter_ctx.error_oracle_count, 1u);

  // Severe backward clock regression (>= window_ms): entry expires cleanly and re-anchors.
  const uint64_t regressed_now = 100'000;
  auto reg_snap = tracker.snapshot("sess-clk", regressed_now);
  EXPECT_EQ(reg_snap.probing_events_60s, 0u);
  EXPECT_EQ(reg_snap.error_oracle_count, 0u);

  auto rolled = tracker.recordAnomaly("sess-clk", 1u << 1, regressed_now);
  EXPECT_EQ(rolled.probing_events_60s, 1u);
  EXPECT_EQ(rolled.error_oracle_count, 0u);
  // Stays active relative to new anchor `regressed_now`.
  EXPECT_EQ(tracker.snapshot("sess-clk", regressed_now + 5000).probing_events_60s, 1u);
  // Expires cleanly after window_ms from new anchor.
  EXPECT_EQ(tracker.snapshot("sess-clk", regressed_now + 60000).probing_events_60s, 0u);

  // Extreme UINT64_MAX timestamp must not overflow/underflow and must be reclaimable.
  constexpr uint64_t kMax = std::numeric_limits<uint64_t>::max();
  tracker.recordAnomaly("sess-max", 1u, kMax);
  EXPECT_EQ(tracker.snapshot("sess-max", kMax).probing_events_60s, 1u);
  EXPECT_EQ(tracker.snapshot("sess-max", kMax - 10).probing_events_60s, 1u);
  EXPECT_EQ(tracker.snapshot("sess-max", 1000).probing_events_60s, 0u);
  EXPECT_GE(tracker.purgeExpired(1000), 1u);
}

TEST(Wave5StabilityOptTest, SessionRiskTrackerMonotonicSaturationAtUint16Max) {
  SessionRiskTracker tracker({.window_ms = 60000, .max_sessions_total = 16});
  const uint64_t t0 = 5000;

  // Trigger multi-category bonus (bits 0 and 1) and drive probing_events through 65532..65535.
  tracker.recordAnomaly("sat", 1u << 0, t0);
  tracker.recordAnomaly("sat", 1u << 1, t0);
  uint16_t prev_eff = 0;
  for (uint32_t i = 2; i < 65538; ++i) {
    auto ctx = tracker.recordAnomaly("sat", 1u << 0, t0);
    EXPECT_GE(ctx.probing_events_60s, prev_eff) << "Non-monotonic drop at step " << i;
    prev_eff = ctx.probing_events_60s;
  }
  EXPECT_EQ(prev_eff, 65535u);
}

TEST(Wave5StabilityOptTest, SessionRiskTrackerAdversarialLiveKeyFloodO1AndBounded) {
  // Default-scale shard cap (256 per shard = 4096 total) flooded with 40,000 unique live keys.
  // Previously, every insert after full triggered an O(N) full-shard sweepExpiredLocked() scan.
  constexpr size_t kCap = 4096;
  SessionRiskTracker tracker({.window_ms = 60000, .max_sessions_total = kCap});

  const auto start = std::chrono::steady_clock::now();
  const std::string huge_prefix(512, 'X');
  for (size_t i = 0; i < 40000; ++i) {
    if (i % 10 == 0) {
      tracker.recordAnomaly(huge_prefix + std::to_string(i), 1u, 10000 + (i % 500));
    } else {
      tracker.recordAnomaly("flood_ip_" + std::to_string(i), 1u, 10000 + (i % 500));
    }
  }
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - start)
          .count();

  EXPECT_LE(tracker.activeSessionCount(), kCap);
  // Strictly O(1) bounded eviction should complete 40k inserts well under 5s even under sanitizers.
  EXPECT_LT(elapsed_ms, 5000);
}

// ============================================================================
// 4. L2GrayZoneDispatcher: ABA-Free Single-Probe CAS, Exceptions, Clock Regress
// ============================================================================

class StressL2Client final : public IL2SemanticClient {
public:
  L2InspectResponse inspect(const L2InspectRequest& req, uint32_t) override {
    const uint32_t cur = active_calls.fetch_add(1, std::memory_order_acq_rel) + 1;
    uint32_t prev_max = max_concurrent.load(std::memory_order_relaxed);
    while (cur > prev_max && !max_concurrent.compare_exchange_weak(prev_max, cur)) {}
    total_calls.fetch_add(1, std::memory_order_relaxed);

    if (throw_on_call.load(std::memory_order_acquire)) {
      active_calls.fetch_sub(1, std::memory_order_acq_rel);
      throw std::runtime_error("simulated L2 transport exception");
    }

    if (hold_in_flight.load(std::memory_order_acquire) &&
        (req.request_id == "slow" || req.request_id == "probe")) {
      entered_hold.store(true, std::memory_order_release);
      while (hold_in_flight.load(std::memory_order_acquire)) {
        std::this_thread::yield();
      }
      if (req.request_id == "slow") {
        active_calls.fetch_sub(1, std::memory_order_acq_rel);
        return L2InspectResponse{L2CallStatus::Ok, L2Action::Allow, 0.1f, 1000, "ok"};
      }
    }

    const L2CallStatus st = status_to_return.load(std::memory_order_acquire);
    active_calls.fetch_sub(1, std::memory_order_acq_rel);
    return L2InspectResponse{st, L2Action::Allow, 0.1f, 1000, "ok"};
  }

  std::atomic<uint32_t> active_calls{0};
  std::atomic<uint32_t> max_concurrent{0};
  std::atomic<uint32_t> total_calls{0};
  std::atomic<bool> throw_on_call{false};
  std::atomic<bool> hold_in_flight{false};
  std::atomic<bool> entered_hold{false};
  std::atomic<L2CallStatus> status_to_return{L2CallStatus::Ok};
};

TEST(Wave5StabilityOptTest, L2DispatcherSingleProbeAbaImmunity8Threads) {
  StressL2Client client;
  client.status_to_return.store(L2CallStatus::Unavailable, std::memory_order_release);

  L2DispatcherConfig cfg;
  cfg.failure_threshold = 2;
  cfg.cooldown_ms = 100;
  cfg.failure_policy = L2FailurePolicy::FailOpenToL1;
  L2GrayZoneDispatcher dispatcher(&client, nullptr, cfg);

  TriEngineInput gray_in;
  gray_in.payload = "{{7*7}}";
  gray_in.preferred_lang = Syntax::SyntaxLang::Template;

  // Trip circuit Open at t = 1000.
  (void)dispatcher.adjudicate(gray_in, "r1", "/t", "p", {}, 1000);
  (void)dispatcher.adjudicate(gray_in, "r2", "/t", "p", {}, 1000);
  ASSERT_EQ(dispatcher.circuitState(1050), CircuitState::Open);

  // Run 40 rounds where 8 threads simultaneously race at the exact cooldown boundary.
  // In each round, the probe fails immediately and re-opens the circuit at `round_ts`.
  // With epoch-tagged CAS (ABA-immune), STRICTLY ONE thread per round may call client.inspect()!
  for (uint64_t round = 1; round <= 40; ++round) {
    const uint64_t round_ts = 1000 + round * 100;
    const uint32_t before = client.total_calls.load(std::memory_order_acquire);
    client.max_concurrent.store(0, std::memory_order_release);

    std::atomic<uint32_t> ready{0};
    std::atomic<bool> go{false};
    std::vector<std::thread> threads;
    threads.reserve(8);
    for (int t = 0; t < 8; ++t) {
      threads.emplace_back([&]() {
        ready.fetch_add(1, std::memory_order_acq_rel);
        while (!go.load(std::memory_order_acquire)) {
          std::this_thread::yield();
        }
        auto v = dispatcher.adjudicate(gray_in, "race", "/t", "p", {}, round_ts);
        EXPECT_TRUE(v.l2_fallback_used);
      });
    }
    while (ready.load(std::memory_order_acquire) < 8) {
      std::this_thread::yield();
    }
    go.store(true, std::memory_order_release);
    for (auto& th : threads) th.join();

    const uint32_t calls_this_round = client.total_calls.load(std::memory_order_acquire) - before;
    EXPECT_EQ(calls_this_round, 1u) << "ABA/stampede detected in round " << round;
    EXPECT_LE(client.max_concurrent.load(std::memory_order_acquire), 1u);
    EXPECT_EQ(dispatcher.circuitState(round_ts + 10), CircuitState::Open);
  }
}

TEST(Wave5StabilityOptTest, L2DispatcherExceptionSafetyResetRaceAndClockRegression) {
  StressL2Client client;
  L2DispatcherConfig cfg;
  cfg.failure_threshold = 2;
  cfg.cooldown_ms = 5000;
  L2GrayZoneDispatcher dispatcher(&client, nullptr, cfg);

  TriEngineInput gray_in;
  gray_in.payload = "{{7*7}}";
  gray_in.preferred_lang = Syntax::SyntaxLang::Template;

  // 1) Throwing client counts as failure and trips circuit Open.
  client.throw_on_call.store(true, std::memory_order_release);
  EXPECT_THROW((void)dispatcher.adjudicate(gray_in, "e1", "/t", "p", {}, 10000), std::runtime_error);
  EXPECT_EQ(dispatcher.circuitState(10000), CircuitState::Closed);
  EXPECT_THROW((void)dispatcher.adjudicate(gray_in, "e2", "/t", "p", {}, 10000), std::runtime_error);
  EXPECT_EQ(dispatcher.circuitState(10000), CircuitState::Open);

  // 2) Throwing during HalfOpen probe MUST re-open circuit cleanly (never jam in HalfOpen!).
  EXPECT_EQ(dispatcher.circuitState(16000), CircuitState::HalfOpen);
  EXPECT_THROW((void)dispatcher.adjudicate(gray_in, "e3", "/t", "p", {}, 16000), std::runtime_error);
  EXPECT_EQ(dispatcher.circuitState(16001), CircuitState::Open);

  // 3) Clock regression:
  //    - Minor jitter (< 5000ms before opened_at=16000) stays Open.
  EXPECT_EQ(dispatcher.circuitState(15950), CircuitState::Open);
  //    - Major backward jump (>= 5000ms before opened_at=16000) allows HalfOpen recovery probe.
  EXPECT_EQ(dispatcher.circuitState(5000), CircuitState::HalfOpen);

  //    - Healthy recovery probe at regressed time closes the circuit.
  client.throw_on_call.store(false, std::memory_order_release);
  client.status_to_return.store(L2CallStatus::Ok, std::memory_order_release);
  auto rec = dispatcher.adjudicate(gray_in, "rec", "/t", "p", {}, 5000);
  EXPECT_FALSE(rec.l2_fallback_used);
  EXPECT_EQ(dispatcher.circuitState(5001), CircuitState::Closed);

  // 4) Slow Closed-state success finishing AFTER other callers tripped Open MUST NOT close circuit.
  client.hold_in_flight.store(true, std::memory_order_release);
  client.entered_hold.store(false, std::memory_order_release);
  std::thread slow_ok([&]() {
    auto v = dispatcher.adjudicate(gray_in, "slow", "/t", "p", {}, 20000);
    EXPECT_FALSE(v.l2_fallback_used);
  });
  while (!client.entered_hold.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }

  // While slow_ok is in-flight, two other requests fail and trip the circuit Open.
  client.status_to_return.store(L2CallStatus::Unavailable, std::memory_order_release);
  (void)dispatcher.adjudicate(gray_in, "f1", "/t", "p", {}, 20005);
  (void)dispatcher.adjudicate(gray_in, "f2", "/t", "p", {}, 20006);
  ASSERT_EQ(dispatcher.circuitState(20010), CircuitState::Open);

  // Release slow_ok (returns Ok): circuit MUST remain Open!
  client.hold_in_flight.store(false, std::memory_order_release);
  slow_ok.join();
  EXPECT_EQ(dispatcher.circuitState(20020), CircuitState::Open);

  // 5) Concurrent resetCircuit() during an in-flight HalfOpen probe: stale probe completion MUST
  //    NOT re-open the freshly reset Closed circuit.
  client.hold_in_flight.store(true, std::memory_order_release);
  client.entered_hold.store(false, std::memory_order_release);
  std::thread stale_probe([&]() {
    auto v = dispatcher.adjudicate(gray_in, "probe", "/t", "p", {}, 30000);
    EXPECT_TRUE(v.l2_fallback_used);
  });
  while (!client.entered_hold.load(std::memory_order_acquire)) {
    std::this_thread::yield();
  }
  EXPECT_EQ(dispatcher.circuitState(30000), CircuitState::HalfOpen);

  // Control plane resets circuit while stale_probe is still blocked in inspect().
  dispatcher.resetCircuit();
  EXPECT_EQ(dispatcher.circuitState(30001), CircuitState::Closed);

  // Release stale_probe (returns Unavailable): stale probe token must NOT re-open fresh Closed!
  client.hold_in_flight.store(false, std::memory_order_release);
  stale_probe.join();
  EXPECT_EQ(dispatcher.circuitState(30002), CircuitState::Closed);
}

// ============================================================================
// 5. EvaluationBudget: Overflow-Free TimePoints, Clock Regression, Move Metrics
// ============================================================================

TEST(Wave5StabilityOptTest, EvaluationBudgetOverflowClockRegressionAndMoves) {
  // 1) Extreme TimePoint::min() -> TimePoint::max() must NOT trigger signed int64_t overflow UB.
  {
    EvaluationBudgetConfig cfg;
    cfg.max_duration_ns = 1'000'000;
    cfg.clock_check_stride = 1;
    EvaluationBudget budget(cfg);
    budget.start(EvaluationBudget::TimePoint::min());
    EXPECT_EQ(budget.elapsedNs(EvaluationBudget::TimePoint::max()),
              std::numeric_limits<uint64_t>::max());
    EXPECT_FALSE(budget.checkTime(EvaluationBudget::TimePoint::max(), 2));
    EXPECT_TRUE(budget.isTripped());
    EXPECT_EQ(budget.tripReason(), BudgetTripReason::TimeLimit);
    EXPECT_EQ(budget.tripPhase(), 2);
  }

  // 2) Clock regression (now < start_time_) returns 0 elapsed and does NOT falsely trip.
  {
    EvaluationBudgetConfig cfg;
    cfg.max_duration_ns = 1'000'000; // 1ms
    cfg.clock_check_stride = 1;
    EvaluationBudget budget(cfg);
    const auto t0 = EvaluationBudget::Clock::now();
    budget.start(t0);
    EXPECT_EQ(budget.elapsedNs(t0 - 10ms), 0u);
    EXPECT_TRUE(budget.consumeAt(1, t0 - 10ms, 1));
    EXPECT_FALSE(budget.isTripped());
    EXPECT_TRUE(budget.consumeAt(1, t0 + 500us, 1));
    EXPECT_FALSE(budget.isTripped());
    EXPECT_FALSE(budget.consumeAt(1, t0 + 2ms, 2));
    EXPECT_TRUE(budget.isTripped());
    EXPECT_EQ(budget.tripReason(), BudgetTripReason::TimeLimit);
  }

  // 3) consumeInner with pending_steps == UINT64_MAX must saturate (never wrap to 0!).
  {
    EvaluationBudgetConfig cfg;
    cfg.max_steps = 100;
    cfg.check_interval_steps_ = 16;
    EvaluationBudget budget(cfg);
    uint64_t pending = std::numeric_limits<uint64_t>::max();
    EXPECT_FALSE(budget.consumeInner(pending, 2));
    EXPECT_EQ(pending, 0u);
    EXPECT_TRUE(budget.isTripped());
    EXPECT_EQ(budget.tripReason(), BudgetTripReason::StepLimit);
  }

  // 4) max_steps == UINT64_MAX still trips cleanly on step addition overflow.
  {
    EvaluationBudgetConfig cfg;
    cfg.max_steps = std::numeric_limits<uint64_t>::max();
    EvaluationBudget budget(cfg);
    EXPECT_TRUE(budget.consume(std::numeric_limits<uint64_t>::max(), 1));
    EXPECT_FALSE(budget.isTripped());
    EXPECT_FALSE(budget.consume(1, 2));
    EXPECT_TRUE(budget.isTripped());
    EXPECT_EQ(budget.tripReason(), BudgetTripReason::StepLimit);
  }

  // 5) Move constructor & move assignment flush metrics exactly once (zero double-counting).
  EvaluationBudgetMetrics metrics;
  {
    EvaluationBudgetConfig cfg;
    cfg.max_steps = 50;
    EvaluationBudget b1(cfg, &metrics);
    EXPECT_TRUE(b1.consume(7));

    EvaluationBudget b2(std::move(b1));
    EXPECT_TRUE(b2.consume(3));

    EvaluationBudget b3(cfg, &metrics);
    EXPECT_TRUE(b3.consume(5));
    b3 = std::move(b2); // flushes b3 (5 steps), takes ownership of b2 (10 steps)
  }
  const auto snap = metrics.snapshot();
  EXPECT_EQ(snap.transactions_checked, 2u);
  EXPECT_EQ(snap.total_steps_consumed, 15u);
}

} // namespace
} // namespace Wge
