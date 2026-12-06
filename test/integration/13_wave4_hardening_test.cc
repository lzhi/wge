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
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <memory>
#include <mutex>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include <gtest/gtest.h>

#include "common/engine_metrics.h"
#include "common/evaluation_budget.h"
#include "common/l2_semantic_bridge.h"
#include "common/session_risk_tracker.h"
#include "common/tri_engine_decision.h"
#include "engine.h"
#include "engine_snapshot.h"
#include "transaction_pool.h"

namespace Wge {
namespace Integration {

using namespace Common;

namespace {

bool isValidUtf8(std::string_view s) noexcept {
  size_t i = 0;
  while (i < s.size()) {
    const unsigned char c = static_cast<unsigned char>(s[i]);
    if (c < 0x80u) {
      ++i;
    } else if ((c & 0xE0u) == 0xC0u) {
      if (i + 1 >= s.size() || (static_cast<unsigned char>(s[i + 1]) & 0xC0u) != 0x80u) {
        return false;
      }
      i += 2;
    } else if ((c & 0xF0u) == 0xE0u) {
      if (i + 2 >= s.size() || (static_cast<unsigned char>(s[i + 1]) & 0xC0u) != 0x80u ||
          (static_cast<unsigned char>(s[i + 2]) & 0xC0u) != 0x80u) {
        return false;
      }
      i += 3;
    } else if ((c & 0xF8u) == 0xF0u) {
      if (i + 3 >= s.size() || (static_cast<unsigned char>(s[i + 1]) & 0xC0u) != 0x80u ||
          (static_cast<unsigned char>(s[i + 2]) & 0xC0u) != 0x80u ||
          (static_cast<unsigned char>(s[i + 3]) & 0xC0u) != 0x80u) {
        return false;
      }
      i += 4;
    } else {
      return false;
    }
  }
  return true;
}

class CapturingL2Client final : public IL2SemanticClient {
public:
  L2InspectResponse next_response{};
  std::atomic<uint32_t> calls{0};
  std::mutex mu;
  std::string last_payload;
  uint32_t last_semantic_mask{0};

  L2InspectResponse inspect(const L2InspectRequest& req, uint32_t /*timeout_ms*/) override {
    calls.fetch_add(1, std::memory_order_relaxed);
    {
      std::lock_guard<std::mutex> lock(mu);
      last_payload.assign(req.canonical_payload);
      last_semantic_mask = req.semantic_signals_mask;
    }
    return next_response;
  }
};

class BarrierProbeL2Client final : public IL2SemanticClient {
public:
  std::atomic<uint32_t> probe_calls{0};
  std::atomic<bool> fail_calls{true};
  std::atomic<bool> block_probe{false};
  std::mutex mu;
  std::condition_variable cv;
  bool probe_entered{false};
  bool release_probe{false};

  L2InspectResponse inspect(const L2InspectRequest& /*req*/, uint32_t /*timeout_ms*/) override {
    probe_calls.fetch_add(1, std::memory_order_acq_rel);
    if (block_probe.load(std::memory_order_acquire)) {
      std::unique_lock<std::mutex> lock(mu);
      probe_entered = true;
      cv.notify_all();
      cv.wait(lock, [&]() { return release_probe; });
    }
    L2InspectResponse resp;
    if (fail_calls.load(std::memory_order_acquire)) {
      resp.status = L2CallStatus::Unavailable;
    } else {
      resp.status = L2CallStatus::Ok;
      resp.action = L2Action::Allow;
      resp.malicious_prob = 0.05f;
      resp.latency_us = 250;
    }
    return resp;
  }
};

// Craft a deterministic gray-zone input (score 20..69) so L2GrayZoneDispatcher always escalates.
TriEngineInput makeGrayZoneInput(std::string_view payload,
                                 FieldType field_type = FieldType::FreeText) {
  TriEngineInput in;
  in.payload = payload;
  in.field_type = field_type;
  in.rule_anomaly_score = 40;
  in.preferred_lang = Syntax::SyntaxLang::Any;
  return in;
}

} // namespace

// ============================================================================
// 1. TransactionPool Engine Snapshot Pinning & PropertyStore Refresh
// ============================================================================

TEST(Wave4HardeningTest, TransactionPoolsPinEngineAcrossSnapshotHotReload) {
  EXPECT_THROW(LocalTransactionPool(std::shared_ptr<const Engine>{}, 4), std::invalid_argument);
  EXPECT_THROW(TransactionPool(std::shared_ptr<const Engine>{}, 4), std::invalid_argument);

  const std::string rules_v1 = R"(
      SecRuleEngine On
      SecRule ARGS:q "@streq ping" "id:4101,phase:1,pass,t:none,setvar:tx.ver=1")";
  const std::string rules_v2 = R"(
      SecRuleEngine On
      SecRule ARGS:q "@streq ping" "id:4101,phase:1,pass,t:none,setvar:tx.ver=2")";

  EngineSnapshotManager manager;
  ASSERT_TRUE(manager.reloadFromDirectives(rules_v1).has_value());

  std::shared_ptr<const Engine> snap_v1 = manager.load();
  ASSERT_NE(snap_v1, nullptr);
  LocalTransactionPool local_pool(snap_v1, 4);
  TransactionPool shared_pool(snap_v1, 4);
  snap_v1.reset();

  // Hot-reload v2 and clear manager's reference to v1; pools & leases must keep v1 alive safely.
  ASSERT_TRUE(manager.reloadFromDirectives(rules_v2).has_value());
  EXPECT_EQ(manager.version(), 2u);
  ASSERT_NE(local_pool.pinnedEngine(), nullptr);
  ASSERT_NE(shared_pool.pinnedEngine(), nullptr);

  {
    auto tx1 = local_pool.acquire();
    ASSERT_TRUE(static_cast<bool>(tx1));
    EXPECT_EQ(tx1.pinnedEngine(), local_pool.pinnedEngine());
    tx1->processUri("/health?q=ping", "GET", "1.1");
    tx1->processRequestHeaders(nullptr, nullptr, 0);
    ASSERT_TRUE(tx1->hasVariable("", "ver"));
    EXPECT_EQ(std::get<int64_t>(tx1->getVariable("", "ver")), 1);
  }
  EXPECT_EQ(local_pool.size(), 1u);

  {
    auto tx2 = shared_pool.acquire();
    ASSERT_TRUE(static_cast<bool>(tx2));
    EXPECT_EQ(tx2.pinnedEngine(), shared_pool.pinnedEngine());
    tx2->processUri("/health?q=ping", "GET", "1.1");
    tx2->processRequestHeaders(nullptr, nullptr, 0);
    ASSERT_TRUE(tx2->hasVariable("", "ver"));
    EXPECT_EQ(std::get<int64_t>(tx2->getVariable("", "ver")), 1);
  }
  EXPECT_EQ(shared_pool.size(), 1u);
}

TEST(Wave4HardeningTest, TransactionResetAndPoolsObservePropertyStoreUpdates) {
  Engine engine(spdlog::level::off);
  ASSERT_TRUE(engine.load("SecRuleEngine On").has_value());
  engine.init();

  EXPECT_FALSE(engine.hasPropertyStore());
  EXPECT_EQ(engine.propertyStoreSnapshot(), nullptr);

  LocalTransactionPool local_pool(engine, 4);
  TransactionPool shared_pool(engine, 4);

  // Warm both pools BEFORE any PropertyStore is installed.
  {
    auto tx_l = local_pool.acquire();
    auto tx_s = shared_pool.acquire();
    EXPECT_EQ(tx_l->propertyTree(), nullptr);
    EXPECT_EQ(tx_s->propertyTree(), nullptr);
  }
  ASSERT_EQ(local_pool.size(), 1u);
  ASSERT_EQ(shared_pool.size(), 1u);

  // Dynamically install PropertyStore v1 while idle transactions are already sitting in pools.
  auto upd1 = engine.updatePropertyStore(R"({"tenant": "alpha", "tier": 1})");
  ASSERT_TRUE(upd1.has_value()) << upd1.error();
  EXPECT_TRUE(engine.hasPropertyStore());
  EXPECT_NE(engine.propertyStoreSnapshot(), nullptr);

  {
    auto tx_l = local_pool.acquire();
    EXPECT_EQ(local_pool.hits(), 1u);
    ASSERT_NE(tx_l->propertyTree(), nullptr);
    EXPECT_EQ(std::get<std::string_view>(tx_l->propertyTree()->get_child("tenant").data()),
              "alpha");
    EXPECT_EQ(std::get<int64_t>(tx_l->propertyTree()->get_child("tier").data()), 1);

    auto tx_s = shared_pool.acquire();
    EXPECT_EQ(shared_pool.hits(), 1u);
    ASSERT_NE(tx_s->propertyTree(), nullptr);
    EXPECT_EQ(std::get<std::string_view>(tx_s->propertyTree()->get_child("tenant").data()),
              "alpha");

    // Update to v2 and verify explicit Transaction::reset() picks it up immediately.
    auto upd2 = engine.updatePropertyStore(R"({"tenant": "beta", "tier": 2})");
    ASSERT_TRUE(upd2.has_value()) << upd2.error();
    tx_l->reset();
    ASSERT_NE(tx_l->propertyTree(), nullptr);
    EXPECT_EQ(std::get<std::string_view>(tx_l->propertyTree()->get_child("tenant").data()), "beta");
    EXPECT_EQ(std::get<int64_t>(tx_l->propertyTree()->get_child("tier").data()), 2);
  }
}

// ============================================================================
// 2. L2GrayZoneDispatcher Hardening (UTF-8 Truncation, 64-bit SLA, Single-Probe)
// ============================================================================

TEST(Wave4HardeningTest, L2Utf8SafeTruncationCanonicalPayloadAndWideTimeout) {
  // Verify multi-byte UTF-8 boundaries are never split across 2-, 3-, and 4-byte codepoints.
  const std::string mixed = std::string("a") + "\xc3\xa9" + "\xe4\xb8\xad" + "\xf0\x9f\x9a\x80" +
                            "z"; // 1 + 2 + 3 + 4 + 1 = 11 bytes
  for (size_t cap = 0; cap <= mixed.size() + 2; ++cap) {
    const std::string_view cut = l2_detail::truncateUtf8Safe(mixed, cap);
    EXPECT_LE(cut.size(), cap);
    EXPECT_TRUE(isValidUtf8(cut)) << "Invalid UTF-8 at cap=" << cap;
  }
  EXPECT_EQ(l2_detail::truncateUtf8Safe(mixed, 2), "a");
  EXPECT_EQ(l2_detail::truncateUtf8Safe(mixed, 3), std::string("a\xc3\xa9"));
  EXPECT_EQ(l2_detail::truncateUtf8Safe(mixed, 5), std::string("a\xc3\xa9"));
  EXPECT_EQ(l2_detail::truncateUtf8Safe(mixed, 6), std::string("a\xc3\xa9\xe4\xb8\xad"));
  EXPECT_EQ(l2_detail::truncateUtf8Safe(mixed, 9), std::string("a\xc3\xa9\xe4\xb8\xad"));
  EXPECT_EQ(l2_detail::truncateUtf8Safe(mixed, 10),
            std::string("a\xc3\xa9\xe4\xb8\xad\xf0\x9f\x9a\x80"));

  // Verify L2GrayZoneDispatcher canonicalizes payloads, truncates on UTF-8 boundary, handles
  // timeout_ms > UINT32_MAX / 1000 without uint32 overflow, and forwards semantic signal bits.
  CapturingL2Client client;
  client.next_response.status = L2CallStatus::Ok;
  client.next_response.action = L2Action::Allow;
  client.next_response.malicious_prob = 0.1f;
  client.next_response.latency_us = 100;

  EngineMetrics metrics;
  L2DispatcherConfig cfg;
  cfg.timeout_ms = 5000000u; // Would overflow uint32_t if multiplied by 1000 in 32-bit!
  cfg.max_candidate_bytes = 35;

  L2GrayZoneDispatcher dispatcher(&client, &metrics, cfg);
  // Double-encoded SQL-ish gray-zone text in FreeText field with trailing 3-byte UTF-8 chars.
  const std::string raw = "%53%45%4c%45%43%54%20*%20FROM%20users%20\xe4\xb8\xad\xe6\x96\x87\xe4\xb8\xad\xe6\x96\x87\xe4\xb8\xad\xe6\x96\x87";
  TriEngineInput in = makeGrayZoneInput(raw, FieldType::FreeText);
  TriEngineConfig tri_cfg;
  tri_cfg.gray_zone_low = 1; // Ensure moderate FreeText scores route to gray zone for this check
  tri_cfg.block_threshold = 99;
  tri_cfg.syntax_breakout_shortcircuit = 101;

  FinalInlineVerdict v = dispatcher.adjudicate(in, "req-1", "/comments", "body", tri_cfg, 1000);
  ASSERT_TRUE(v.escalated_to_l2);
  EXPECT_FALSE(v.l2_fallback_used);
  EXPECT_EQ(v.l2_response.status, L2CallStatus::Ok);
  EXPECT_EQ(client.calls.load(), 1u);
  EXPECT_LE(client.last_payload.size(), 35u);
  EXPECT_TRUE(isValidUtf8(client.last_payload));
  EXPECT_NE(client.last_payload.find("SELECT"), std::string::npos);
}

TEST(Wave4HardeningTest, L2CircuitBreakerSingleProbeStampedeGuard) {
  BarrierProbeL2Client client;
  EngineMetrics metrics;
  L2DispatcherConfig cfg;
  cfg.failure_threshold = 2;
  cfg.cooldown_ms = 500;
  cfg.failure_policy = L2FailurePolicy::FailOpenToL1;

  L2GrayZoneDispatcher dispatcher(&client, &metrics, cfg);
  TriEngineConfig tri_cfg;
  tri_cfg.gray_zone_low = 1;
  tri_cfg.block_threshold = 99;
  tri_cfg.syntax_breakout_shortcircuit = 101;
  const TriEngineInput in = makeGrayZoneInput("SELECT * FROM users WHERE name='a'", FieldType::FreeText);

  // Trip the breaker with 2 failures at t=1000.
  auto v1 = dispatcher.adjudicate(in, "r1", "/r", "f", tri_cfg, 1000);
  auto v2 = dispatcher.adjudicate(in, "r2", "/r", "f", tri_cfg, 1000);
  EXPECT_TRUE(v1.l2_fallback_used);
  EXPECT_TRUE(v2.l2_fallback_used);
  EXPECT_EQ(dispatcher.circuitState(1100), CircuitState::Open);
  EXPECT_EQ(client.probe_calls.load(), 2u);

  // Cooldown elapses at t=2000; launch 8 threads simultaneously while the single probe blocks.
  client.probe_calls.store(0);
  client.fail_calls.store(false);
  client.block_probe.store(true);

  std::atomic<uint32_t> circuit_open_rejections{0};
  std::atomic<uint32_t> ok_probes{0};
  std::vector<std::thread> workers;
  workers.reserve(8);
  for (int i = 0; i < 8; ++i) {
    workers.emplace_back([&]() {
      auto v = dispatcher.adjudicate(in, "probe", "/r", "f", tri_cfg, 2000);
      if (v.l2_response.status == L2CallStatus::CircuitOpen) {
        circuit_open_rejections.fetch_add(1, std::memory_order_relaxed);
      } else if (v.l2_response.status == L2CallStatus::Ok) {
        ok_probes.fetch_add(1, std::memory_order_relaxed);
      }
    });
  }

  // Wait until the single winning probe enters client.inspect(), let peers hit the gate, then release.
  {
    std::unique_lock<std::mutex> lock(client.mu);
    client.cv.wait(lock, [&]() { return client.probe_entered; });
  }
  std::this_thread::sleep_for(std::chrono::milliseconds(15));
  EXPECT_EQ(client.probe_calls.load(), 1u);
  {
    std::lock_guard<std::mutex> lock(client.mu);
    client.release_probe = true;
  }
  client.cv.notify_all();

  for (auto& th : workers) {
    th.join();
  }

  EXPECT_EQ(client.probe_calls.load(), 1u);
  EXPECT_EQ(ok_probes.load(), 1u);
  EXPECT_EQ(circuit_open_rejections.load(), 7u);
  EXPECT_EQ(dispatcher.circuitState(2001), CircuitState::Closed);
}

// ============================================================================
// 3. SessionRiskTracker Anti-DoS Key Cap, Exact Limit & Concurrent TSan Stress
// ============================================================================

TEST(Wave4HardeningTest, SessionRiskTrackerOversizedKeysExactCapAndExpiryReclaim) {
  // 1) Oversized 256KB session key must normalize into bounded digest and round-trip accurately.
  SessionRiskTracker tracker({.window_ms = 5000, .max_sessions_total = 10});
  EXPECT_EQ(tracker.maxSessionsTotal(), 10u);

  const std::string huge_key_a = std::string(256 * 1024, 'A') + "_tail1";
  const std::string huge_key_b = std::string(256 * 1024, 'A') + "_tail2";
  tracker.recordAnomaly(huge_key_a, 1u << 0, 1000);
  tracker.recordAnomaly(huge_key_a, 1u << 1, 1001);
  tracker.recordHttpStatus(huge_key_b, 500, 1002);

  const SessionRiskContext ctx_a = tracker.snapshot(huge_key_a, 1500);
  const SessionRiskContext ctx_b = tracker.snapshot(huge_key_b, 1500);
  EXPECT_GE(ctx_a.probing_events_60s, 4u); // 2 events + 2 multi-category bonus
  EXPECT_EQ(ctx_a.error_oracle_count, 0u);
  EXPECT_EQ(ctx_b.error_oracle_count, 1u);
  EXPECT_EQ(ctx_b.probing_events_60s, 0u);

  // 2) Exact global cap enforcement (both < 16 shards and non-multiple of 16).
  for (size_t cap : {size_t{10}, size_t{50}}) {
    SessionRiskTracker capped({.window_ms = 60000, .max_sessions_total = cap});
    for (size_t i = 0; i < 400; ++i) {
      capped.recordAnomaly("sess_" + std::to_string(i), 1u, 1000);
    }
    EXPECT_LE(capped.activeSessionCount(), cap);
  }

  // 3) Expired entries are reclaimed before evicting live sessions, and purgeExpired() cleans up.
  SessionRiskTracker exp_tracker({.window_ms = 5000, .max_sessions_total = 16});
  for (int i = 0; i < 16; ++i) {
    exp_tracker.recordAnomaly("old_" + std::to_string(i), 1u, 1000);
  }
  // Insert a fresh session later at t=4500.
  exp_tracker.recordAnomaly("live_keep", 1u, 4500);
  // At t=6500, all old_* entries are expired (6500 - 1000 >= 5000) while live_keep is valid.
  const size_t purged = exp_tracker.purgeExpired(6500);
  EXPECT_GE(purged, 1u);
  EXPECT_EQ(exp_tracker.snapshot("live_keep", 6500).probing_events_60s, 1u);
  EXPECT_EQ(exp_tracker.activeSessionCount(), 1u);
}

TEST(Wave4HardeningTest, SessionRiskTrackerConcurrent8Threads) {
  SessionRiskTracker tracker({.window_ms = 10000, .max_sessions_total = 128});
  std::vector<std::thread> threads;
  threads.reserve(8);
  for (int t = 0; t < 8; ++t) {
    threads.emplace_back([&, t]() {
      for (int i = 0; i < 200; ++i) {
        const uint64_t now = 1000 + static_cast<uint64_t>(i * 10);
        const std::string key = "worker_" + std::to_string((t * 31 + i) % 160);
        tracker.recordAnomaly(key, static_cast<uint16_t>(1u << (i % 4)), now);
        tracker.recordHttpStatus(key, (i % 3 == 0) ? 500 : 200, now);
        tracker.recordObjectAccess(key, 0x1234ULL, static_cast<uint64_t>(i), now);
        (void)tracker.snapshot(key, now);
        if (i % 50 == 0) {
          (void)tracker.purgeExpired(now);
        }
      }
    });
  }
  for (auto& th : threads) {
    th.join();
  }
  EXPECT_LE(tracker.activeSessionCount(), 128u);
}

// ============================================================================
// 4. Tri-Engine Operators Charge EvaluationBudget Directly
// ============================================================================

TEST(Wave4HardeningTest, TriEngineOperatorsRespectEvaluationBudgetAndNegation) {
  auto run_budget_test = [](const std::string& rule_line, uint64_t max_steps,
                            BudgetExceededPolicy policy, bool& out_allowed, bool& out_tripped,
                            uint64_t& out_steps, bool& out_side_effect) {
    Engine engine(spdlog::level::off);
    ASSERT_TRUE(engine.load("SecRuleEngine On\n" + rule_line).has_value());
    EvaluationBudgetConfig budget_cfg;
    budget_cfg.max_steps = max_steps;
    budget_cfg.check_interval_steps_ = 64; // Larger than arg count so operator charging MUST trigger
    budget_cfg.policy = policy;
    engine.setEvaluationBudget(budget_cfg);
    engine.init();

    auto tx = engine.makeTransaction();
    std::string uri = "/budget?";
    for (int i = 0; i < 12; ++i) {
      if (i > 0) uri.push_back('&');
      uri += "p" + std::to_string(i) + "=hello_world_" + std::to_string(i);
    }
    tx->processUri(uri, "GET", "1.1");
    out_allowed = tx->processRequestHeaders(nullptr, nullptr, 0);
    out_tripped = tx->evaluationBudget().isTripped();
    out_steps = tx->evaluationBudget().stepsConsumed();
    out_side_effect = tx->hasVariable("", "fired");
  };

  bool allowed = true;
  bool tripped = false;
  uint64_t steps = 0;
  bool side_effect = false;

  // @syntaxAst charges budget directly across multi-arg ARGS -> trips cleanly (FailOpen allows).
  run_budget_test(
      R"(SecRule ARGS "@syntaxAst any:70" "id:4201,phase:1,deny,status:403,t:none")", 3,
      BudgetExceededPolicy::FailOpen, allowed, tripped, steps, side_effect);
  EXPECT_TRUE(tripped);
  EXPECT_GE(steps, 4u);
  EXPECT_TRUE(allowed);

  // @semanticScore under FailClosed trips and blocks (processRequestHeaders returns false).
  run_budget_test(
      R"(SecRule ARGS "@semanticScore any:70" "id:4202,phase:1,deny,status:403,t:none")", 3,
      BudgetExceededPolicy::FailClosed, allowed, tripped, steps, side_effect);
  EXPECT_TRUE(tripped);
  EXPECT_GE(steps, 4u);
  EXPECT_FALSE(allowed);

  // @detectDlp trips cleanly under FailOpen.
  run_budget_test(
      R"(SecRule ARGS "@detectDlp any:1" "id:4203,phase:1,deny,status:403,t:none")", 3,
      BudgetExceededPolicy::FailOpen, allowed, tripped, steps, side_effect);
  EXPECT_TRUE(tripped);
  EXPECT_GE(steps, 4u);
  EXPECT_TRUE(allowed);

  // Negated !@syntaxAst tripping on the very first arg (max_steps=1 consumed at rule entry ->
  // operator step 2 trips) must NOT spuriously fire matched actions or deny under FailOpen!
  run_budget_test(
      R"(SecRule ARGS "!@syntaxAst any:100" "id:4204,phase:1,deny,status:403,t:none,setvar:tx.fired=1")",
      1, BudgetExceededPolicy::FailOpen, allowed, tripped, steps, side_effect);
  EXPECT_TRUE(tripped);
  EXPECT_TRUE(allowed);
  EXPECT_FALSE(side_effect);
}

} // namespace Integration
} // namespace Wge
