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
#include <chrono>
#include <cstdint>
#include <limits>
#include <string>
#include <string_view>

#include "auto_canonicalize.h"
#include "engine_metrics.h"
#include "tri_engine_decision.h"

namespace Wge {
namespace Common {

enum class L2Action : uint8_t {
  Allow = 0,
  Block = 1,
  Challenge = 2,
  Redact = 3,
};

enum class L2FailurePolicy : uint8_t {
  FailOpenToL1 = 0, // Fallback to L1 fused score (allow gray zone, mark async mirror audit)
  FailClosed = 1,   // Strict mode for financial / MCP write routes: block on L2 unavailability
};

enum class L2CallStatus : uint8_t {
  Ok = 0,
  Timeout = 1,
  Unavailable = 2,
  CircuitOpen = 3,
};

enum class CircuitState : uint8_t {
  Closed = 0,
  Open = 1,
  HalfOpen = 2,
};

struct L2InspectRequest {
  std::string_view request_id;
  std::string_view route_id;
  std::string_view field_name;
  std::string_view canonical_payload; // Canonicalized & UTF-8-safely bounded <= max_candidate_bytes
  FieldType field_type{FieldType::Any};
  L2ModelTarget target_model{L2ModelTarget::WebObfuscationDeberta};
  uint8_t l1_fused_score{0};
  uint8_t evasion_layers{0};
  Syntax::ExecutionContext syntax_context{Syntax::ExecutionContext::PureData};
  uint32_t syntax_flags{0};
  uint32_t semantic_signals_mask{0};
  SessionRiskContext session_ctx{};
};

struct L2InspectResponse {
  L2CallStatus status{L2CallStatus::Ok};
  L2Action action{L2Action::Allow};
  float malicious_prob{0.0f};
  uint32_t latency_us{0};
  std::string threat_label;
};

/**
 * Transport-agnostic interface implemented by Envoy ext_proc / gRPC ONNX client.
 */
class IL2SemanticClient {
public:
  virtual ~IL2SemanticClient() = default;
  virtual L2InspectResponse inspect(const L2InspectRequest& req, uint32_t timeout_ms) = 0;
};

struct L2DispatcherConfig {
  uint32_t timeout_ms{15};
  uint32_t failure_threshold{5};      // Consecutive errors/timeouts to trip circuit breaker
  uint64_t cooldown_ms{10000};        // Time before Open -> HalfOpen probe
  size_t max_candidate_bytes{1024};   // Payload cap sent to L2 ONNX sidecar
  float block_prob_threshold{0.75f};  // Minimum L2 malicious_prob to enforce Block
  L2FailurePolicy failure_policy{L2FailurePolicy::FailOpenToL1};
};

struct FinalInlineVerdict {
  L2Action action{L2Action::Allow};
  bool escalated_to_l2{false};
  bool l2_fallback_used{false};
  bool async_mirror_audit{false};
  TriEngineDecision l1_decision{};
  L2InspectResponse l2_response{};
};

namespace l2_detail {

/**
 * Truncate a UTF-8 string view to at most `max_bytes` without splitting a multi-byte UTF-8
 * codepoint (prevents invalid UTF-8 errors in proto3 `string` fields over Envoy ext_proc/gRPC).
 */
[[nodiscard]] inline std::string_view truncateUtf8Safe(std::string_view s,
                                                       size_t max_bytes) noexcept {
  if (s.size() <= max_bytes) {
    return s;
  }
  if (max_bytes == 0) {
    return {};
  }

  size_t cut = max_bytes;
  size_t back = 0;
  while (cut > 0 && back < 3 && (static_cast<unsigned char>(s[cut - 1]) & 0xC0u) == 0x80u) {
    --cut;
    ++back;
  }
  if (cut == 0) {
    return {};
  }

  const unsigned char lead = static_cast<unsigned char>(s[cut - 1]);
  size_t expected_len = 1;
  if ((lead & 0x80u) == 0) {
    expected_len = 1;
  } else if ((lead & 0xE0u) == 0xC0u) {
    expected_len = 2;
  } else if ((lead & 0xF0u) == 0xE0u) {
    expected_len = 3;
  } else if ((lead & 0xF8u) == 0xF0u) {
    expected_len = 4;
  } else {
    // Non-UTF-8 stray byte at boundary: fall back to raw byte cap.
    return s.substr(0, max_bytes);
  }

  const size_t available = max_bytes - (cut - 1);
  if (available < expected_len) {
    return s.substr(0, cut - 1);
  }
  return s.substr(0, max_bytes);
}

} // namespace l2_detail

/**
 * Lock-free circuit-breaker dispatcher that connects WGE's inline TriEngineDecisionMatrix to an
 * external Envoy ext_proc L2 ONNX Semantic Sidecar.
 *
 * - 95%+ traffic (PassFast / BlockHighConfidence / ShadowAudit) never touches L2.
 * - Only GrayZoneEscalateL2 traffic (1-5%) calls IL2SemanticClient with canonicalized, UTF-8-safe
 *   bounded candidate bytes and strict timeout_ms.
 * - Uses an atomic CAS single-probe gate on Open -> HalfOpen so recovering L2 sidecars are never
 *   stampeded by concurrent Envoy worker threads.
 */
class L2GrayZoneDispatcher final {
public:
  explicit L2GrayZoneDispatcher(IL2SemanticClient* client = nullptr,
                                EngineMetrics* metrics = nullptr,
                                L2DispatcherConfig cfg = {}) noexcept
      : client_(client), metrics_(metrics), cfg_(cfg) {}

  [[nodiscard]] static uint64_t nowMs() noexcept {
    const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                        std::chrono::steady_clock::now().time_since_epoch())
                        .count();
    return ms > 0 ? static_cast<uint64_t>(ms) : 0ULL;
  }

  [[nodiscard]] CircuitState circuitState(uint64_t now_ms = nowMs()) const noexcept {
    for (;;) {
      const uint64_t raw = cb_state_.load(std::memory_order_acquire);
      const InternalState st = stateOf(raw);
      if (st == InternalState::Closed) {
        return CircuitState::Closed;
      }
      if (st == InternalState::Opening) {
        return CircuitState::Open;
      }
      if (st == InternalState::HalfOpen) {
        return CircuitState::HalfOpen;
      }
      // InternalState::Open: verify opened_at_ms_ belongs to this exact epoch.
      const uint64_t opened_at = opened_at_ms_.load(std::memory_order_acquire);
      if (cb_state_.load(std::memory_order_acquire) != raw) {
        continue;
      }
      return cooldownElapsed(opened_at, now_ms) ? CircuitState::HalfOpen : CircuitState::Open;
    }
  }

  /**
   * Execute full L1 -> (conditional L2 gray-zone) inline adjudication and update EngineMetrics.
   */
  [[nodiscard]] FinalInlineVerdict adjudicate(const TriEngineInput& in,
                                              std::string_view request_id = {},
                                              std::string_view route_id = {},
                                              std::string_view field_name = {},
                                              const TriEngineConfig& tri_cfg = {},
                                              uint64_t now_ms = nowMs()) {
    FinalInlineVerdict final_verdict;
    final_verdict.l1_decision = TriEngineDecisionMatrix::evaluate(in, tri_cfg);
    const auto& d = final_verdict.l1_decision;

    // Record Tier 0 / Tier 2 telemetry
    if (metrics_ != nullptr) {
      if ((d.reason_flags & kReasonContractFastAllow) != 0) {
        metrics_->recordContractFastAllow();
      }
      if ((d.reason_flags & kReasonContractViolation) != 0) {
        metrics_->recordContractViolation();
      }
      if ((d.reason_flags & kReasonSyntaxBreakout) != 0) {
        metrics_->recordSyntaxAstBreakout();
      }
    }

    switch (d.route) {
    case TriEngineRoute::PassFast:
      final_verdict.action = L2Action::Allow;
      return final_verdict;

    case TriEngineRoute::BlockHighConfidence:
      final_verdict.action = L2Action::Block;
      return final_verdict;

    case TriEngineRoute::ShadowAudit:
      final_verdict.action = L2Action::Allow;
      final_verdict.async_mirror_audit = true;
      return final_verdict;

    case TriEngineRoute::GrayZoneEscalateL2:
      break;
    }

    // Gray Zone (Score 20..69): escalate to L2 ONNX Sidecar under single-probe circuit breaker
    final_verdict.escalated_to_l2 = true;
    if (metrics_ != nullptr) {
      metrics_->recordGrayZoneEscalated();
    }

    if (client_ == nullptr) {
      return applyFallback(final_verdict, L2CallStatus::Unavailable, in.shadow_mode);
    }

    // Lock-free epoch-tagged gate:
    // - Closed: pass through with zero CAS contention.
    // - Opening / HalfOpen: reject immediately (single-probe invariant).
    // - Open: verify cooldown against the matching epoch's opened_at_ms_, then allow exactly ONE
    //   worker to claim (epoch + 1, HalfOpen) via CAS (ABA-immune across rapid Open->HalfOpen->Open).
    bool is_half_open_probe = false;
    uint64_t probe_token = 0;
    for (;;) {
      uint64_t raw = cb_state_.load(std::memory_order_acquire);
      const InternalState st = stateOf(raw);
      if (st == InternalState::Closed) {
        break;
      }
      if (st == InternalState::Opening || st == InternalState::HalfOpen) {
        return applyFallback(final_verdict, L2CallStatus::CircuitOpen, in.shadow_mode);
      }
      // InternalState::Open
      const uint64_t opened_at = opened_at_ms_.load(std::memory_order_acquire);
      if (cb_state_.load(std::memory_order_acquire) != raw) {
        // Epoch changed concurrently while reading opened_at_ms_; re-read fresh state.
        continue;
      }
      if (!cooldownElapsed(opened_at, now_ms)) {
        return applyFallback(final_verdict, L2CallStatus::CircuitOpen, in.shadow_mode);
      }
      const uint64_t next_half_open = makeState(epochOf(raw) + 1, InternalState::HalfOpen);
      if (cb_state_.compare_exchange_strong(raw, next_half_open, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
        is_half_open_probe = true;
        probe_token = next_half_open;
        break;
      }
      // CAS lost: if circuit concurrently transitioned to Closed (e.g. resetCircuit), run normally;
      // otherwise another worker claimed the probe or opened a newer epoch -> reject cleanly.
      if (stateOf(raw) == InternalState::Closed) {
        break;
      }
      return applyFallback(final_verdict, L2CallStatus::CircuitOpen, in.shadow_mode);
    }

    // Exception-safe completion guard: if client_->inspect() (or canonicalization) throws, record a
    // failure and release any HalfOpen probe token back to Open so the circuit never jams.
    struct CallCompletionGuard {
      L2GrayZoneDispatcher* self;
      uint64_t ts_ms;
      bool half_open;
      uint64_t token;
      bool completed{false};
      ~CallCompletionGuard() {
        if (!completed) {
          self->onFailure(ts_ms, half_open, token);
        }
      }
    } call_guard{this, now_ms, is_half_open_probe, probe_token, false};

    // Canonicalize gray-zone candidate (zero-alloc fast path when unchanged) and truncate safely
    // on a UTF-8 codepoint boundary so proto3 `string` serialization never fails.
    CanonicalizeConfig canon_cfg;
    canon_cfg.max_output_bytes = std::max<size_t>(cfg_.max_candidate_bytes, 64);
    const size_t max_raw_for_l2 =
        (canon_cfg.max_output_bytes > std::numeric_limits<size_t>::max() / 8)
            ? std::numeric_limits<size_t>::max()
            : std::max<size_t>(canon_cfg.max_output_bytes * 8,
                               tri_cfg.syntax_cfg.max_input_bytes > 0
                                   ? tri_cfg.syntax_cfg.max_input_bytes
                                   : size_t{8192});
    const std::string_view l2_raw =
        in.payload.size() > max_raw_for_l2 ? in.payload.substr(0, max_raw_for_l2) : in.payload;
    const CanonicalizeResult canon = AutoCanonicalize::canonicalize(l2_raw, canon_cfg);
    const std::string_view bounded_canonical =
        l2_detail::truncateUtf8Safe(canon.view(), cfg_.max_candidate_bytes);

    L2InspectRequest req;
    req.request_id = request_id;
    req.route_id = route_id;
    req.field_name = field_name;
    req.canonical_payload = bounded_canonical;
    req.field_type = in.field_type;
    req.target_model = d.l2_model;
    req.l1_fused_score = d.fused_score;
    req.evasion_layers = d.syntax.evasion_depth;
    req.syntax_context = d.syntax.context;
    req.syntax_flags = d.syntax.ast_flags;
    req.semantic_signals_mask =
        d.semantic.sqli.signals_mask | d.semantic.xss.signals_mask |
        d.semantic.cmd_injection.signals_mask | d.semantic.path_traversal.signals_mask |
        d.semantic.ssti.signals_mask | d.semantic.ssrf.signals_mask |
        d.semantic.prompt_injection.signals_mask | d.semantic.mcp_tool_abuse.signals_mask;
    req.session_ctx = in.session;

    L2InspectResponse resp = client_->inspect(req, cfg_.timeout_ms);
    final_verdict.l2_response = resp;

    // Enforce hard latency SLA using 64-bit arithmetic (avoids uint32_t overflow on large timeout).
    const uint64_t timeout_us = static_cast<uint64_t>(cfg_.timeout_ms) * 1000ULL;
    if (resp.status == L2CallStatus::Ok && static_cast<uint64_t>(resp.latency_us) > timeout_us) {
      resp.status = L2CallStatus::Timeout;
      final_verdict.l2_response.status = L2CallStatus::Timeout;
    }

    if (resp.status != L2CallStatus::Ok) {
      onFailure(now_ms, is_half_open_probe, probe_token);
      call_guard.completed = true;
      return applyFallback(final_verdict, resp.status, in.shadow_mode);
    }

    // Healthy L2 response -> reset circuit breaker cleanly
    onSuccess(is_half_open_probe, probe_token);
    call_guard.completed = true;

    if (resp.action == L2Action::Block && resp.malicious_prob >= cfg_.block_prob_threshold) {
      final_verdict.action = in.shadow_mode ? L2Action::Allow : L2Action::Block;
      final_verdict.async_mirror_audit = in.shadow_mode;
      if (metrics_ != nullptr) metrics_->recordL2Block();
    } else if (resp.action == L2Action::Challenge || resp.action == L2Action::Redact) {
      final_verdict.action = in.shadow_mode ? L2Action::Allow : resp.action;
      final_verdict.async_mirror_audit = true;
      if (metrics_ != nullptr) metrics_->recordL2Block();
    } else {
      final_verdict.action = L2Action::Allow;
      if (metrics_ != nullptr) metrics_->recordL2Allow();
    }
    return final_verdict;
  }

  void resetCircuit() noexcept {
    consecutive_failures_.store(0, std::memory_order_relaxed);
    uint64_t raw = cb_state_.load(std::memory_order_acquire);
    for (;;) {
      const uint64_t next_closed = makeState(epochOf(raw) + 1, InternalState::Closed);
      if (cb_state_.compare_exchange_weak(raw, next_closed, std::memory_order_acq_rel,
                                          std::memory_order_acquire)) {
        break;
      }
    }
  }

private:
  enum class InternalState : uint64_t {
    Closed = 0,
    Opening = 1, // Transient single-writer state while publishing opened_at_ms_
    Open = 2,
    HalfOpen = 3,
  };

  static constexpr uint64_t kStateMask = 0x3ULL;

  [[nodiscard]] static constexpr InternalState stateOf(uint64_t raw) noexcept {
    return static_cast<InternalState>(raw & kStateMask);
  }

  [[nodiscard]] static constexpr uint64_t epochOf(uint64_t raw) noexcept { return raw >> 2; }

  [[nodiscard]] static constexpr uint64_t makeState(uint64_t epoch, InternalState st) noexcept {
    return (epoch << 2) | static_cast<uint64_t>(st);
  }

  /**
   * Clock-regression-safe cooldown check:
   * - Normal forward time: elapsed = now_ms - opened_at >= cooldown_ms.
   * - Minor cross-thread jitter (now_ms slightly < opened_at): delta < cooldown_ms -> stays Open.
   * - Major backward clock regression (opened_at - now_ms >= cooldown_ms): allows recovery probe
   *   instead of permanently locking the circuit Open.
   */
  [[nodiscard]] bool cooldownElapsed(uint64_t opened_at, uint64_t now_ms) const noexcept {
    const uint64_t delta = (now_ms >= opened_at) ? (now_ms - opened_at) : (opened_at - now_ms);
    return delta >= cfg_.cooldown_ms;
  }

  FinalInlineVerdict applyFallback(FinalInlineVerdict& v, L2CallStatus reason,
                                   bool shadow_mode) noexcept {
    v.l2_fallback_used = true;
    v.async_mirror_audit = true;
    v.l2_response.status = reason;
    if (metrics_ != nullptr) {
      metrics_->recordL2TimeoutFallback();
    }
    if (cfg_.failure_policy == L2FailurePolicy::FailClosed && !shadow_mode) {
      v.action = L2Action::Block;
    } else {
      // FailOpenToL1 or shadow_mode canary: allow inline and log to mirror control plane
      v.action = L2Action::Allow;
    }
    return v;
  }

  void onSuccess(bool from_half_open, uint64_t probe_token) noexcept {
    if (from_half_open) {
      uint64_t expected = probe_token;
      const uint64_t next_closed = makeState(epochOf(probe_token) + 1, InternalState::Closed);
      if (cb_state_.compare_exchange_strong(expected, next_closed, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
        consecutive_failures_.store(0, std::memory_order_relaxed);
      }
      return;
    }
    // Normal Closed-state success: only reset failure streak while still Closed (never override a
    // concurrently opened circuit from a slow earlier in-flight call).
    if (stateOf(cb_state_.load(std::memory_order_acquire)) == InternalState::Closed) {
      consecutive_failures_.store(0, std::memory_order_relaxed);
    }
  }

  uint32_t saturatingIncrementFailures() noexcept {
    uint32_t cur = consecutive_failures_.load(std::memory_order_relaxed);
    while (cur < std::numeric_limits<uint32_t>::max()) {
      if (consecutive_failures_.compare_exchange_weak(cur, cur + 1, std::memory_order_relaxed,
                                                      std::memory_order_relaxed)) {
        return cur + 1;
      }
    }
    return cur;
  }

  void onFailure(uint64_t now_ms, bool from_half_open, uint64_t probe_token) noexcept {
    const uint32_t fails = saturatingIncrementFailures();
    if (from_half_open) {
      uint64_t expected = probe_token;
      const uint64_t opening = makeState(epochOf(probe_token), InternalState::Opening);
      if (cb_state_.compare_exchange_strong(expected, opening, std::memory_order_acq_rel,
                                            std::memory_order_acquire)) {
        opened_at_ms_.store(now_ms, std::memory_order_release);
        uint64_t opening_expected = opening;
        const uint64_t next_open = makeState(epochOf(probe_token) + 1, InternalState::Open);
        // Fails harmlessly if resetCircuit() concurrently advanced the epoch.
        (void)cb_state_.compare_exchange_strong(opening_expected, next_open,
                                                std::memory_order_acq_rel,
                                                std::memory_order_acquire);
      }
      return;
    }

    const uint32_t threshold = std::max<uint32_t>(1u, cfg_.failure_threshold);
    if (fails < threshold) {
      return;
    }

    uint64_t raw = cb_state_.load(std::memory_order_acquire);
    while (stateOf(raw) == InternalState::Closed) {
      const uint64_t opening = makeState(epochOf(raw), InternalState::Opening);
      if (cb_state_.compare_exchange_weak(raw, opening, std::memory_order_acq_rel,
                                          std::memory_order_acquire)) {
        opened_at_ms_.store(now_ms, std::memory_order_release);
        uint64_t opening_expected = opening;
        const uint64_t next_open = makeState(epochOf(raw) + 1, InternalState::Open);
        (void)cb_state_.compare_exchange_strong(opening_expected, next_open,
                                                std::memory_order_acq_rel,
                                                std::memory_order_acquire);
        return;
      }
    }
  }

  IL2SemanticClient* client_{nullptr};
  EngineMetrics* metrics_{nullptr};
  L2DispatcherConfig cfg_{};
  std::atomic<uint32_t> consecutive_failures_{0};
  std::atomic<uint64_t> cb_state_{makeState(0, InternalState::Closed)};
  std::atomic<uint64_t> opened_at_ms_{0};
};

} // namespace Common
} // namespace Wge
