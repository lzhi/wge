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
#include <string>
#include <string_view>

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
  std::string_view canonical_payload; // Bounded <= max_candidate_bytes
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

/**
 * Lock-free circuit-breaker dispatcher that connects WGE's inline TriEngineDecisionMatrix to an
 * external Envoy ext_proc L2 ONNX Semantic Sidecar.
 *
 * - 95%+ traffic (PassFast / BlockHighConfidence / ShadowAudit) never touches L2.
 * - Only GrayZoneEscalateL2 traffic (1-5%) calls IL2SemanticClient with bounded candidate bytes
 *   and strict timeout_ms.
 * - Automatically updates EngineMetrics counters and trips/recovers a lock-free circuit breaker
 *   (Closed -> Open -> HalfOpen -> Closed) so L2 hiccups never cascade into proxy outages.
 */
class L2GrayZoneDispatcher final {
public:
  explicit L2GrayZoneDispatcher(IL2SemanticClient* client = nullptr,
                                EngineMetrics* metrics = nullptr,
                                L2DispatcherConfig cfg = {}) noexcept
      : client_(client), metrics_(metrics), cfg_(cfg) {}

  [[nodiscard]] static uint64_t nowMs() noexcept {
    return static_cast<uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(
                                     std::chrono::steady_clock::now().time_since_epoch())
                                     .count());
  }

  [[nodiscard]] CircuitState circuitState(uint64_t now_ms = nowMs()) const noexcept {
    const uint8_t s = circuit_state_.load(std::memory_order_acquire);
    if (s == static_cast<uint8_t>(CircuitState::Open)) {
      const uint64_t opened_at = opened_at_ms_.load(std::memory_order_acquire);
      if (now_ms >= opened_at && (now_ms - opened_at) >= cfg_.cooldown_ms) {
        return CircuitState::HalfOpen;
      }
      return CircuitState::Open;
    }
    return static_cast<CircuitState>(s);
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

    // Gray Zone (Score 20..69): escalate to L2 ONNX Sidecar under circuit breaker
    final_verdict.escalated_to_l2 = true;
    if (metrics_ != nullptr) {
      metrics_->recordGrayZoneEscalated();
    }

    if (client_ == nullptr) {
      return applyFallback(final_verdict, L2CallStatus::Unavailable);
    }

    const CircuitState state = circuitState(now_ms);
    if (state == CircuitState::Open) {
      return applyFallback(final_verdict, L2CallStatus::CircuitOpen);
    }

    L2InspectRequest req;
    req.request_id = request_id;
    req.route_id = route_id;
    req.field_name = field_name;
    req.canonical_payload = in.payload.size() > cfg_.max_candidate_bytes
                                ? in.payload.substr(0, cfg_.max_candidate_bytes)
                                : in.payload;
    req.field_type = in.field_type;
    req.target_model = d.l2_model;
    req.l1_fused_score = d.fused_score;
    req.evasion_layers = d.syntax.evasion_depth;
    req.syntax_context = d.syntax.context;
    req.syntax_flags = d.syntax.ast_flags;
    req.semantic_signals_mask = d.semantic.sqli.signals_mask | d.semantic.xss.signals_mask |
                                d.semantic.cmd_injection.signals_mask |
                                d.semantic.prompt_injection.signals_mask |
                                d.semantic.mcp_tool_abuse.signals_mask;
    req.session_ctx = in.session;

    L2InspectResponse resp = client_->inspect(req, cfg_.timeout_ms);
    final_verdict.l2_response = resp;

    // Enforce hard latency SLA even if transport returned late
    if (resp.status == L2CallStatus::Ok && resp.latency_us > cfg_.timeout_ms * 1000u) {
      resp.status = L2CallStatus::Timeout;
      final_verdict.l2_response.status = L2CallStatus::Timeout;
    }

    if (resp.status != L2CallStatus::Ok) {
      onFailure(now_ms);
      return applyFallback(final_verdict, resp.status);
    }

    // Healthy L2 response -> reset circuit breaker cleanly
    onSuccess();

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
    circuit_state_.store(static_cast<uint8_t>(CircuitState::Closed), std::memory_order_release);
    opened_at_ms_.store(0, std::memory_order_release);
  }

private:
  FinalInlineVerdict applyFallback(FinalInlineVerdict& v, L2CallStatus reason) noexcept {
    v.l2_fallback_used = true;
    v.async_mirror_audit = true;
    v.l2_response.status = reason;
    if (metrics_ != nullptr) {
      metrics_->recordL2TimeoutFallback();
    }
    if (cfg_.failure_policy == L2FailurePolicy::FailClosed) {
      v.action = L2Action::Block;
    } else {
      // FailOpenToL1: gray-zone (<70) allows inline and logs to mirror control plane
      v.action = L2Action::Allow;
    }
    return v;
  }

  void onSuccess() noexcept {
    consecutive_failures_.store(0, std::memory_order_relaxed);
    circuit_state_.store(static_cast<uint8_t>(CircuitState::Closed), std::memory_order_release);
  }

  void onFailure(uint64_t now_ms) noexcept {
    const uint32_t fails = consecutive_failures_.fetch_add(1, std::memory_order_relaxed) + 1;
    if (fails >= cfg_.failure_threshold) {
      opened_at_ms_.store(now_ms, std::memory_order_release);
      circuit_state_.store(static_cast<uint8_t>(CircuitState::Open), std::memory_order_release);
    }
  }

  IL2SemanticClient* client_{nullptr};
  EngineMetrics* metrics_{nullptr};
  L2DispatcherConfig cfg_{};
  std::atomic<uint32_t> consecutive_failures_{0};
  std::atomic<uint8_t> circuit_state_{static_cast<uint8_t>(CircuitState::Closed)};
  std::atomic<uint64_t> opened_at_ms_{0};
};

} // namespace Common
} // namespace Wge
