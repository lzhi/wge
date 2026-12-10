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
#include <cstdint>
#include <string_view>

#include "field_contract.h"
#include "semantic_scorer.h"
#include "syntax/syntax_engine.h"

namespace Wge {
namespace Common {

/**
 * 4-band inline routing verdict produced by TriEngineDecisionMatrix for Envoy inline proxies.
 */
enum class TriEngineRoute : uint8_t {
  PassFast = 0,            // Score < 20 or strict FieldContract::FastAllow (~95% traffic)
  GrayZoneEscalateL2 = 1,  // Score 20..69: route to Envoy ext_proc L2 ONNX sidecar (~1-5% traffic)
  BlockHighConfidence = 2, // Score >= 70 or Tier-1 CVE / FieldViolation / Confirmed AST breakout
  ShadowAudit = 3,         // Canary / audit-only mode (observe without blocking)
};

enum class L2ModelTarget : uint8_t {
  None = 0,
  WebObfuscationDeberta = 1, // Obfuscated SQLi/XSS/CMDi/SSTI gray-zone classifier
  PromptGuardMcp = 2,        // Indirect Prompt Injection / MCP Tool Poisoning classifier
};

enum DecisionReasonFlag : uint32_t {
  kReasonNone = 0,
  kReasonContractFastAllow = 1u << 0,
  kReasonContractViolation = 1u << 1,
  kReasonTier1CveHit = 1u << 2,
  kReasonRuleAnomaly = 1u << 3,
  kReasonSyntaxBreakout = 1u << 4,
  kReasonSyntaxSuspicious = 1u << 5,
  kReasonL1Semantic = 1u << 6,
  kReasonSessionBehavior = 1u << 7,
  kReasonAntiFpCappedToGray = 1u << 8,
  kReasonPromptMcpDomain = 1u << 9,
};

struct SessionRiskContext {
  uint16_t probing_events_60s{0};  // Distinct anomaly hits from same Session/IP in 60s window
  uint16_t error_oracle_count{0};  // Consecutive 4xx/5xx error-probing cycles
  uint16_t id_enum_velocity{0};    // Distinct sequential object IDs accessed in window (BOLA)
};

struct TriEngineInput {
  std::string_view payload;
  FieldType field_type{FieldType::Any};
  ContractVerdict contract_verdict{ContractVerdict::InspectNormal};
  uint8_t rule_anomaly_score{0}; // Normalized 0..100 from SecRule Tier 2 CRS
  bool tier1_cve_hit{false};     // High-confidence path-gated CVE virtual patch hit
  bool shadow_mode{false};       // Audit-only override
  Syntax::SyntaxLang preferred_lang{Syntax::SyntaxLang::Any};
  SessionRiskContext session{};
};

struct TriEngineConfig {
  uint8_t gray_zone_low{20};
  uint8_t block_threshold{70};
  uint8_t anti_fp_gray_cap{55};
  uint8_t syntax_breakout_shortcircuit{85};
  // Fusion weights in 1/100 units (sum to 100 when all three fire)
  uint8_t weight_rule{35};
  uint8_t weight_syntax{45};
  uint8_t weight_l1_semantic{20};
  Syntax::SyntaxConfig syntax_cfg{};
};

struct TriEngineDecision {
  TriEngineRoute route{TriEngineRoute::PassFast};
  L2ModelTarget l2_model{L2ModelTarget::None};
  uint8_t fused_score{0}; // 0..100
  uint32_t reason_flags{kReasonNone};
  Syntax::SyntaxVerdict syntax{};
  SemanticResult semantic{};
};

/**
 * Tri-Engine Collaborative Decision Matrix:
 *   Tier 0: Positive Security (FieldContract / FieldType)
 *   Tier 1: Rule Engine (Tier 1 CVE + Tier 2 Curated CRS Anomaly Score)
 *   Tier 2: Lightweight AST Syntax Engine (SQL / DB-SQL / HTML5-JS / Shell / SSTI / MCP)
 *   Tier 3: L1 Inline Micro-Semantics + Session Behavioral Window -> L2 Gray-Zone Routing
 *
 * Key Anti-FP invariant:
 *   Instead of a naive union (which multiplies false positives), Tier 2 rule-only hits on
 *   FreeText / CodeOrPrompt fields WITHOUT confirmed syntax breakout and WITHOUT evasion layers
 *   are capped at `anti_fp_gray_cap` (55) so they escalate to L2 ONNX rather than false-blocking!
 */
class TriEngineDecisionMatrix final {
public:
  [[nodiscard]] static TriEngineDecision evaluate(const TriEngineInput& in,
                                                  const TriEngineConfig& cfg = {}) {
    TriEngineDecision out;

    // 1. Tier 0 Positive-Security Short-Circuits
    if (in.contract_verdict == ContractVerdict::FastAllow) {
      out.route = TriEngineRoute::PassFast;
      out.fused_score = 0;
      out.reason_flags = kReasonContractFastAllow;
      return out;
    }
    if (in.contract_verdict == ContractVerdict::BlockViolation) {
      out.route = in.shadow_mode ? TriEngineRoute::ShadowAudit : TriEngineRoute::BlockHighConfidence;
      out.fused_score = 100;
      out.reason_flags = kReasonContractViolation;
      return out;
    }

    // 2. Tier 1 High-Confidence Virtual Patch Short-Circuit
    if (in.tier1_cve_hit) {
      out.route = in.shadow_mode ? TriEngineRoute::ShadowAudit : TriEngineRoute::BlockHighConfidence;
      out.fused_score = 100;
      out.reason_flags = kReasonTier1CveHit;
      return out;
    }

    // 3. Domain-Aware Syntax AST & L1 Micro-Semantic Evaluation (single-pass canonicalization
    //    and shared extended AST cache so AutoCanonicalize + SSTI/SSRF/MCP never run twice).
    const bool is_code_or_prompt = (in.field_type == FieldType::CodeOrPrompt);
    const bool is_free_text = (in.field_type == FieldType::FreeText);

    const Syntax::SyntaxConfig eff_syntax_cfg = Syntax::SyntaxEngine::normalizeConfig(cfg.syntax_cfg);
    Syntax::SyntaxExtCache ext_cache;
    bool depth_limit_hit = false;

    if (!in.payload.empty()) {
      const std::string_view raw_bounded =
          in.payload.size() > eff_syntax_cfg.max_input_bytes
              ? in.payload.substr(0, eff_syntax_cfg.max_input_bytes)
              : in.payload;

      CanonicalizeResult canon_holder;
      std::string_view target = raw_bounded;
      uint32_t canon_layers = 0;
      uint32_t canon_flags = kCanonicalizeFlagNone;
      if (eff_syntax_cfg.enable_auto_canonicalize &&
          in.preferred_lang != Syntax::SyntaxLang::DbSql) {
        canon_holder = AutoCanonicalize::canonicalize(raw_bounded);
        target = canon_holder.view();
        canon_layers = canon_holder.layers_decoded_;
        canon_flags = canon_holder.flags_;
        depth_limit_hit = (canon_flags & kCanonicalizeFlagDepthLimitHit) != 0;
      }

      const uint8_t clamped_layers = static_cast<uint8_t>(std::min<uint32_t>(16u, canon_layers));
      const Syntax::detail::FastByteMask raw_mask =
          Syntax::detail::FastByteMask::compute(raw_bounded);
      const Syntax::detail::FastByteMask target_mask =
          canon_holder.modified() ? Syntax::detail::FastByteMask::compute(target) : raw_mask;

      auto pickSyntax = [&](const Syntax::SyntaxVerdict& cand) {
        if (cand.confidence > out.syntax.confidence ||
            (cand.confidence == out.syntax.confidence && cand.isBreakout() &&
             !out.syntax.isBreakout())) {
          out.syntax = cand;
        }
      };

      auto suppressProseLoopbackSsrf = [](std::string_view text, Syntax::SyntaxVerdict& v) noexcept {
        if (v.lang != Syntax::SyntaxLang::SsrfUrl || !v.isBreakout() || v.evasion_depth > 0) {
          return;
        }
        // NEVER relax Cloud IMDS, dangerous non-HTTP schemes, obfuscated IPs, IPv6 internal,
        // userinfo confusion, or internal/rebind hostnames even inside prose/prompts.
        // Only plain un-obfuscated IPv4 private/loopback literals embedded in prose may relax.
        if (v.ast_flags != Syntax::kSsrfAstPrivateOrLoopbackIp) {
          return;
        }
        // Only relax plain loopback/RFC1918 URLs embedded inside multi-word natural-language prose
        // (never standalone URLs, query parameters `url=http://...`, JSON, or XML).
        const size_t sep = text.find("://");
        if (sep == std::string_view::npos || sep < 5) {
          return;
        }
        const char first = text[0];
        if (first == '{' || first == '[' || first == '<' || first == '"' || first == '\'') {
          return;
        }
        size_t scheme_start = sep;
        while (scheme_start > 0 && Syntax::detail::isAsciiAlpha(text[scheme_start - 1])) {
          --scheme_start;
        }
        if (scheme_start == 0 || !Syntax::detail::isAsciiSpace(text[scheme_start - 1])) {
          return;
        }
        size_t url_end = sep + 3;
        while (url_end < text.size() && !Syntax::detail::isAsciiSpace(text[url_end])) {
          ++url_end;
        }
        if (url_end >= text.size()) {
          return;
        }
        uint32_t spaces = 0;
        for (char c : text) {
          if (c == ' ' || c == '\t' || c == '\n') {
            if (++spaces >= 4) break;
          }
        }
        if (spaces < 4) {
          return;
        }
        v.context = Syntax::ExecutionContext::PureData;
        v.confidence = 0;
        v.ast_flags = 0;
        v.evidence_count = 0;
      };

      auto runSyntaxWindow = [&](std::string_view win_raw, std::string_view win_target,
                                 uint8_t win_layers, const Syntax::detail::FastByteMask& win_rmask,
                                 const Syntax::detail::FastByteMask& win_tmask,
                                 Syntax::SyntaxExtCache* cache_ptr) {
        if (in.preferred_lang != Syntax::SyntaxLang::Any) {
          if (is_code_or_prompt) {
            out.reason_flags |= kReasonPromptMcpDomain;
          }
          pickSyntax(Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask, in.preferred_lang,
              eff_syntax_cfg, cache_ptr));
        } else if (is_code_or_prompt) {
          // CodeOrPrompt: evaluate Prompt/MCP AND SSRF AST so IMDS/internal URLs cannot bypass.
          out.reason_flags |= kReasonPromptMcpDomain;
          pickSyntax(Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask,
              Syntax::SyntaxLang::McpJsonRpc, eff_syntax_cfg, cache_ptr));
          Syntax::SyntaxVerdict ssrf_v = Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask, Syntax::SyntaxLang::SsrfUrl,
              eff_syntax_cfg, cache_ptr);
          suppressProseLoopbackSsrf(win_target, ssrf_v);
          if (cache_ptr && cache_ptr->has_ssrf) cache_ptr->ssrf = ssrf_v;
          pickSyntax(ssrf_v);
        } else if (is_free_text) {
          // FreeText (comments/Markdown): evaluate XSS, SSTI, SSRF, and Prompt/MCP while keeping
          // noisy SQL/Shell prose suppressed.
          pickSyntax(Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask, Syntax::SyntaxLang::HtmlJs,
              eff_syntax_cfg, cache_ptr));
          pickSyntax(Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask, Syntax::SyntaxLang::Template,
              eff_syntax_cfg, cache_ptr));
          Syntax::SyntaxVerdict ssrf_v = Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask, Syntax::SyntaxLang::SsrfUrl,
              eff_syntax_cfg, cache_ptr);
          suppressProseLoopbackSsrf(win_target, ssrf_v);
          if (cache_ptr && cache_ptr->has_ssrf) cache_ptr->ssrf = ssrf_v;
          pickSyntax(ssrf_v);
          pickSyntax(Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask,
              Syntax::SyntaxLang::McpJsonRpc, eff_syntax_cfg, cache_ptr));
        } else {
          pickSyntax(Syntax::SyntaxEngine::analyzePreCanonicalized(
              win_raw, win_target, win_layers, win_rmask, win_tmask, Syntax::SyntaxLang::Any,
              eff_syntax_cfg, cache_ptr));
        }
      };

      runSyntaxWindow(raw_bounded, target, clamped_layers, raw_mask, target_mask, &ext_cache);

      // Head + Tail + Interior High-Density windowing: defeats 8KB-512KB leading, trailing, and
      // mid-body padding bypasses (`64KB 'A' + payload + 64KB 'A'`) in bounded time.
      std::string_view mid_raw;
      if (in.payload.size() > eff_syntax_cfg.max_input_bytes && !out.syntax.isBreakout()) {
        auto evalExtraSyntaxWin = [&](std::string_view win_raw) {
          CanonicalizeResult win_canon;
          std::string_view win_target = win_raw;
          uint8_t win_layers = 0;
          if (eff_syntax_cfg.enable_auto_canonicalize &&
              in.preferred_lang != Syntax::SyntaxLang::DbSql) {
            win_canon = AutoCanonicalize::canonicalize(win_raw);
            win_target = win_canon.view();
            win_layers =
                static_cast<uint8_t>(std::min<uint32_t>(16u, win_canon.layers_decoded_));
          }
          const Syntax::detail::FastByteMask win_rmask =
              Syntax::detail::FastByteMask::compute(win_raw);
          const Syntax::detail::FastByteMask win_tmask =
              win_canon.modified() ? Syntax::detail::FastByteMask::compute(win_target) : win_rmask;
          runSyntaxWindow(win_raw, win_target, win_layers, win_rmask, win_tmask, nullptr);
          Syntax::SyntaxEngine::clampVerdictEvidence(out.syntax, target.size());
        };

        const std::string_view tail_raw =
            in.payload.substr(in.payload.size() - eff_syntax_cfg.max_input_bytes);
        evalExtraSyntaxWin(tail_raw);

        if (!out.syntax.isBreakout() && in.payload.size() > eff_syntax_cfg.max_input_bytes * 2) {
          mid_raw =
              Syntax::SyntaxEngine::findInteriorAttackWindow(in.payload, eff_syntax_cfg.max_input_bytes);
          if (!mid_raw.empty()) {
            evalExtraSyntaxWin(mid_raw);
          }
        }
      }

      auto clampSemanticSpans = [&](SemanticResult& sr) noexcept {
        const uint32_t cap = static_cast<uint32_t>(target.size());
        auto clampCat = [cap](CategoryScore& cs) noexcept {
          for (auto& sp : cs.evidence_spans) {
            if (sp.offset >= cap) {
              sp.offset = 0;
              sp.length = std::min<uint32_t>(sp.length, std::min<uint32_t>(cap, 64u));
            } else if (sp.offset + sp.length > cap) {
              sp.length = cap - sp.offset;
            }
          }
        };
        clampCat(sr.sqli);
        clampCat(sr.xss);
        clampCat(sr.cmd_injection);
        clampCat(sr.path_traversal);
        clampCat(sr.ssti);
        clampCat(sr.ssrf);
        clampCat(sr.prompt_injection);
        clampCat(sr.mcp_tool_abuse);
      };

      // Reuse pre-canonicalized text + ext_cache in SemanticScorer when payload fits syntax cap.
      if (in.payload.size() <= eff_syntax_cfg.max_input_bytes &&
          eff_syntax_cfg.enable_auto_canonicalize &&
          in.preferred_lang != Syntax::SyntaxLang::DbSql) {
        PrecomputedExtendedDomains precomp;
        if (ext_cache.has_ssti) precomp.ssti = &ext_cache.ssti;
        if (ext_cache.has_ssrf) precomp.ssrf = &ext_cache.ssrf;
        if (ext_cache.has_mcp) precomp.mcp = &ext_cache.mcp;
        out.semantic = SemanticScorer::scoreWithContextPreCanonicalized(
            raw_bounded, target, canon_layers, canon_flags, target_mask, in.field_type, &precomp);
      } else {
        out.semantic = SemanticScorer::scoreWithContext(in.payload, in.field_type);
        clampSemanticSpans(out.semantic);
        if (!out.syntax.isBreakout() && out.semantic.max_score < 70 &&
            in.payload.size() > 16384u) {
          SemanticResult tail_sem = SemanticScorer::scoreWithContext(
              in.payload.substr(in.payload.size() - 16384u), in.field_type);
          clampSemanticSpans(tail_sem);
          if (tail_sem.max_score > out.semantic.max_score) {
            out.semantic = std::move(tail_sem);
          }
          if (out.semantic.max_score < 70 && in.payload.size() > eff_syntax_cfg.max_input_bytes * 2) {
            if (mid_raw.empty()) {
              mid_raw = Syntax::SyntaxEngine::findInteriorAttackWindow(
                  in.payload, eff_syntax_cfg.max_input_bytes);
            }
            if (!mid_raw.empty()) {
              SemanticResult mid_sem = SemanticScorer::scoreWithContext(mid_raw, in.field_type);
              clampSemanticSpans(mid_sem);
              if (mid_sem.max_score > out.semantic.max_score) {
                out.semantic = std::move(mid_sem);
              }
            }
          }
        }
      }
    } else {
      out.syntax.lang = in.preferred_lang;
      if (is_code_or_prompt) {
        out.reason_flags |= kReasonPromptMcpDomain;
      }
    }

    const uint8_t l1_score =
        is_free_text
            ? std::max({out.semantic.xss.score, out.semantic.ssrf.score, out.semantic.ssti.score,
                        out.semantic.prompt_injection.score, out.semantic.mcp_tool_abuse.score})
            : out.semantic.max_score;

    // 4. Confirmed Syntax AST Breakout Short-Circuit (highest precision detector)
    if (out.syntax.isBreakout() && out.syntax.confidence >= cfg.syntax_breakout_shortcircuit) {
      out.reason_flags |= kReasonSyntaxBreakout;
      out.fused_score = std::max(out.syntax.confidence, in.rule_anomaly_score);
      out.route = in.shadow_mode ? TriEngineRoute::ShadowAudit : TriEngineRoute::BlockHighConfidence;
      return out;
    }

    // 5. Weighted Collaborative Score Fusion + Session Behavioral Boost
    uint32_t rule_part = in.rule_anomaly_score;
    if (is_code_or_prompt && in.contract_verdict == ContractVerdict::SkipInjectionRules) {
      // Suppress traditional CRS SQLi/RCE noise on LLM prompt / source code fields.
      rule_part = 0;
    }

    if (rule_part > 0) out.reason_flags |= kReasonRuleAnomaly;
    if (out.syntax.isBreakout()) out.reason_flags |= kReasonSyntaxBreakout;
    else if (out.syntax.context == Syntax::ExecutionContext::SuspiciousExpr) {
      out.reason_flags |= kReasonSyntaxSuspicious;
    }
    if (l1_score > 0) out.reason_flags |= kReasonL1Semantic;

    // Session behavioral boost (capped at +25)
    uint32_t session_boost = 0;
    if (in.session.probing_events_60s >= 3) session_boost += 12;
    if (in.session.error_oracle_count >= 2) session_boost += 10;
    if (in.session.id_enum_velocity >= 20) session_boost += 15;
    session_boost = std::min<uint32_t>(25u, session_boost);
    if (session_boost > 0) out.reason_flags |= kReasonSessionBehavior;

    // Weighted fusion + peak preservation for confirmed AST breakout (70..84)
    uint32_t weighted = (rule_part * cfg.weight_rule +
                         static_cast<uint32_t>(out.syntax.confidence) * cfg.weight_syntax +
                         static_cast<uint32_t>(l1_score) * cfg.weight_l1_semantic) /
                        100u;

    // If multiple engines agree (e.g. rule >= 50 AND syntax >= 50), lift score cleanly.
    uint32_t combined = weighted + session_boost;
    if (out.syntax.isBreakout()) {
      combined = std::max<uint32_t>(combined, out.syntax.confidence);
    }
    if (rule_part >= 60 && l1_score >= 60) {
      combined = std::max<uint32_t>(combined, (rule_part + l1_score) / 2u + session_boost);
    }

    // PathTraversal (LFI) has no dedicated SyntaxEngine AST analyzer, so L1 SemanticScorer is its
    // primary structural detector. In non-FreeText/non-CodeOrPrompt fields, promote high-confidence
    // L1 PathTraversal (>= 80) directly so it is not suppressed to <= 20 by weight_l1_semantic.
    if (!is_free_text && !is_code_or_prompt && out.semantic.path_traversal.score >= 80) {
      combined = std::max<uint32_t>(
          combined, static_cast<uint32_t>(out.semantic.path_traversal.score) + session_boost);
    }

    // 6. Anti-FP Suppression Invariant:
    // If syntax engine proves PureData AND zero evasion depth AND domain is FreeText/CodeOrPrompt
    // (or rule-only without any syntax/L1 corroboration), cap inline score inside Gray Zone so
    // L2 ONNX verifies instead of false-blocking legitimate users!
    const bool pure_data_no_evasion =
        (out.syntax.context == Syntax::ExecutionContext::PureData && out.syntax.evasion_depth == 0);
    if (pure_data_no_evasion &&
        ((is_free_text || is_code_or_prompt) || (l1_score < 50 && rule_part > 0))) {
      if (combined >= cfg.block_threshold) {
        combined = cfg.anti_fp_gray_cap;
        out.reason_flags |= kReasonAntiFpCappedToGray;
      } else if (rule_part >= cfg.block_threshold) {
        // Standalone rule engine would have blocked (>= threshold), but AST PureData + fusion
        // held the request inside Gray Zone for L2 verification instead of false-blocking!
        out.reason_flags |= kReasonAntiFpCappedToGray;
      }
    }

    // Also allow pure single-engine suspicious signal (e.g. SSTI {{7*7}} score 58 or MCP stealth
    // phrase score 62) to reach gray zone directly — and promote into BlockHighConfidence when
    // corroborated by an active probing/error-oracle session window!
    if (out.syntax.context == Syntax::ExecutionContext::SuspiciousExpr) {
      combined = std::max<uint32_t>(combined,
                                    static_cast<uint32_t>(out.syntax.confidence) + session_boost);
    }

    // Extreme recursive encoding (>5 nested layers hitting AutoCanonicalize depth cap) should never
    // silently bypass as PassFast; escalate to Gray Zone (or promote with session boost).
    if (depth_limit_hit) {
      combined = std::max<uint32_t>(combined, static_cast<uint32_t>(cfg.gray_zone_low) + 15u +
                                                  session_boost);
    }

    out.fused_score = static_cast<uint8_t>(std::min<uint32_t>(100u, combined));

    // 7. Route Assignment
    if (out.fused_score >= cfg.block_threshold) {
      out.route = in.shadow_mode ? TriEngineRoute::ShadowAudit : TriEngineRoute::BlockHighConfidence;
    } else if (out.fused_score >= cfg.gray_zone_low) {
      out.route = TriEngineRoute::GrayZoneEscalateL2;
      out.l2_model = (is_code_or_prompt || out.syntax.lang == Syntax::SyntaxLang::McpJsonRpc)
                         ? L2ModelTarget::PromptGuardMcp
                         : L2ModelTarget::WebObfuscationDeberta;
    } else {
      out.route = TriEngineRoute::PassFast;
    }
    return out;
  }
};

} // namespace Common
} // namespace Wge
