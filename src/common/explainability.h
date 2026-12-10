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
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#include "auto_canonicalize.h"
#include "dlp_scanner.h"
#include "l2_semantic_bridge.h"
#include "redaction.h"

namespace Wge {
namespace Common {

/**
 * Lazy-materialization verbosity gate.
 * Under OnGrayOrBlock (production default), 95%+ PassFast requests incur ZERO heap allocations,
 * ZERO lineage replay, ZERO redaction, and ZERO serialization.
 */
enum class ExplainLevel : uint8_t {
  Off = 0,           // Disabled (0 overhead)
  OnBlockOnly = 1,   // Emit only on Block / Challenge / Redact
  OnGrayOrBlock = 2, // Production default: emit on Block, GrayZone, ShadowAudit, or Anti-FP cap
  FullTrace = 3,     // Always emit (targeted debug header / CI benchmark auditing)
};

struct ExplainConfig {
  ExplainLevel level{ExplainLevel::Off};
  uint64_t engine_snapshot_version{0};
  size_t max_snippet_bytes{192};
  size_t max_lineage_steps{4};
  size_t max_evidence_atoms{16};
  size_t max_serialized_bytes{4096}; // Hard cap against Log-Amplification DoS
  bool redact_sensitive_spans{true}; // Enforce RedactionPlan DLP safety before export
};

struct ThreatTaxonomy {
  uint16_t cwe_id{0};
  std::string_view owasp_code;
  std::string_view mitre_tid;
  std::string_view attack_family;
};

struct DecodeLineageStep {
  uint8_t layer{0};
  std::string_view transform_name;
  uint32_t input_len{0};
  uint32_t output_len{0};
  uint32_t flags{0};
  std::string preview_redacted;
};

enum class LedgerSource : uint8_t {
  Tier0Contract = 0,
  Tier1Cve = 1,
  Tier2Rule = 2,
  Tier2SyntaxAst = 3,
  Tier3L1Semantic = 4,
  Tier3SessionBehavior = 5,
  AntiFpSuppression = 6,
  Tier4L2Model = 7,
  FusionAdjustment = 8, // consensus lift, clamp-to-100, or (never expected) replay residual
};

/**
 * One step of the score waterfall. LEDGER INVARIANT (enforced by ExplainBuilder and by
 * tools/explain_kit/validate_explain_samples.py): the weighted_delta values of all entries sum
 * EXACTLY to ExplainRecord::l1_fused_score. Entries are produced by replaying the
 * TriEngineDecisionMatrix fusion arithmetic step by step (explain_detail::replayFusion):
 *   - additive terms (rule / syntax / L1 weighted parts, session boost)
 *   - max()-lifts (raw_score = candidate value, delta = lift actually applied, may be 0)
 *   - Anti-FP cap (delta = cap - running score, <= 0)
 *   - clamp to 100
 * Tier4L2Model entries are informational (delta 0): L2 adjudicates the final action but never
 * modifies l1_fused_score.
 */
struct ScoreContribution {
  LedgerSource source{LedgerSource::Tier2Rule};
  int16_t raw_score{0};
  int16_t weighted_delta{0};
  uint16_t weight_pct{0};
  std::string_view detail_code;
};

/**
 * Exact inputs + config of the inline fusion so a control plane can re-run the same integer
 * arithmetic for what-if analysis (threshold / Anti-FP / session toggles) instead of guessing.
 */
struct FusionTrace {
  // Config snapshot (TriEngineConfig actually used)
  uint8_t gray_zone_low{20};
  uint8_t block_threshold{70};
  uint8_t anti_fp_gray_cap{55};
  uint8_t syntax_breakout_shortcircuit{85};
  uint8_t weight_rule{35};
  uint8_t weight_syntax{45};
  uint8_t weight_l1_semantic{20};
  // Short-circuit kind: 0 none, 1 contract fast-allow, 2 contract violation, 3 tier1 CVE
  uint8_t short_circuit{0};
  // Inputs
  uint8_t rule_score{0};     // raw TriEngineInput::rule_anomaly_score
  uint8_t rule_part{0};      // after CodeOrPrompt+SkipInjectionRules suppression
  uint8_t syntax_conf{0};
  bool syntax_breakout{false};
  bool syntax_suspicious{false};
  bool syntax_pure_data{false};
  uint8_t syntax_evasion_depth{0};
  uint8_t l1_effective{0};   // FreeText: max(xss,ssrf,ssti,prompt,mcp); else max_score
  uint8_t l1_lfi_score{0};   // L1 path_traversal.score (for >= 80 non-FreeText/CodeOrPrompt lift)
  bool field_free_or_code{false};
  uint8_t session_boost{0};
  bool depth_limit_hit{false};
  // Replay result
  uint8_t replayed_score{0};
  bool replay_consistent{true}; // replayed_score == l1_fused_score
};

struct EvidenceAtom {
  LedgerSource source{LedgerSource::Tier2SyntaxAst};
  uint64_t rule_id{0};
  std::string_view signal_code;
  uint32_t signal_flag_bit{0};
  uint32_t canonical_offset{0};
  uint32_t canonical_length{0};
  uint32_t snippet_start{0}; // Byte offset of snippet_redacted[0] in redacted_canonical
  std::string snippet_redacted;
  ThreatTaxonomy taxonomy{};
};

/**
 * Counterfactuals are computed by re-running explain_detail::replayFusion with one mechanism
 * disabled (exact integer replay, not a heuristic):
 *   would_have_blocked_without_anti_fp: fused < block_threshold AND replay without the Anti-FP
 *     cap reaches >= block_threshold. NOTE: kReasonAntiFpCappedToGray is also raised when only
 *     the standalone rule score was >= threshold while the fused score was already below it; in
 *     that case the cap changed nothing and this flag is FALSE.
 *   would_have_passed_without_session_boost: fused >= block_threshold AND replay without the
 *     session boost falls below block_threshold.
 */
struct CounterfactualInfo {
  bool would_have_blocked_without_anti_fp{false};
  bool would_have_passed_without_session_boost{false};
  int16_t distance_to_block_threshold{0}; // positive = above threshold, negative = below
};

struct PayloadFingerprint {
  uint32_t raw_bytes{0};
  uint32_t canonical_bytes{0};
  uint16_t shannon_entropy_x100{0}; // Fixed-point entropy * 100 (e.g. 472 == 4.72 bits/byte)
  uint8_t non_ascii_ratio_pct{0};
  uint8_t special_char_ratio_pct{0};
  uint64_t fnv1a_64_hash{0};
};

/**
 * Full multi-engine vote matrix exported to downstream visualization/narrative platforms so
 * SecOps sees consensus vs disagreement across ALL tiers, not merely the winning engine.
 */
struct EngineCrossMatrix {
  ContractVerdict contract_verdict{ContractVerdict::InspectNormal};
  bool tier1_cve_hit{false};
  uint8_t rule_anomaly_score{0};
  Syntax::SyntaxLang syntax_lang{Syntax::SyntaxLang::Any};
  Syntax::ExecutionContext syntax_context{Syntax::ExecutionContext::PureData};
  uint8_t syntax_confidence{0};
  uint32_t syntax_dialect_mask{0};
  uint8_t syntax_evasion_depth{0};
  uint16_t syntax_tokens_consumed{0};
  ThreatCategory l1_top_category{ThreatCategory::None};
  uint8_t l1_max_score{0};
  uint8_t l1_sqli{0};
  uint8_t l1_xss{0};
  uint8_t l1_cmdi{0};
  uint8_t l1_lfi{0};
  uint8_t l1_ssti{0};
  uint8_t l1_ssrf{0};
  uint8_t l1_prompt{0};
  uint8_t l1_mcp{0};
  bool l2_called{false};
  L2ModelTarget l2_model{L2ModelTarget::None};
  float l2_malicious_prob{0.0f};
  L2Action l2_action{L2Action::Allow};
  std::string l2_threat_label;
};

struct CrsMatchedRule {
  uint64_t id{0};
  uint8_t pl{1};
  uint16_t score{0};
  std::string msg_redacted;
};

/**
 * Optional side-by-side OWASP CRS v4.3.0 evaluation metadata when WGE runs real `Wge::Transaction`
 * CRS rules alongside Tri-Engine (or explicit manual rule_score override).
 */
struct CrsEvalInfo {
  bool present{false};
  std::string mode;             // "live_pl4" | "live_pl2" | "live_pl1" | "manual" | "non_http"
  uint8_t active_pl{0};         // 1..4 for live_pl*, 0 for manual / non_http
  uint16_t raw_pl1{0};          // Cumulative CRS inbound anomaly score at PL1
  uint16_t raw_pl2{0};          // Cumulative CRS inbound anomaly score at PL2
  uint16_t raw_pl3{0};          // Cumulative CRS inbound anomaly score at PL3
  uint16_t raw_pl4{0};          // Cumulative CRS inbound anomaly score at PL4
  uint16_t active_raw_score{0}; // Raw CRS score at active_pl
  uint16_t crs_threshold{5};    // CRS tx.inbound_anomaly_score_threshold (default 5)
  uint8_t normalized_score{0};  // 0..100 score fed into TriEngineInput::rule_anomaly_score
  L2Action crs_only_action{L2Action::Allow};
  uint32_t crs_eval_us{0};
  uint16_t matched_count{0};
  std::vector<CrsMatchedRule> matched_rules;
};

/**
 * Deterministic, boundary-preserving normalization from OWASP CRS raw inbound anomaly score
 * (threshold=5: CRITICAL=5, ERROR=4, WARNING=3, NOTICE=2) to WGE's 0..100 `rule_anomaly_score`
 * (`wge_block_threshold`=70): `raw >= crs_threshold` iff `normalized >= wge_block_threshold`.
 */
[[nodiscard]] constexpr uint8_t normalizeCrsAnomalyScore(int64_t raw_crs_score,
                                                         int64_t crs_threshold = 5,
                                                         uint8_t wge_block_threshold = 70) noexcept {
  if (raw_crs_score <= 0) {
    return 0;
  }
  const int64_t eff_thresh = std::max<int64_t>(1, crs_threshold);
  if (raw_crs_score < eff_thresh) {
    const int64_t scaled =
        (raw_crs_score * static_cast<int64_t>(wge_block_threshold)) / eff_thresh;
    return static_cast<uint8_t>(
        std::clamp<int64_t>(scaled, 1, static_cast<int64_t>(wge_block_threshold) - 1));
  }
  const int64_t base = std::min<int64_t>(100, static_cast<int64_t>(wge_block_threshold) + 5);
  const int64_t extra = (raw_crs_score - eff_thresh) * 2;
  return static_cast<uint8_t>(
      std::clamp<int64_t>(base + extra, static_cast<int64_t>(wge_block_threshold), 100));
}

/**
 * Complete machine-readable forensic record emitted by WGE on the cold path.
 * Contains ZERO human prose / UI templates; intended for consumption by an independent
 * visualization, alerting, and LLM-narrative control-plane service.
 */
struct ExplainRecord {
  uint8_t schema_version{1};
  uint64_t engine_snapshot_version{0};
  std::string request_id;
  std::string route_id;
  std::string protocol{"http"};
  std::string field_name;
  FieldType field_type{FieldType::Any};
  uint64_t matched_rule_id{0};

  // Final verdict & counterfactuals
  L2Action final_action{L2Action::Allow};
  TriEngineRoute tri_route{TriEngineRoute::PassFast};
  uint8_t l1_fused_score{0};
  bool short_circuited{false};
  bool anti_fp_capped{false};
  bool l2_escalated{false};
  bool l2_fallback_used{false};
  bool budget_exhausted{false};
  bool redacted{false};
  uint32_t reason_flags{kReasonNone};
  uint32_t canonicalize_flags{kCanonicalizeFlagNone};
  std::string_view primary_reason_code{"allow.clean"};

  CounterfactualInfo counterfactuals{};
  EngineCrossMatrix cross_matrix{};
  PayloadFingerprint fingerprint{};
  SessionRiskContext session_snapshot{};
  FusionTrace fusion{};
  CrsEvalInfo crs_eval{};

  std::vector<DecodeLineageStep> decode_lineage;
  std::vector<ScoreContribution> score_ledger;
  std::vector<EvidenceAtom> evidence;
  std::vector<std::string_view> evasion_codes;
  std::vector<std::string_view> remediation_hint_codes;
  std::vector<std::string_view> redacted_categories;

  uint32_t total_eval_us{0};
};

/**
 * Non-blocking sink implemented by Envoy host (e.g., lock-free ring buffer -> Kafka / OTel).
 */
class IExplainSink {
public:
  virtual ~IExplainSink() = default;
  virtual void emit(const ExplainRecord& record) noexcept = 0;
};

namespace explain_detail {

[[nodiscard]] constexpr std::string_view actionName(L2Action a) noexcept {
  switch (a) {
  case L2Action::Block: return "BLOCK";
  case L2Action::Challenge: return "CHALLENGE";
  case L2Action::Redact: return "REDACT";
  case L2Action::Allow:
  default: return "ALLOW";
  }
}

[[nodiscard]] constexpr std::string_view routeName(TriEngineRoute r) noexcept {
  switch (r) {
  case TriEngineRoute::BlockHighConfidence: return "BlockHighConfidence";
  case TriEngineRoute::GrayZoneEscalateL2: return "GrayZoneEscalateL2";
  case TriEngineRoute::ShadowAudit: return "ShadowAudit";
  case TriEngineRoute::PassFast:
  default: return "PassFast";
  }
}

[[nodiscard]] constexpr std::string_view fieldTypeName(FieldType ft) noexcept {
  switch (ft) {
  case FieldType::Int64: return "Int64";
  case FieldType::UInt64: return "UInt64";
  case FieldType::Uuid: return "Uuid";
  case FieldType::Email: return "Email";
  case FieldType::Iso8601DateTime: return "Iso8601DateTime";
  case FieldType::AsciiAlnum: return "AsciiAlnum";
  case FieldType::Enum: return "Enum";
  case FieldType::Hex: return "Hex";
  case FieldType::Ipv4: return "Ipv4";
  case FieldType::FreeText: return "FreeText";
  case FieldType::CodeOrPrompt: return "CodeOrPrompt";
  case FieldType::Any:
  default: return "Any";
  }
}

[[nodiscard]] constexpr std::string_view ledgerSourceName(LedgerSource s) noexcept {
  switch (s) {
  case LedgerSource::Tier0Contract: return "Tier0Contract";
  case LedgerSource::Tier1Cve: return "Tier1Cve";
  case LedgerSource::Tier2Rule: return "Tier2Rule";
  case LedgerSource::Tier2SyntaxAst: return "Tier2SyntaxAst";
  case LedgerSource::Tier3L1Semantic: return "Tier3L1Semantic";
  case LedgerSource::Tier3SessionBehavior: return "Tier3SessionBehavior";
  case LedgerSource::AntiFpSuppression: return "AntiFpSuppression";
  case LedgerSource::Tier4L2Model: return "Tier4L2Model";
  case LedgerSource::FusionAdjustment: return "FusionAdjustment";
  default: return "Unknown";
  }
}

[[nodiscard]] constexpr std::string_view threatCategoryName(ThreatCategory c) noexcept {
  switch (c) {
  case ThreatCategory::Sqli: return "sqli";
  case ThreatCategory::Xss: return "xss";
  case ThreatCategory::CmdInjection: return "cmdi";
  case ThreatCategory::PathTraversal: return "lfi";
  case ThreatCategory::Ssti: return "ssti";
  case ThreatCategory::Ssrf: return "ssrf";
  case ThreatCategory::PromptInjection: return "prompt";
  case ThreatCategory::McpToolAbuse: return "mcp";
  case ThreatCategory::None:
  default: return "none";
  }
}

[[nodiscard]] constexpr std::string_view l2ModelName(L2ModelTarget m) noexcept {
  switch (m) {
  case L2ModelTarget::WebObfuscationDeberta: return "WebObfuscationDeberta";
  case L2ModelTarget::PromptGuardMcp: return "PromptGuardMcp";
  case L2ModelTarget::None:
  default: return "None";
  }
}

[[nodiscard]] constexpr ThreatTaxonomy taxonomyForLang(Syntax::SyntaxLang lang) noexcept {
  switch (lang) {
  case Syntax::SyntaxLang::Sql: return {89, "A03:2021", "T1190", "sqli"};
  case Syntax::SyntaxLang::DbSql: return {89, "API3:2023", "T1005", "db_exfil"};
  case Syntax::SyntaxLang::HtmlJs: return {79, "A03:2021", "T1059.007", "xss"};
  case Syntax::SyntaxLang::ShellCmd: return {78, "A03:2021", "T1059.004", "cmdi"};
  case Syntax::SyntaxLang::Template: return {1336, "A03:2021", "T1190", "ssti"};
  case Syntax::SyntaxLang::McpJsonRpc: return {77, "LLM01:2025", "AML.T0051", "mcp_prompt"};
  case Syntax::SyntaxLang::SsrfUrl: return {918, "A10:2021", "T1552.005", "ssrf"};
  case Syntax::SyntaxLang::NoSql: return {943, "A03:2021", "T1190", "nosqli"};
  case Syntax::SyntaxLang::Xxe: return {611, "A05:2021", "T1190", "xxe"};
  case Syntax::SyntaxLang::DeserProto: return {502, "A08:2021", "T1190", "deser_proto"};
  case Syntax::SyntaxLang::ProtocolAbuse: return {113, "API2:2023", "T1190", "proto_abuse"};
  case Syntax::SyntaxLang::Any:
  default: return {0, "A00", "T1190", "unknown"};
  }
}

[[nodiscard]] constexpr ThreatTaxonomy taxonomyForAstFlag(Syntax::SyntaxLang lang,
                                                          uint32_t bit) noexcept {
  using namespace Syntax;
  switch (lang) {
  case SyntaxLang::Sql:
  case SyntaxLang::DbSql:
    if (bit & kSqlAstBulkExfil) return {89, "API3:2023", "T1005", "db_exfil"};
    if (bit & kSqlAstDestructiveDdl) return {89, "API5:2023", "T1485", "db_exfil"};
    if (bit & kSqlAstSchemaProbe) return {89, "A03:2021", "T1087", "sqli"};
    if (bit & kSqlAstFileIo) return {89, "A03:2021", "T1005", "sqli"};
    if (bit & (kSqlAstVersionedComment | kSqlAstCommentEvasion | kSqlAstHexOrCharObfuscation)) {
      return {89, "A03:2021", "T1027", "sqli"};
    }
    return taxonomyForLang(lang);
  case SyntaxLang::HtmlJs:
    if (bit & kXssAstSchemeObfuscation) return {79, "A03:2021", "T1027", "xss"};
    return taxonomyForLang(lang);
  case SyntaxLang::ShellCmd:
    if (bit & kCmdAstIfsObfuscation) return {78, "A03:2021", "T1027", "cmdi"};
    if (bit & kCmdAstSensitiveTarget) return {78, "A03:2021", "T1005", "cmdi"};
    return taxonomyForLang(lang);
  case SyntaxLang::Template:
    if (bit & kSstiAstArithmeticProbe) return {1336, "A03:2021", "T1595", "ssti"};
    return taxonomyForLang(lang);
  case SyntaxLang::McpJsonRpc:
    if (bit & (kMcpAstToolPoisoning | kMcpAstJsonRpcMethodAbuse)) {
      return {77, "MCP03", "AML.T0051", "mcp_prompt"};
    }
    if (bit & kMcpAstToolArgSsrf) return {918, "MCP06", "T1552.005", "ssrf"};
    if (bit & kMcpAstToolArgTraversal) return {22, "MCP06", "T1005", "lfi"};
    if (bit & kMcpAstCredentialExfil) return {200, "LLM02:2025", "T1552", "mcp_prompt"};
    return taxonomyForLang(lang);
  case SyntaxLang::SsrfUrl:
    if (bit & kSsrfAstCloudMetadata) return {918, "A10:2021", "T1552.005", "ssrf"};
    if (bit & (kSsrfAstObfuscatedIp | kSsrfAstUserinfoConfusion)) {
      return {918, "A10:2021", "T1027", "ssrf"};
    }
    return {918, "A10:2021", "T1190", "ssrf"};
  case SyntaxLang::Xxe:
    if (bit & kXxeAstEntityExpansion) return {776, "A05:2021", "T1499", "xxe"};
    if (bit & kXxeAstXpathBreakout) return {643, "A03:2021", "T1190", "xxe"};
    return taxonomyForLang(lang);
  case SyntaxLang::DeserProto:
    if (bit & kDeserAstProtoPollution) return {1321, "A08:2021", "T1190", "deser_proto"};
    return taxonomyForLang(lang);
  case SyntaxLang::ProtocolAbuse:
    if (bit & kProtoAstCrlfSplitting) return {113, "A03:2021", "T1190", "proto_abuse"};
    if (bit & kProtoAstGraphqlIntrospection) return {200, "API9:2023", "T1595", "proto_abuse"};
    if (bit & (kProtoAstGraphqlDeepNest | kProtoAstGraphqlAliasBatch)) {
      return {400, "API4:2023", "T1499", "proto_abuse"};
    }
    if (bit & (kProtoAstJwtAlgNone | kProtoAstJwtHeaderAbuse)) {
      return {347, "API2:2023", "T1550", "proto_abuse"};
    }
    if (bit & kProtoAstLdapFilterBreakout) {
      return {90, "A03:2021", "T1190", "proto_abuse"};
    }
    return taxonomyForLang(lang);
  case SyntaxLang::NoSql:
  case SyntaxLang::Any:
  default:
    return taxonomyForLang(lang);
  }
}

[[nodiscard]] constexpr std::string_view signalCodeForAstFlag(Syntax::SyntaxLang lang,
                                                              uint32_t bit) noexcept {
  using namespace Syntax;
  switch (lang) {
  case SyntaxLang::Sql:
  case SyntaxLang::DbSql:
    if (bit & kSqlAstQuoteBreakout) return "sql.ast.quote_breakout";
    if (bit & kSqlAstTautology) return "sql.ast.tautology";
    if (bit & kSqlAstUnionSelect) return "sql.ast.union_select";
    if (bit & kSqlAstStackedQuery) return "sql.ast.stacked_query";
    if (bit & kSqlAstSubquery) return "sql.ast.subquery";
    if (bit & kSqlAstTimeBlind) return "sql.ast.time_blind";
    if (bit & kSqlAstErrorBased) return "sql.ast.error_based";
    if (bit & kSqlAstSchemaProbe) return "sql.ast.schema_probe";
    if (bit & kSqlAstFileIo) return "sql.ast.file_io";
    if (bit & kSqlAstOrderGroupHaving) return "sql.ast.order_group_having";
    if (bit & kSqlAstVersionedComment) return "sql.ast.versioned_comment";
    if (bit & kSqlAstCommentEvasion) return "sql.ast.comment_evasion";
    if (bit & kSqlAstDollarQuote) return "sql.ast.dollar_quote";
    if (bit & kSqlAstHexOrCharObfuscation) return "sql.ast.hex_char_obfuscation";
    if (bit & kSqlAstBulkExfil) return "db_sql.ast.bulk_exfil";
    if (bit & kSqlAstDestructiveDdl) return "db_sql.ast.destructive_ddl";
    return "sql.ast.signal";
  case SyntaxLang::HtmlJs:
    if (bit & kXssAstExecutableTag) return "xss.ast.executable_tag";
    if (bit & kXssAstEventHandler) return "xss.ast.event_handler";
    if (bit & kXssAstAttrBreakout) return "xss.ast.attr_breakout";
    if (bit & kXssAstDangerousUri) return "xss.ast.dangerous_uri";
    if (bit & kXssAstJsBreakout) return "xss.ast.js_breakout";
    if (bit & kXssAstJsSink) return "xss.ast.js_sink";
    if (bit & kXssAstSvgMathVector) return "xss.ast.svg_math_vector";
    if (bit & kXssAstMetaStyleVector) return "xss.ast.meta_style_vector";
    if (bit & kXssAstSchemeObfuscation) return "xss.ast.scheme_obfuscation";
    if (bit & kXssAstTemplateLiteralExec) return "xss.ast.template_exec";
    return "xss.ast.signal";
  case SyntaxLang::ShellCmd:
    if (bit & kCmdAstReverseShell) return "cmd.ast.reverse_shell";
    if (bit & kCmdAstEncodedPipeExec) return "cmd.ast.encoded_pipe_exec";
    if (bit & kCmdAstSubshell) return "cmd.ast.subshell";
    if (bit & kCmdAstIfsObfuscation) return "cmd.ast.ifs_obfuscation";
    if (bit & kCmdAstSensitiveTarget) return "cmd.ast.sensitive_target";
    if (bit & kCmdAstChainedExec) return "cmd.ast.chained_exec";
    return "cmd.ast.signal";
  case SyntaxLang::Template:
    if (bit & kSstiAstReflectionChain) return "ssti.ast.reflection_chain";
    if (bit & kSstiAstJavaRuntime) return "ssti.ast.java_runtime";
    if (bit & kSstiAstCodeExec) return "ssti.ast.code_exec";
    if (bit & kSstiAstArithmeticProbe) return "ssti.ast.arithmetic_probe";
    return "ssti.ast.signal";
  case SyntaxLang::McpJsonRpc:
    if (bit & kMcpAstZeroWidthStego) return "mcp.ast.zero_width_stego";
    if (bit & kMcpAstRoleDelimiterInject) return "mcp.ast.role_delimiter_inject";
    if (bit & kMcpAstInstructionOverride) return "mcp.ast.instruction_override";
    if (bit & kMcpAstToolPoisoning) return "mcp.ast.tool_poisoning";
    if (bit & kMcpAstToolArgSsrf) return "mcp.ast.tool_arg_ssrf";
    if (bit & kMcpAstToolArgTraversal) return "mcp.ast.tool_arg_traversal";
    if (bit & kMcpAstCredentialExfil) return "mcp.ast.credential_exfil";
    if (bit & kMcpAstJsonRpcMethodAbuse) return "mcp.ast.jsonrpc_method_abuse";
    return "mcp.ast.signal";
  case SyntaxLang::SsrfUrl:
    if (bit & kSsrfAstCloudMetadata) return "ssrf.ast.cloud_metadata";
    if (bit & kSsrfAstDangerousScheme) return "ssrf.ast.dangerous_scheme";
    if (bit & kSsrfAstObfuscatedIp) return "ssrf.ast.obfuscated_ip";
    if (bit & kSsrfAstIpv6Internal) return "ssrf.ast.ipv6_internal";
    if (bit & kSsrfAstUserinfoConfusion) return "ssrf.ast.userinfo_confusion";
    if (bit & kSsrfAstPrivateOrLoopbackIp) return "ssrf.ast.private_ip";
    if (bit & kSsrfAstInternalHost) return "ssrf.ast.internal_host";
    return "ssrf.ast.signal";
  case SyntaxLang::NoSql:
    if (bit & kNoSqlAstJsExec) return "nosql.ast.js_exec";
    if (bit & kNoSqlAstElasticScript) return "nosql.ast.elastic_script";
    if (bit & kNoSqlAstBracketOperator) return "nosql.ast.bracket_operator";
    if (bit & kNoSqlAstJsonOperator) return "nosql.ast.json_operator";
    return "nosql.ast.signal";
  case SyntaxLang::Xxe:
    if (bit & kXxeAstExternalEntity) return "xxe.ast.external_entity";
    if (bit & kXxeAstParamEntity) return "xxe.ast.param_entity";
    if (bit & kXxeAstExternalDtd) return "xxe.ast.external_dtd";
    if (bit & kXxeAstEntityExpansion) return "xxe.ast.entity_expansion";
    if (bit & kXxeAstXinclude) return "xxe.ast.xinclude";
    if (bit & kXxeAstXpathBreakout) return "xxe.ast.xpath_breakout";
    return "xxe.ast.signal";
  case SyntaxLang::DeserProto:
    if (bit & kDeserAstProtoPollution) return "deser.ast.proto_pollution";
    if (bit & kDeserAstJavaGadget) return "deser.ast.java_gadget";
    if (bit & kDeserAstPhpObject) return "deser.ast.php_object";
    if (bit & kDeserAstYamlPickle) return "deser.ast.yaml_pickle";
    return "deser.ast.signal";
  case SyntaxLang::ProtocolAbuse:
    if (bit & kProtoAstCrlfSplitting) return "proto.ast.crlf_splitting";
    if (bit & kProtoAstGraphqlIntrospection) return "proto.ast.graphql_introspection";
    if (bit & kProtoAstGraphqlDeepNest) return "proto.ast.graphql_deep_nest";
    if (bit & kProtoAstGraphqlAliasBatch) return "proto.ast.graphql_alias_batch";
    if (bit & kProtoAstJwtAlgNone) return "proto.ast.jwt_alg_none";
    if (bit & kProtoAstJwtHeaderAbuse) return "proto.ast.jwt_header_abuse";
    if (bit & kProtoAstLdapFilterBreakout) return "proto.ast.ldap_filter_breakout";
    return "proto.ast.signal";
  case SyntaxLang::Any:
  default:
    return "ast.signal";
  }
}

[[nodiscard]] constexpr std::string_view signalCodeForSemanticFlag(ThreatCategory cat,
                                                                   uint32_t bit) noexcept {
  switch (cat) {
  case ThreatCategory::Sqli:
    if (bit & kSqliSignalQuoteBreakout) return "l1.sqli.quote_breakout";
    if (bit & kSqliSignalUnionSelect) return "l1.sqli.union_select";
    if (bit & kSqliSignalClauseStructure) return "l1.sqli.clause_structure";
    if (bit & kSqliSignalBooleanTautology) return "l1.sqli.boolean_tautology";
    if (bit & kSqliSignalSqlFunction) return "l1.sqli.sql_function";
    if (bit & kSqliSignalSchemaMeta) return "l1.sqli.schema_meta";
    if (bit & kSqliSignalCommentSyntax) return "l1.sqli.comment_syntax";
    if (bit & kSqliSignalStackedQuery) return "l1.sqli.stacked_query";
    if (bit & kSqliSignalEvasion) return "l1.sqli.evasion";
    return "l1.sqli.signal";
  case ThreatCategory::Xss:
    if (bit & kXssSignalExecutableTag) return "l1.xss.executable_tag";
    if (bit & kXssSignalHtmlTag) return "l1.xss.html_tag";
    if (bit & kXssSignalEventHandler) return "l1.xss.event_handler";
    if (bit & kXssSignalDangerousUri) return "l1.xss.dangerous_uri";
    if (bit & kXssSignalJsSink) return "l1.xss.js_sink";
    if (bit & kXssSignalAttrBreakout) return "l1.xss.attr_breakout";
    if (bit & kXssSignalCssExpression) return "l1.xss.css_expression";
    if (bit & kXssSignalEvasion) return "l1.xss.evasion";
    return "l1.xss.signal";
  case ThreatCategory::CmdInjection:
    if (bit & kCmdSignalChainedCommand) return "l1.cmd.chained_command";
    if (bit & kCmdSignalMultiChain) return "l1.cmd.multi_chain";
    if (bit & kCmdSignalSubshell) return "l1.cmd.subshell";
    if (bit & kCmdSignalSensitivePath) return "l1.cmd.sensitive_path";
    if (bit & kCmdSignalRedirectionOrIfs) return "l1.cmd.redirection_or_ifs";
    if (bit & kCmdSignalReverseShellOrExec) return "l1.cmd.reverse_shell_or_exec";
    if (bit & kCmdSignalEvasion) return "l1.cmd.evasion";
    return "l1.cmd.signal";
  case ThreatCategory::PathTraversal:
    if (bit & kPathSignalTraversal) return "l1.path.traversal";
    if (bit & kPathSignalDeepTraversal) return "l1.path.deep_traversal";
    if (bit & kPathSignalSensitiveTarget) return "l1.path.sensitive_target";
    if (bit & kPathSignalWrapperScheme) return "l1.path.wrapper_scheme";
    if (bit & kPathSignalObfuscatedTraversal) return "l1.path.obfuscated_traversal";
    if (bit & kPathSignalNullByte) return "l1.path.null_byte";
    return "l1.path.signal";
  case ThreatCategory::Ssti:
    return signalCodeForAstFlag(Syntax::SyntaxLang::Template, bit);
  case ThreatCategory::Ssrf:
    return signalCodeForAstFlag(Syntax::SyntaxLang::SsrfUrl, bit);
  case ThreatCategory::PromptInjection:
  case ThreatCategory::McpToolAbuse:
    return signalCodeForAstFlag(Syntax::SyntaxLang::McpJsonRpc, bit);
  case ThreatCategory::None:
  default:
    return "ast.signal";
  }
}

[[nodiscard]] constexpr ThreatTaxonomy taxonomyForSemanticFlag(ThreatCategory cat,
                                                               uint32_t bit) noexcept {
  switch (cat) {
  case ThreatCategory::Sqli:
    if (bit & kSqliSignalSchemaMeta) return {89, "A03:2021", "T1087", "sqli"};
    if (bit & (kSqliSignalCommentSyntax | kSqliSignalEvasion)) {
      return {89, "A03:2021", "T1027", "sqli"};
    }
    return {89, "A03:2021", "T1190", "sqli"};
  case ThreatCategory::Xss:
    if (bit & kXssSignalEvasion) return {79, "A03:2021", "T1027", "xss"};
    return {79, "A03:2021", "T1059.007", "xss"};
  case ThreatCategory::CmdInjection:
    if (bit & kCmdSignalSensitivePath) return {78, "A03:2021", "T1005", "cmdi"};
    if (bit & (kCmdSignalRedirectionOrIfs | kCmdSignalEvasion)) {
      return {78, "A03:2021", "T1027", "cmdi"};
    }
    return {78, "A03:2021", "T1059.004", "cmdi"};
  case ThreatCategory::PathTraversal:
    if (bit & kPathSignalSensitiveTarget) return {22, "A01:2021", "T1005", "lfi"};
    if (bit & kPathSignalWrapperScheme) return {98, "A03:2021", "T1190", "lfi"};
    if (bit & (kPathSignalObfuscatedTraversal | kPathSignalNullByte)) {
      return {22, "A01:2021", "T1027", "lfi"};
    }
    return {22, "A01:2021", "T1190", "lfi"};
  case ThreatCategory::Ssti:
    return taxonomyForAstFlag(Syntax::SyntaxLang::Template, bit);
  case ThreatCategory::Ssrf:
    return taxonomyForAstFlag(Syntax::SyntaxLang::SsrfUrl, bit);
  case ThreatCategory::PromptInjection:
  case ThreatCategory::McpToolAbuse:
    return taxonomyForAstFlag(Syntax::SyntaxLang::McpJsonRpc, bit);
  case ThreatCategory::None:
  default:
    return {0, "A00", "T1190", "unknown"};
  }
}

/**
 * Validate a UTF-8 multibyte sequence starting at `sv[pos]` (where `sv[pos] >= 0x80`).
 * Rejects overlong encodings, UTF-16 surrogates (U+D800..U+DFFF), codepoints > U+10FFFF,
 * lone continuation bytes, and truncated sequences. Returns sequence length (2..4) or 0.
 */
[[nodiscard]] inline size_t validUtf8SeqLen(std::string_view sv, size_t pos) noexcept {
  const size_t rem = sv.size() - pos;
  const unsigned char b0 = static_cast<unsigned char>(sv[pos]);
  if (b0 >= 0xC2u && b0 <= 0xDFu) {
    if (rem >= 2 && (static_cast<unsigned char>(sv[pos + 1]) & 0xC0u) == 0x80u) {
      return 2;
    }
    return 0;
  }
  if (b0 >= 0xE0u && b0 <= 0xEFu) {
    if (rem < 3) return 0;
    const unsigned char b1 = static_cast<unsigned char>(sv[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(sv[pos + 2]);
    if ((b2 & 0xC0u) != 0x80u) return 0;
    if (b0 == 0xE0u) return (b1 >= 0xA0u && b1 <= 0xBFu) ? 3u : 0u;
    if (b0 == 0xEDu) return (b1 >= 0x80u && b1 <= 0x9Fu) ? 3u : 0u;
    return ((b1 & 0xC0u) == 0x80u) ? 3u : 0u;
  }
  if (b0 >= 0xF0u && b0 <= 0xF4u) {
    if (rem < 4) return 0;
    const unsigned char b1 = static_cast<unsigned char>(sv[pos + 1]);
    const unsigned char b2 = static_cast<unsigned char>(sv[pos + 2]);
    const unsigned char b3 = static_cast<unsigned char>(sv[pos + 3]);
    if ((b2 & 0xC0u) != 0x80u || (b3 & 0xC0u) != 0x80u) return 0;
    if (b0 == 0xF0u) return (b1 >= 0x90u && b1 <= 0xBFu) ? 4u : 0u;
    if (b0 == 0xF4u) return (b1 >= 0x80u && b1 <= 0x8Fu) ? 4u : 0u;
    return ((b1 & 0xC0u) == 0x80u) ? 4u : 0u;
  }
  return 0;
}

/**
 * Truncate `s` to at most `max_bytes` without splitting a valid multi-byte UTF-8 sequence.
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
    return s.substr(0, max_bytes);
  }
  const unsigned char lead = static_cast<unsigned char>(s[cut - 1]);
  size_t expected_len = 1;
  if ((lead & 0x80u) == 0) {
    expected_len = 1;
  } else if (lead >= 0xC2u && lead <= 0xDFu) {
    expected_len = 2;
  } else if (lead >= 0xE0u && lead <= 0xEFu) {
    expected_len = 3;
  } else if (lead >= 0xF0u && lead <= 0xF4u) {
    expected_len = 4;
  } else {
    return s.substr(0, max_bytes);
  }
  const size_t available = max_bytes - (cut - 1);
  if (available < expected_len) {
    return s.substr(0, cut - 1);
  }
  return s.substr(0, max_bytes);
}

/**
 * Advance `pos` past any leading UTF-8 continuation bytes (at most 3) so a context window slice
 * never starts in the middle of a multi-byte UTF-8 character.
 */
[[nodiscard]] inline size_t alignUtf8StartForward(std::string_view s, size_t pos) noexcept {
  size_t steps = 0;
  while (pos < s.size() && steps < 3 && (static_cast<unsigned char>(s[pos]) & 0xC0u) == 0x80u) {
    ++pos;
    ++steps;
  }
  return pos;
}

[[nodiscard]] inline uint64_t fnv1a64(std::string_view s) noexcept {
  uint64_t h = 14695981039346656037ULL;
  for (char c : s) {
    h ^= static_cast<unsigned char>(c);
    h *= 1099511628211ULL;
  }
  return h;
}

[[nodiscard]] inline PayloadFingerprint computeFingerprint(std::string_view raw,
                                                           std::string_view canonical) noexcept {
  PayloadFingerprint fp;
  fp.raw_bytes = static_cast<uint32_t>(raw.size());
  fp.canonical_bytes = static_cast<uint32_t>(canonical.size());
  fp.fnv1a_64_hash = fnv1a64(canonical);
  if (raw.empty()) {
    return fp;
  }

  std::array<uint16_t, 256> freq{};
  uint64_t seen[4]{0, 0, 0, 0};
  uint32_t non_ascii = 0;
  uint32_t special = 0;
  const size_t n = std::min<size_t>(raw.size(), 4096);
  const auto* p = reinterpret_cast<const unsigned char*>(raw.data());
  for (size_t i = 0; i < n; ++i) {
    const unsigned char u = p[i];
    ++freq[u];
    seen[u >> 6] |= (1ULL << (u & 63u));
    if (u >= 0x80u) {
      ++non_ascii;
    } else if (!(Syntax::detail::isAsciiAlnum(static_cast<char>(u)) || u == ' ')) {
      ++special;
    }
  }

  // Exact Shannon entropy via H = log2(n) - (1/n) * sum_{c>1} c * log2(c) using a 65-entry LUT
  // so typical payloads invoke std::log2 ONLY ONCE instead of 30-100 times.
  static constexpr std::array<double, 65> kCLog2C = {
      0.0,
      0.0,
      2.0,
      4.7548875021634682,
      8.0,
      11.60964047443681,
      15.509775004326936,
      19.651484454403228,
      24.0,
      28.529325012980809,
      33.219280948873624,
      38.053747805010268,
      43.019550008653873,
      48.105716335834195,
      53.302968908806456,
      58.603358934127783,
      64.0,
      69.486868301255768,
      75.058650025961612,
      80.710622755428119,
      86.438561897747249,
      92.23866587835397,
      98.107495610020536,
      104.0419249893113,
      110.03910001730775,
      116.09640474436812,
      122.21143267166839,
      128.38196255841365,
      134.6059378176129,
      140.88144885869957,
      147.20671786825557,
      153.58008562199313,
      160.0,
      166.46500593882897,
      172.97373660251154,
      179.52490559307381,
      186.11730005192322,
      192.74977452827116,
      199.42124551085624,
      206.13068653562769,
      212.8771237954945,
      219.65963218934144,
      226.47733175670794,
      233.3293844521902,
      240.21499122004107,
      247.13338933483536,
      254.0838499786226,
      261.06567602884894,
      268.07820003461552,
      275.12078236164518,
      282.1928094887362,
      289.29369244054624,
      296.42286534333675,
      303.57978409184955,
      310.76392511682729,
      317.97478424385628,
      325.21187563522579,
      332.47473080739024,
      339.76289771739914,
      347.07593991234864,
      354.41343573651113,
      361.7749775913361,
      369.16017124398627,
      376.56863518049477,
      384.0,
  };

  double sum_c_log2_c = 0.0;
  for (size_t w = 0; w < 4; ++w) {
    uint64_t bits = seen[w];
    const size_t base = w * 64u;
    while (bits != 0) {
      const unsigned bit = static_cast<unsigned>(std::countr_zero(bits));
      bits &= (bits - 1ULL);
      const uint16_t c = freq[base + bit];
      if (c > 1u) {
        if (c < kCLog2C.size()) {
          sum_c_log2_c += kCLog2C[c];
        } else {
          sum_c_log2_c += static_cast<double>(c) * std::log2(static_cast<double>(c));
        }
      }
    }
  }
  const double ent =
      std::max(0.0, std::log2(static_cast<double>(n)) - sum_c_log2_c / static_cast<double>(n));
  fp.shannon_entropy_x100 = static_cast<uint16_t>(std::min<double>(800.0, ent * 100.0 + 0.5));
  fp.non_ascii_ratio_pct = static_cast<uint8_t>((non_ascii * 100u) / n);
  fp.special_char_ratio_pct = static_cast<uint8_t>((special * 100u) / n);
  return fp;
}

/**
 * Cold-path DLP auto-scanner powered by Common::DlpScanner + RedactionPlan so forensic snippets
 * NEVER leak customer JWTs, AWS/Alibaba/API keys, PEM private keys, Luhn credit cards, Chinese
 * Resident IDs (GB 11643-1999), or password/secret assignments.
 */
[[nodiscard]] inline std::string redactForExplain(
    std::string_view text, bool enable_redact, size_t max_len, bool& out_redacted,
    std::vector<std::string_view>& out_cats,
    std::vector<RedactionSpan>* out_merged_spans = nullptr, size_t scan_cap = 2048) {
  const std::string_view bounded = truncateUtf8Safe(text, scan_cap);
  if (!enable_redact || bounded.empty()) {
    return std::string(truncateUtf8Safe(bounded, max_len));
  }

  DlpScanConfig dlp_cfg;
  // Exclude noisy generic email/mobile unless high-confidence secrets + checksum PII (CC/CN_ID)
  dlp_cfg.enabled_categories = kDlpSecretsMask | kDlpCreditCard | kDlpCnIdCard;
  dlp_cfg.max_scan_bytes = scan_cap;
  // SECURITY: the default 64-finding cap lets an attacker prepend 64 decoy secrets so a real one
  // after them is never redacted. Every finding consumes >= 1 byte, so cap >= bytes can never
  // saturate.
  dlp_cfg.max_findings = std::max<size_t>(64, bounded.size());
  const DlpScanResult sr = DlpScanner::scan(bounded, dlp_cfg);
  if (!sr.hasFindings()) {
    return std::string(truncateUtf8Safe(bounded, max_len));
  }

  for (const auto& f : sr.findings) {
    const std::string_view cat = DlpScanner::categoryCode(f.category);
    if (std::find(out_cats.begin(), out_cats.end(), cat) == out_cats.end()) {
      out_cats.push_back(cat);
    }
  }
  out_redacted = true;
  RedactionResult rr = DlpScanner::buildRedactionPlan(sr, true).applyStatic(bounded);
  if (out_merged_spans != nullptr) {
    *out_merged_spans = std::move(rr.merged_spans);
  }
  if (max_len != std::string_view::npos && rr.output.size() > max_len) {
    const size_t safe_len = truncateUtf8Safe(rr.output, max_len).size();
    rr.output.resize(safe_len);
  }
  return rr.output;
}

/**
 * Exact byte-offset translator from unredacted `canonical` into `redacted_canonical` using the
 * non-overlapping `merged_spans` emitted by RedactionPlan::applyStatic().
 * When `snap_end == true` and `orig_pos` falls strictly inside a redacted span (s.start, s.end),
 * snaps to the END of the replacement placeholder so spans overlapping secrets stay intact.
 */
[[nodiscard]] inline size_t mapOffsetToRedacted(size_t orig_pos,
                                                const std::vector<RedactionSpan>& merged_spans,
                                                size_t redacted_size,
                                                bool snap_end = false) noexcept {
  int64_t delta = 0;
  for (const auto& s : merged_spans) {
    if (s.end <= s.start) {
      continue;
    }
    const size_t repl_len = s.replacement.empty() ? 10u : s.replacement.size();
    if (orig_pos >= s.end) {
      delta += static_cast<int64_t>(repl_len) - static_cast<int64_t>(s.end - s.start);
    } else if (orig_pos > s.start) {
      const int64_t base = static_cast<int64_t>(s.start) + delta;
      const int64_t mapped = snap_end ? (base + static_cast<int64_t>(repl_len)) : base;
      if (mapped <= 0) {
        return 0;
      }
      return std::min<size_t>(static_cast<size_t>(mapped), redacted_size);
    } else {
      break;
    }
  }
  const int64_t mapped = static_cast<int64_t>(orig_pos) + delta;
  if (mapped <= 0) {
    return 0;
  }
  return std::min<size_t>(static_cast<size_t>(mapped), redacted_size);
}

inline constexpr char kHexDigits[17] = "0123456789abcdef";

inline constexpr std::array<uint8_t, 256> kJsonSafeAscii = []() constexpr {
  std::array<uint8_t, 256> t{};
  for (int i = 0x20; i <= 0x7E; ++i) {
    t[static_cast<size_t>(i)] = 1;
  }
  t[static_cast<size_t>('"')] = 0;
  t[static_cast<size_t>('\\')] = 0;
  return t;
}();

template <size_t N>
inline void appendLit(std::string& out, const char (&lit)[N]) {
  out.append(lit, N - 1);
}

template <typename IntT>
inline void appendInt(std::string& out, IntT v) {
  if constexpr (std::is_unsigned_v<IntT>) {
    if (v < 10u) {
      out.push_back(static_cast<char>('0' + v));
      return;
    }
    if (v < 100u) {
      char buf[2] = {static_cast<char>('0' + (v / 10u)), static_cast<char>('0' + (v % 10u))};
      out.append(buf, 2);
      return;
    }
    if (v < 1000u) {
      char buf[3] = {static_cast<char>('0' + (v / 100u)),
                     static_cast<char>('0' + ((v / 10u) % 10u)),
                     static_cast<char>('0' + (v % 10u))};
      out.append(buf, 3);
      return;
    }
  }
  char buf[32];
  auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
  if (ec == std::errc{}) {
    out.append(buf, static_cast<size_t>(ptr - buf));
  } else {
    out.push_back('0');
  }
}

inline void appendHex32(std::string& out, uint32_t v) {
  char buf[10];
  buf[0] = '0';
  buf[1] = 'x';
  if (v == 0) {
    buf[2] = '0';
    out.append(buf, 3);
    return;
  }
  char tmp[8];
  size_t len = 0;
  while (v != 0) {
    tmp[len++] = kHexDigits[v & 0x0Fu];
    v >>= 4;
  }
  for (size_t i = 0; i < len; ++i) {
    buf[2 + i] = tmp[len - 1 - i];
  }
  out.append(buf, 2 + len);
}

inline void appendHex64Fixed16(std::string& out, uint64_t v) {
  char buf[16];
  for (int i = 15; i >= 0; --i) {
    buf[i] = kHexDigits[v & 0x0Fu];
    v >>= 4;
  }
  out.append(buf, 16);
}

inline void appendFixed4Clamped01(std::string& out, float raw_prob) {
  const double safe =
      std::isfinite(raw_prob) ? std::clamp(static_cast<double>(raw_prob), 0.0, 1.0) : 0.0;
  const uint32_t scaled = static_cast<uint32_t>(safe * 10000.0 + 0.5);
  const uint32_t whole = scaled / 10000u;
  const uint32_t frac = scaled % 10000u;
  char buf[6] = {
      static_cast<char>('0' + whole),
      '.',
      static_cast<char>('0' + (frac / 1000u)),
      static_cast<char>('0' + ((frac / 100u) % 10u)),
      static_cast<char>('0' + ((frac / 10u) % 10u)),
      static_cast<char>('0' + (frac % 10u)),
  };
  out.append(buf, 6);
}

inline void appendJsonKnownSafe(std::string& out, std::string_view sv) {
  out.push_back('"');
  out.append(sv.data(), sv.size());
  out.push_back('"');
}

/**
 * Fast LUT-accelerated RFC 8259 JSON string escaper with strict UTF-8 validation.
 * - Contiguous safe ASCII runs are appended via single memcpy.
 * - Valid multi-byte UTF-8 sequences are preserved intact.
 * - Control bytes (<0x20, 0x7F) and invalid/truncated/overlong/surrogate UTF-8 bytes are escaped
 *   as `\u00xx` so emitted JSON is ALWAYS valid UTF-8 and valid RFC 8259 JSON.
 * - If `max_out_size` is provided, stops cleanly (with closing quote) once `out.size()` reaches
 *   the budget so hostile control-char fields never blow `max_bytes`.
 */
inline void appendJsonEscaped(std::string& out, std::string_view sv,
                              size_t max_raw_len = std::string_view::npos,
                              size_t max_out_size = std::string_view::npos) {
  if (max_raw_len != std::string_view::npos && sv.size() > max_raw_len) {
    sv = truncateUtf8Safe(sv, max_raw_len);
  }
  out.push_back('"');
  const char* const data = sv.data();
  const size_t n = sv.size();
  size_t i = 0;
  while (i < n) {
    const size_t run_start = i;
    while (i < n && kJsonSafeAscii[static_cast<unsigned char>(data[i])]) {
      ++i;
    }
    if (i > run_start) {
      size_t run_len = i - run_start;
      if (max_out_size != std::string_view::npos) {
        if (out.size() + 1 >= max_out_size) break;
        const size_t avail = max_out_size - out.size() - 1;
        if (run_len > avail) {
          out.append(data + run_start, avail);
          break;
        }
      }
      out.append(data + run_start, run_len);
      if (i >= n) break;
    }
    const unsigned char u = static_cast<unsigned char>(data[i]);
    if (u < 0x80u) {
      const char* esc = nullptr;
      size_t esc_len = 2;
      char ubuf[6];
      switch (u) {
      case '"': esc = "\\\""; break;
      case '\\': esc = "\\\\"; break;
      case '\b': esc = "\\b"; break;
      case '\f': esc = "\\f"; break;
      case '\n': esc = "\\n"; break;
      case '\r': esc = "\\r"; break;
      case '\t': esc = "\\t"; break;
      default:
        ubuf[0] = '\\';
        ubuf[1] = 'u';
        ubuf[2] = '0';
        ubuf[3] = '0';
        ubuf[4] = kHexDigits[(u >> 4) & 0x0Fu];
        ubuf[5] = kHexDigits[u & 0x0Fu];
        esc = ubuf;
        esc_len = 6;
        break;
      }
      if (max_out_size != std::string_view::npos && out.size() + esc_len + 1 > max_out_size) {
        break;
      }
      out.append(esc, esc_len);
      ++i;
    } else {
      const size_t seq_len = validUtf8SeqLen(sv, i);
      if (seq_len > 0) {
        if (max_out_size != std::string_view::npos && out.size() + seq_len + 1 > max_out_size) {
          break;
        }
        out.append(data + i, seq_len);
        i += seq_len;
      } else {
        if (max_out_size != std::string_view::npos && out.size() + 7 > max_out_size) {
          break;
        }
        char ubuf[6] = {'\\', 'u', '0', '0', kHexDigits[(u >> 4) & 0x0Fu], kHexDigits[u & 0x0Fu]};
        out.append(ubuf, 6);
        ++i;
      }
    }
  }
  out.push_back('"');
}

inline void pushUniqueCode(std::vector<std::string_view>& vec, std::string_view code) {
  if (std::find(vec.begin(), vec.end(), code) == vec.end()) {
    vec.push_back(code);
  }
}

/**
 * Direct-pointer bounded JSON writer targeting a caller-supplied buffer (typically stack-allocated
 * 4KB buffer). Eliminates per-field std::string::append out-of-line overhead and double-buffering
 * while guaranteeing zero buffer overrun and O(1) pointer-assignment rollback.
 */
class FastJsonWriter final {
public:
  FastJsonWriter(char* buf, size_t cap) noexcept : base_(buf), cur_(buf), end_(buf + cap) {}

  [[nodiscard]] size_t size() const noexcept { return static_cast<size_t>(cur_ - base_); }
  [[nodiscard]] size_t remaining() const noexcept { return static_cast<size_t>(end_ - cur_); }
  [[nodiscard]] bool overflowed() const noexcept { return overflow_; }
  [[nodiscard]] char* checkpoint() const noexcept { return cur_; }
  void rollback(char* cp) noexcept {
    cur_ = cp;
    overflow_ = false;
  }

  inline void put(char c) noexcept {
    if (cur_ < end_) [[likely]] {
      *cur_++ = c;
    } else {
      overflow_ = true;
    }
  }

  inline void writeRaw(const char* src, size_t len) noexcept {
    if (static_cast<size_t>(end_ - cur_) >= len) [[likely]] {
      if (len > 0) {
        std::memcpy(cur_, src, len);
        cur_ += len;
      }
    } else {
      overflow_ = true;
    }
  }

  template <size_t N>
  inline void writeLit(const char (&lit)[N]) noexcept {
    writeRaw(lit, N - 1);
  }

  inline void writeBool(bool v) noexcept {
    if (v) writeLit("true");
    else writeLit("false");
  }

  inline void writeJsonKnownSafe(std::string_view sv) noexcept {
    const size_t need = sv.size() + 2;
    if (static_cast<size_t>(end_ - cur_) >= need) [[likely]] {
      *cur_++ = '"';
      if (!sv.empty()) {
        std::memcpy(cur_, sv.data(), sv.size());
        cur_ += sv.size();
      }
      *cur_++ = '"';
    } else {
      overflow_ = true;
    }
  }

  template <typename IntT>
  inline void writeInt(IntT v) noexcept {
    if constexpr (std::is_unsigned_v<IntT>) {
      if (v < 10u) {
        put(static_cast<char>('0' + v));
        return;
      }
      if (v < 100u) {
        if (static_cast<size_t>(end_ - cur_) >= 2u) [[likely]] {
          cur_[0] = static_cast<char>('0' + (v / 10u));
          cur_[1] = static_cast<char>('0' + (v % 10u));
          cur_ += 2;
        } else {
          overflow_ = true;
        }
        return;
      }
      if (v < 1000u) {
        if (static_cast<size_t>(end_ - cur_) >= 3u) [[likely]] {
          cur_[0] = static_cast<char>('0' + (v / 100u));
          cur_[1] = static_cast<char>('0' + ((v / 10u) % 10u));
          cur_[2] = static_cast<char>('0' + (v % 10u));
          cur_ += 3;
        } else {
          overflow_ = true;
        }
        return;
      }
    }
    auto [ptr, ec] = std::to_chars(cur_, end_, v);
    if (ec == std::errc{}) [[likely]] {
      cur_ = ptr;
    } else {
      overflow_ = true;
    }
  }

  inline void writeHex32(uint32_t v) noexcept {
    if (v == 0) {
      writeLit("0x0");
      return;
    }
    char tmp[8];
    size_t len = 0;
    while (v != 0) {
      tmp[len++] = kHexDigits[v & 0x0Fu];
      v >>= 4;
    }
    if (static_cast<size_t>(end_ - cur_) < 2 + len) [[unlikely]] {
      overflow_ = true;
      return;
    }
    *cur_++ = '0';
    *cur_++ = 'x';
    for (size_t i = 0; i < len; ++i) {
      *cur_++ = tmp[len - 1 - i];
    }
  }

  inline void writeHex64Fixed16(uint64_t v) noexcept {
    if (static_cast<size_t>(end_ - cur_) < 16u) [[unlikely]] {
      overflow_ = true;
      return;
    }
    for (int i = 15; i >= 0; --i) {
      cur_[i] = kHexDigits[v & 0x0Fu];
      v >>= 4;
    }
    cur_ += 16;
  }

  inline void writeFixed4Clamped01(float raw_prob) noexcept {
    if (static_cast<size_t>(end_ - cur_) < 6u) [[unlikely]] {
      overflow_ = true;
      return;
    }
    const double safe =
        std::isfinite(raw_prob) ? std::clamp(static_cast<double>(raw_prob), 0.0, 1.0) : 0.0;
    const uint32_t scaled = static_cast<uint32_t>(safe * 10000.0 + 0.5);
    const uint32_t whole = scaled / 10000u;
    const uint32_t frac = scaled % 10000u;
    cur_[0] = static_cast<char>('0' + whole);
    cur_[1] = '.';
    cur_[2] = static_cast<char>('0' + (frac / 1000u));
    cur_[3] = static_cast<char>('0' + ((frac / 100u) % 10u));
    cur_[4] = static_cast<char>('0' + ((frac / 10u) % 10u));
    cur_[5] = static_cast<char>('0' + (frac % 10u));
    cur_ += 6;
  }

  /**
   * Write a JSON-escaped string directly into `cur_` using 256-entry LUT + strict UTF-8 validation.
   * - If `truncate_at_limit == true`: cleanly truncates at `field_limit` (never sets overflow unless
   *   even `""` cannot fit) — ideal for caller-supplied header fields.
   * - If `truncate_at_limit == false`: sets `overflow_ = true` immediately when the escaped string
   *   cannot fit within `field_limit` — ideal for array elements that should atomically roll back.
   */
  inline void writeJsonEscaped(std::string_view sv, size_t max_raw_len, size_t field_limit_abs,
                               bool truncate_at_limit) noexcept {
    if (max_raw_len != std::string_view::npos && sv.size() > max_raw_len) {
      sv = truncateUtf8Safe(sv, max_raw_len);
    }
    char* const hard_end =
        (field_limit_abs < static_cast<size_t>(end_ - base_)) ? (base_ + field_limit_abs) : end_;
    if (cur_ + 2 > hard_end) [[unlikely]] {
      overflow_ = true;
      return;
    }
    *cur_++ = '"';
    char* const content_end = hard_end - 1; // Always reserve 1 byte for closing '"'

    const char* const data = sv.data();
    const size_t n = sv.size();
    size_t i = 0;
    while (i < n) {
      const size_t run_start = i;
      while (i < n && kJsonSafeAscii[static_cast<unsigned char>(data[i])]) {
        ++i;
      }
      if (i > run_start) {
        const size_t run_len = i - run_start;
        const size_t avail = static_cast<size_t>(content_end - cur_);
        if (run_len > avail) [[unlikely]] {
          if (truncate_at_limit) {
            if (avail > 0) {
              std::memcpy(cur_, data + run_start, avail);
              cur_ += avail;
            }
            break;
          }
          overflow_ = true;
          return;
        }
        std::memcpy(cur_, data + run_start, run_len);
        cur_ += run_len;
        if (i >= n) break;
      }

      const unsigned char u = static_cast<unsigned char>(data[i]);
      if (u < 0x80u) {
        char esc_buf[6];
        size_t esc_len = 2;
        switch (u) {
        case '"': esc_buf[0] = '\\'; esc_buf[1] = '"'; break;
        case '\\': esc_buf[0] = '\\'; esc_buf[1] = '\\'; break;
        case '\b': esc_buf[0] = '\\'; esc_buf[1] = 'b'; break;
        case '\f': esc_buf[0] = '\\'; esc_buf[1] = 'f'; break;
        case '\n': esc_buf[0] = '\\'; esc_buf[1] = 'n'; break;
        case '\r': esc_buf[0] = '\\'; esc_buf[1] = 'r'; break;
        case '\t': esc_buf[0] = '\\'; esc_buf[1] = 't'; break;
        default:
          esc_buf[0] = '\\';
          esc_buf[1] = 'u';
          esc_buf[2] = '0';
          esc_buf[3] = '0';
          esc_buf[4] = kHexDigits[(u >> 4) & 0x0Fu];
          esc_buf[5] = kHexDigits[u & 0x0Fu];
          esc_len = 6;
          break;
        }
        if (static_cast<size_t>(content_end - cur_) < esc_len) [[unlikely]] {
          if (truncate_at_limit) break;
          overflow_ = true;
          return;
        }
        std::memcpy(cur_, esc_buf, esc_len);
        cur_ += esc_len;
        ++i;
      } else {
        const size_t seq_len = validUtf8SeqLen(sv, i);
        if (seq_len > 0) {
          if (static_cast<size_t>(content_end - cur_) < seq_len) [[unlikely]] {
            if (truncate_at_limit) break;
            overflow_ = true;
            return;
          }
          std::memcpy(cur_, data + i, seq_len);
          cur_ += seq_len;
          i += seq_len;
        } else {
          if (static_cast<size_t>(content_end - cur_) < 6u) [[unlikely]] {
            if (truncate_at_limit) break;
            overflow_ = true;
            return;
          }
          cur_[0] = '\\';
          cur_[1] = 'u';
          cur_[2] = '0';
          cur_[3] = '0';
          cur_[4] = kHexDigits[(u >> 4) & 0x0Fu];
          cur_[5] = kHexDigits[u & 0x0Fu];
          cur_ += 6;
          ++i;
        }
      }
    }
    *cur_++ = '"';
  }

private:
  char* base_;
  char* cur_;
  char* end_;
  bool overflow_{false};
};

} // namespace explain_detail

/**
 * Cold-path forensic ExplainRecord builder.
 * NEVER called on PassFast traffic when ExplainLevel <= OnGrayOrBlock.
 */
namespace explain_detail {

/**
 * Snapshot of the exact fusion inputs that TriEngineDecisionMatrix::evaluate() consumed.
 * Mirrors tri_engine_decision.h steps 1-7; any drift is surfaced (never hidden) as
 * FusionTrace::replay_consistent=false plus a `fusion.unexplained_residual` ledger entry.
 */
[[nodiscard]] inline FusionTrace makeFusionTrace(const TriEngineInput& in, const TriEngineDecision& d,
                                                 const TriEngineConfig& cfg) noexcept {
  FusionTrace t;
  t.gray_zone_low = cfg.gray_zone_low;
  t.block_threshold = cfg.block_threshold;
  t.anti_fp_gray_cap = cfg.anti_fp_gray_cap;
  t.syntax_breakout_shortcircuit = cfg.syntax_breakout_shortcircuit;
  t.weight_rule = cfg.weight_rule;
  t.weight_syntax = cfg.weight_syntax;
  t.weight_l1_semantic = cfg.weight_l1_semantic;
  if (in.contract_verdict == ContractVerdict::FastAllow) {
    t.short_circuit = 1;
  } else if (in.contract_verdict == ContractVerdict::BlockViolation) {
    t.short_circuit = 2;
  } else if (in.tier1_cve_hit) {
    t.short_circuit = 3;
  }
  const bool is_code = (in.field_type == FieldType::CodeOrPrompt);
  const bool is_free = (in.field_type == FieldType::FreeText);
  t.rule_score = in.rule_anomaly_score;
  t.rule_part = (is_code && in.contract_verdict == ContractVerdict::SkipInjectionRules)
                    ? 0
                    : in.rule_anomaly_score;
  t.syntax_conf = d.syntax.confidence;
  t.syntax_breakout = d.syntax.isBreakout();
  t.syntax_suspicious = (d.syntax.context == Syntax::ExecutionContext::SuspiciousExpr);
  t.syntax_pure_data = (d.syntax.context == Syntax::ExecutionContext::PureData);
  t.syntax_evasion_depth = d.syntax.evasion_depth;
  t.l1_effective = is_free ? std::max({d.semantic.xss.score, d.semantic.ssrf.score,
                                       d.semantic.ssti.score, d.semantic.prompt_injection.score,
                                       d.semantic.mcp_tool_abuse.score})
                           : d.semantic.max_score;
  t.l1_lfi_score = d.semantic.path_traversal.score;
  t.field_free_or_code = is_free || is_code;
  uint32_t boost = 0;
  if (in.session.probing_events_60s >= 3) boost += 12;
  if (in.session.error_oracle_count >= 2) boost += 10;
  if (in.session.id_enum_velocity >= 20) boost += 15;
  t.session_boost = static_cast<uint8_t>(std::min<uint32_t>(25u, boost));
  t.depth_limit_hit = !in.payload.empty() && cfg.syntax_cfg.enable_auto_canonicalize &&
                      in.preferred_lang != Syntax::SyntaxLang::DbSql &&
                      (d.semantic.canonicalize_flags & kCanonicalizeFlagDepthLimitHit) != 0;
  return t;
}

struct FusionReplayOptions {
  bool disable_anti_fp{false};
  bool disable_session_boost{false};
};

/**
 * Exact integer replay of the fusion arithmetic. When `ledger` is non-null, appends one
 * ScoreContribution per step whose weighted_delta values sum exactly to the returned score.
 */
[[nodiscard]] inline uint8_t replayFusion(const FusionTrace& t, const FusionReplayOptions& opt,
                                          std::vector<ScoreContribution>* ledger) {
  auto push = [&](LedgerSource s, int64_t raw, int64_t delta, uint32_t w, std::string_view code) {
    if (ledger != nullptr) {
      ledger->push_back({s, static_cast<int16_t>(raw), static_cast<int16_t>(delta),
                         static_cast<uint16_t>(w), code});
    }
  };
  switch (t.short_circuit) {
  case 1:
    push(LedgerSource::Tier0Contract, 0, 0, 0, "contract.fast_allow");
    return 0;
  case 2:
    push(LedgerSource::Tier0Contract, 100, 100, 100, "contract.violation");
    return 100;
  case 3:
    push(LedgerSource::Tier1Cve, 100, 100, 100, "tier1.cve_hit");
    return 100;
  default:
    break;
  }

  const uint32_t conf = t.syntax_conf;
  // Step 4: confirmed AST breakout short-circuit -> max(conf, raw rule score)
  if (t.syntax_breakout && conf >= t.syntax_breakout_shortcircuit) {
    push(LedgerSource::Tier2SyntaxAst, conf, conf, 100, "syntax.breakout_short_circuit");
    if (t.rule_score > conf) {
      push(LedgerSource::Tier2Rule, t.rule_score, t.rule_score - conf, 100,
           "rule.peak_over_syntax");
    }
    return static_cast<uint8_t>(std::max<uint32_t>(conf, t.rule_score));
  }

  // Step 5: weighted fusion. Cumulative floors make the three deltas sum to the engine's
  // single floor((r*wr + c*ws + l*wl) / 100) exactly.
  const uint32_t rule_part = t.rule_part;
  const uint32_t l1 = t.l1_effective;
  const uint32_t s1 = rule_part * t.weight_rule;
  const uint32_t s2 = s1 + conf * t.weight_syntax;
  const uint32_t s3 = s2 + l1 * t.weight_l1_semantic;
  if (t.rule_score > 0 && rule_part == 0) {
    push(LedgerSource::Tier2Rule, t.rule_score, 0, 0, "rule.suppressed_code_or_prompt");
  }
  if (rule_part > 0) {
    push(LedgerSource::Tier2Rule, rule_part, s1 / 100u, t.weight_rule, "rule.crs_anomaly");
  }
  if (conf > 0 || t.syntax_pure_data) {
    push(LedgerSource::Tier2SyntaxAst, conf, s2 / 100u - s1 / 100u, t.weight_syntax,
         t.syntax_breakout ? "syntax.confirmed_breakout" : "syntax.pure_data_or_suspicious");
  }
  if (l1 > 0) {
    push(LedgerSource::Tier3L1Semantic, l1, s3 / 100u - s2 / 100u, t.weight_l1_semantic,
         "l1.micro_semantic");
  }
  uint32_t combined = s3 / 100u;
  const uint32_t boost = opt.disable_session_boost ? 0u : t.session_boost;
  if (boost > 0) {
    push(LedgerSource::Tier3SessionBehavior, boost, boost, 100, "session.window_boost");
    combined += boost;
  }
  auto lift = [&](uint32_t cand, LedgerSource s, std::string_view code) {
    if (cand > combined) {
      push(s, cand, cand - combined, 100, code);
      combined = cand;
    }
  };
  if (t.syntax_breakout) {
    lift(conf, LedgerSource::Tier2SyntaxAst, "fusion.breakout_peak_lift");
  }
  if (rule_part >= 60 && l1 >= 60) {
    lift((rule_part + l1) / 2u + boost, LedgerSource::FusionAdjustment,
         "fusion.rule_l1_consensus_lift");
  }
  if (!t.field_free_or_code && t.l1_lfi_score >= 80u) {
    lift(static_cast<uint32_t>(t.l1_lfi_score) + boost, LedgerSource::Tier3L1Semantic,
         "l1.path_traversal_high_conf_lift");
  }
  // Step 6: Anti-FP invariant
  const bool pure_data_no_evasion = t.syntax_pure_data && t.syntax_evasion_depth == 0;
  if (!opt.disable_anti_fp && pure_data_no_evasion &&
      (t.field_free_or_code || (l1 < 50 && rule_part > 0))) {
    if (combined >= t.block_threshold) {
      push(LedgerSource::AntiFpSuppression, combined,
           static_cast<int64_t>(t.anti_fp_gray_cap) - static_cast<int64_t>(combined), 0,
           "anti_fp.cap_pure_data_to_gray");
      combined = t.anti_fp_gray_cap;
    } else if (rule_part >= t.block_threshold) {
      // Flag-only branch: the standalone rule score would have blocked, but the fused score is
      // already below threshold; the cap changes nothing (delta 0).
      push(LedgerSource::AntiFpSuppression, rule_part, 0, 0, "anti_fp.rule_only_held_in_gray");
    }
  }
  if (t.syntax_suspicious) {
    lift(conf + boost, LedgerSource::Tier2SyntaxAst, "syntax.suspicious_expr_floor");
  }
  if (t.depth_limit_hit) {
    lift(static_cast<uint32_t>(t.gray_zone_low) + 15u + boost, LedgerSource::Tier2SyntaxAst,
         "canonicalize.depth_limit_escalation");
  }
  if (combined > 100u) {
    push(LedgerSource::FusionAdjustment, combined, 100 - static_cast<int64_t>(combined), 0,
         "fusion.clamp_100");
    combined = 100u;
  }
  return static_cast<uint8_t>(combined);
}

} // namespace explain_detail

class ExplainBuilder final {
public:
  [[nodiscard]] static constexpr bool shouldEmit(ExplainLevel level,
                                                 const FinalInlineVerdict& verdict) noexcept {
    switch (level) {
    case ExplainLevel::Off:
      return false;
    case ExplainLevel::OnBlockOnly:
      return verdict.action != L2Action::Allow;
    case ExplainLevel::OnGrayOrBlock:
      return verdict.action != L2Action::Allow || verdict.escalated_to_l2 ||
             verdict.async_mirror_audit ||
             (verdict.l1_decision.reason_flags & kReasonAntiFpCappedToGray) != 0;
    case ExplainLevel::FullTrace:
      return true;
    default:
      return false;
    }
  }

  [[nodiscard]] static ExplainRecord build(const TriEngineInput& in,
                                           const FinalInlineVerdict& verdict,
                                           const ExplainConfig& cfg,
                                           std::string_view request_id = {},
                                           std::string_view route_id = {},
                                           std::string_view field_name = {},
                                           std::string_view protocol = "http",
                                           uint64_t matched_rule_id = 0,
                                           uint32_t total_eval_us = 0,
                                           const TriEngineConfig& tri_cfg = {},
                                           const CrsEvalInfo* crs_eval = nullptr) {
    ExplainRecord rec;
    rec.schema_version = 1;
    rec.engine_snapshot_version = cfg.engine_snapshot_version;
    rec.request_id.assign(request_id.data(), request_id.size());
    rec.route_id.assign(route_id.data(), route_id.size());
    rec.protocol.assign(protocol.data(), protocol.size());
    rec.field_name.assign(field_name.data(), field_name.size());
    rec.field_type = in.field_type;
    rec.matched_rule_id = matched_rule_id;
    rec.total_eval_us = total_eval_us;

    const auto& d = verdict.l1_decision;
    rec.final_action = verdict.action;
    rec.tri_route = d.route;
    rec.l1_fused_score = d.fused_score;
    rec.reason_flags = d.reason_flags;
    rec.anti_fp_capped = (d.reason_flags & kReasonAntiFpCappedToGray) != 0;
    rec.l2_escalated = verdict.escalated_to_l2;
    rec.l2_fallback_used = verdict.l2_fallback_used;
    rec.budget_exhausted = d.syntax.budget_exhausted;
    rec.short_circuited =
        (d.reason_flags & (kReasonContractFastAllow | kReasonContractViolation |
                           kReasonTier1CveHit)) != 0 ||
        (d.syntax.isBreakout() && d.syntax.confidence >= tri_cfg.syntax_breakout_shortcircuit);
    rec.session_snapshot = in.session;

    // 1. Primary reason code (covers all L2Action values and shadow mode accurately)
    if ((d.reason_flags & kReasonContractFastAllow) != 0) {
      rec.primary_reason_code = "allow.contract_fast_allow";
    } else if (d.route == TriEngineRoute::ShadowAudit && verdict.action == L2Action::Allow) {
      rec.primary_reason_code = "audit.shadow_mode";
    } else if (verdict.action == L2Action::Challenge) {
      rec.primary_reason_code =
          verdict.escalated_to_l2 ? "challenge.l2_confirmed" : "challenge.policy";
    } else if (verdict.action == L2Action::Redact) {
      rec.primary_reason_code = "redact.dlp_or_l2";
    } else if ((d.reason_flags & kReasonContractViolation) != 0) {
      rec.primary_reason_code = "block.contract_violation";
    } else if ((d.reason_flags & kReasonTier1CveHit) != 0) {
      rec.primary_reason_code = "block.tier1_cve";
    } else if (verdict.action == L2Action::Block && verdict.escalated_to_l2 &&
               !verdict.l2_fallback_used) {
      rec.primary_reason_code = "block.l2_confirmed";
    } else if (verdict.action == L2Action::Block && verdict.l2_fallback_used) {
      rec.primary_reason_code = "block.l2_fail_closed";
    } else if (verdict.action == L2Action::Block && (d.reason_flags & kReasonSyntaxBreakout) != 0) {
      rec.primary_reason_code = "block.syntax_ast_breakout";
    } else if (verdict.action == L2Action::Block) {
      rec.primary_reason_code = "block.tri_engine_fusion";
    } else if (rec.anti_fp_capped && verdict.escalated_to_l2 && verdict.action == L2Action::Allow) {
      rec.primary_reason_code = "allow.l2_verified_after_anti_fp_cap";
    } else if (verdict.l2_fallback_used) {
      rec.primary_reason_code = "allow.l2_fail_open_fallback";
    } else if (verdict.escalated_to_l2 && verdict.action == L2Action::Allow) {
      rec.primary_reason_code = "allow.l2_verified";
    } else if (rec.anti_fp_capped && verdict.action == L2Action::Allow) {
      rec.primary_reason_code = "allow.anti_fp_capped_gray";
    } else if (d.route == TriEngineRoute::ShadowAudit) {
      rec.primary_reason_code = "audit.shadow_mode";
    } else {
      rec.primary_reason_code = "allow.clean";
    }

    // 2. Step-by-step cold-path Decode Lineage replay (L0 -> L1 -> L2 -> ...)
    // Zero-copy on layer 0 when unencoded; mirrors TriEngineDecisionMatrix max_input_bytes (8192B)
    // and max_depth=5 so evidence byte offsets stay aligned even on >2KB payloads.
    const Syntax::SyntaxConfig eff_syntax_cfg =
        Syntax::SyntaxEngine::normalizeConfig(tri_cfg.syntax_cfg);
    std::string_view current_view =
        explain_detail::truncateUtf8Safe(in.payload, eff_syntax_cfg.max_input_bytes);
    std::string current_owned;
    uint32_t all_canon_flags = d.semantic.canonicalize_flags;
    uint32_t replay_layers = 0;

    const bool tri_already_proved_unencoded =
        (d.semantic.canonicalize_layers == 0 && d.semantic.canonicalize_flags == kCanonicalizeFlagNone &&
         d.syntax.evasion_depth == 0 && (d.semantic.max_score > 0 || d.syntax.tokens_consumed > 0));

    if (!tri_already_proved_unencoded && eff_syntax_cfg.enable_auto_canonicalize &&
        in.preferred_lang != Syntax::SyntaxLang::DbSql && !current_view.empty()) {
      const size_t replay_limit = std::max<size_t>(cfg.max_lineage_steps, 5u);
      CanonicalizeConfig step_cfg;
      step_cfg.max_depth = 1;
      for (size_t layer = 1; layer <= replay_limit; ++layer) {
        auto step = AutoCanonicalize::canonicalize(current_view, step_cfg);
        if (!step.modified()) {
          all_canon_flags |= (step.flags_ & kCanonicalizeFlagTruncated);
          break;
        }
        ++replay_layers;
        // Single-step replay uses max_depth=1, which sets kCanonicalizeFlagDepthLimitHit whenever
        // a 2nd layer exists; mask it out here and only set it when total depth exceeds 5 layers.
        const uint32_t step_flags = step.flags_ & ~static_cast<uint32_t>(kCanonicalizeFlagDepthLimitHit);
        all_canon_flags |= step_flags;

        if (layer <= cfg.max_lineage_steps) {
          std::string_view tname = "canonicalize";
          if (step.hasFlag(kCanonicalizeFlagUrlDecoded)) tname = "urlDecode";
          else if (step.hasFlag(kCanonicalizeFlagUnicodeUrlDecoded)) tname = "unicodeUrlDecode";
          else if (step.hasFlag(kCanonicalizeFlagHtmlEntityDecoded)) tname = "htmlEntityDecode";
          else if (step.hasFlag(kCanonicalizeFlagBackslashDecoded)) tname = "backslashUnescape";
          else if (step.hasFlag(kCanonicalizeFlagNullStripped)) tname = "nullStrip";

          DecodeLineageStep dls;
          dls.layer = static_cast<uint8_t>(layer);
          dls.transform_name = tname;
          dls.input_len = static_cast<uint32_t>(current_view.size());
          dls.output_len = static_cast<uint32_t>(step.view().size());
          dls.flags = step_flags;
          dls.preview_redacted = explain_detail::redactForExplain(
              step.view(), cfg.redact_sensitive_spans, cfg.max_snippet_bytes, rec.redacted,
              rec.redacted_categories, nullptr,
              std::max<size_t>(2048u, step.view().size()));
          rec.decode_lineage.push_back(std::move(dls));
        }

        current_owned = std::move(step.owned_);
        current_view = current_owned;
      }

      if (replay_layers >= 2u) {
        all_canon_flags |= kCanonicalizeFlagMultiLayer;
      }
      if (replay_layers >= 5u && (all_canon_flags & kCanonicalizeFlagDepthLimitHit) == 0) {
        auto probe = AutoCanonicalize::canonicalize(current_view, step_cfg);
        if (probe.modified()) {
          all_canon_flags |= kCanonicalizeFlagDepthLimitHit;
        }
      }
    }
    rec.canonicalize_flags = all_canon_flags;

    // Evasion codes across AutoCanonicalize, all 11 Syntax AST analyzers, and L1 SemanticScorer
    if (rec.decode_lineage.size() >= 2 || (all_canon_flags & kCanonicalizeFlagMultiLayer) != 0) {
      explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.multi_layer_encoding");
    }
    if ((all_canon_flags & kCanonicalizeFlagDepthLimitHit) != 0) {
      explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.encoding_depth_limit");
    }
    if ((all_canon_flags & kCanonicalizeFlagNullStripped) != 0) {
      explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.null_byte_injection");
    }
    if ((all_canon_flags & kCanonicalizeFlagUnicodeUrlDecoded) != 0) {
      explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.unicode_url_encoding");
    }
    if (d.syntax.lang == Syntax::SyntaxLang::Sql || d.syntax.lang == Syntax::SyntaxLang::DbSql) {
      if ((d.syntax.ast_flags & Syntax::kSqlAstVersionedComment) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.mysql_versioned_comment");
      }
      if ((d.syntax.ast_flags & Syntax::kSqlAstCommentEvasion) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.sql_comment_obfuscation");
      }
      if ((d.syntax.ast_flags & Syntax::kSqlAstHexOrCharObfuscation) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.sql_hex_char_obfuscation");
      }
    } else if (d.syntax.lang == Syntax::SyntaxLang::HtmlJs) {
      if ((d.syntax.ast_flags & Syntax::kXssAstSchemeObfuscation) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.whatwg_ctrl_scheme");
      }
    } else if (d.syntax.lang == Syntax::SyntaxLang::ShellCmd) {
      if ((d.syntax.ast_flags & Syntax::kCmdAstIfsObfuscation) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.shell_ifs_obfuscation");
      }
    } else if (d.syntax.lang == Syntax::SyntaxLang::McpJsonRpc) {
      if ((d.syntax.ast_flags & Syntax::kMcpAstZeroWidthStego) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.utf8_zero_width_stego");
      }
    } else if (d.syntax.lang == Syntax::SyntaxLang::SsrfUrl) {
      if ((d.syntax.ast_flags & Syntax::kSsrfAstObfuscatedIp) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.obfuscated_ip_encoding");
      }
      if ((d.syntax.ast_flags & Syntax::kSsrfAstUserinfoConfusion) != 0) {
        explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.url_userinfo_confusion");
      }
    }
    if ((d.semantic.path_traversal.signals_mask & kPathSignalObfuscatedTraversal) != 0) {
      explain_detail::pushUniqueCode(rec.evasion_codes, "evasion.obfuscated_path_traversal");
    }

    // 3. Payload statistical fingerprint (entropy + dedup hash)
    rec.fingerprint = explain_detail::computeFingerprint(in.payload, current_view);

    // 4. Full Multi-Engine Cross-Matrix (all tiers' independent votes)
    rec.cross_matrix.contract_verdict = in.contract_verdict;
    rec.cross_matrix.tier1_cve_hit = in.tier1_cve_hit;
    rec.cross_matrix.rule_anomaly_score = in.rule_anomaly_score;
    rec.cross_matrix.syntax_lang = d.syntax.lang;
    rec.cross_matrix.syntax_context = d.syntax.context;
    rec.cross_matrix.syntax_confidence = d.syntax.confidence;
    rec.cross_matrix.syntax_dialect_mask = d.syntax.dialect_mask;
    rec.cross_matrix.syntax_evasion_depth = d.syntax.evasion_depth;
    rec.cross_matrix.syntax_tokens_consumed = d.syntax.tokens_consumed;
    rec.cross_matrix.l1_top_category = d.semantic.top_category;
    rec.cross_matrix.l1_max_score = d.semantic.max_score;
    rec.cross_matrix.l1_sqli = d.semantic.sqli.score;
    rec.cross_matrix.l1_xss = d.semantic.xss.score;
    rec.cross_matrix.l1_cmdi = d.semantic.cmd_injection.score;
    rec.cross_matrix.l1_lfi = d.semantic.path_traversal.score;
    rec.cross_matrix.l1_ssti = d.semantic.ssti.score;
    rec.cross_matrix.l1_ssrf = d.semantic.ssrf.score;
    rec.cross_matrix.l1_prompt = d.semantic.prompt_injection.score;
    rec.cross_matrix.l1_mcp = d.semantic.mcp_tool_abuse.score;
    rec.cross_matrix.l2_called = verdict.escalated_to_l2 && !verdict.l2_fallback_used;
    rec.cross_matrix.l2_model = d.l2_model;
    rec.cross_matrix.l2_malicious_prob = verdict.l2_response.malicious_prob;
    rec.cross_matrix.l2_action = verdict.l2_response.action;
    if (rec.cross_matrix.l2_called && !verdict.l2_response.threat_label.empty()) {
      rec.cross_matrix.l2_threat_label = verdict.l2_response.threat_label;
    }

    // 5. Score Ledger & Counterfactuals via exact replayFusion() so
    //    sum(score_ledger[].weighted_delta) == l1_fused_score ALWAYS holds.
    rec.fusion = explain_detail::makeFusionTrace(in, d, tri_cfg);
    rec.fusion.depth_limit_hit =
        !in.payload.empty() && eff_syntax_cfg.enable_auto_canonicalize &&
        in.preferred_lang != Syntax::SyntaxLang::DbSql &&
        ((d.semantic.canonicalize_flags | all_canon_flags) & kCanonicalizeFlagDepthLimitHit) != 0;
    rec.score_ledger.reserve(8);
    const uint8_t replayed_score = explain_detail::replayFusion(rec.fusion, {}, &rec.score_ledger);
    rec.fusion.replayed_score = replayed_score;
    rec.fusion.replay_consistent = (replayed_score == d.fused_score);
    if (!rec.fusion.replay_consistent) {
      rec.score_ledger.push_back(
          {LedgerSource::FusionAdjustment, static_cast<int16_t>(d.fused_score),
           static_cast<int16_t>(static_cast<int>(d.fused_score) - static_cast<int>(replayed_score)),
           0, "fusion.unexplained_residual"});
    }
    if (rec.cross_matrix.l2_called) {
      const float safe_prob = std::isfinite(verdict.l2_response.malicious_prob)
                                  ? std::clamp(verdict.l2_response.malicious_prob, 0.0f, 1.0f)
                                  : 0.0f;
      const int16_t l2_pct = static_cast<int16_t>(safe_prob * 100.0f);
      std::string_view l2_code = "l2.allow";
      switch (verdict.l2_response.action) {
      case L2Action::Block: l2_code = "l2.block"; break;
      case L2Action::Challenge: l2_code = "l2.challenge"; break;
      case L2Action::Redact: l2_code = "l2.redact"; break;
      case L2Action::Allow:
      default: l2_code = "l2.allow"; break;
      }
      // Informational entry: delta=0 because L2 adjudicates final_action without altering l1_fused_score.
      rec.score_ledger.push_back({LedgerSource::Tier4L2Model, l2_pct, 0, 0, l2_code});
    }

    const uint8_t score_without_anti_fp =
        explain_detail::replayFusion(rec.fusion, {true, false}, nullptr);
    const uint8_t score_without_session =
        explain_detail::replayFusion(rec.fusion, {false, true}, nullptr);
    rec.counterfactuals.would_have_blocked_without_anti_fp =
        (d.fused_score < tri_cfg.block_threshold &&
         score_without_anti_fp >= tri_cfg.block_threshold);
    rec.counterfactuals.would_have_passed_without_session_boost =
        (rec.fusion.session_boost > 0 && d.fused_score >= tri_cfg.block_threshold &&
         score_without_session < tri_cfg.block_threshold);
    rec.counterfactuals.distance_to_block_threshold = static_cast<int16_t>(
        static_cast<int>(d.fused_score) - static_cast<int>(tri_cfg.block_threshold));

    // 6. Atomic Evidence Particles (with redacted context snippets & CWE/OWASP/MITRE taxonomy)
    // SECURITY INVARIANT: Redact the full canonical string ONCE BEFORE slicing ±24B context
    // windows so secrets/PII straddling a window boundary can NEVER partially leak, AND map
    // ev.offset/length through RedactionPlan's merged_spans so offsets & snippets stay aligned!
    std::vector<RedactionSpan> merged_spans;
    const std::string redacted_canonical = explain_detail::redactForExplain(
        current_view, cfg.redact_sensitive_spans, std::string_view::npos, rec.redacted,
        rec.redacted_categories, &merged_spans, std::max<size_t>(2048u, current_view.size()));
    const std::string_view redacted_sv(redacted_canonical);

    struct SlicedSnippet {
      uint32_t start{0};
      std::string text;
    };
    auto sliceSnippet = [&](size_t mapped_start, size_t mapped_len) -> SlicedSnippet {
      if (redacted_sv.empty()) {
        return {};
      }
      const size_t raw_ctx_start = (mapped_start > 24) ? (mapped_start - 24) : 0;
      size_t ctx_start = explain_detail::alignUtf8StartForward(redacted_sv, raw_ctx_start);
      if (ctx_start > mapped_start) {
        ctx_start = mapped_start;
      }
      const size_t raw_ctx_end =
          std::min<size_t>(redacted_sv.size(), mapped_start + mapped_len + 24);
      const std::string_view window =
          (ctx_start < redacted_sv.size() && raw_ctx_end > ctx_start)
              ? redacted_sv.substr(ctx_start, raw_ctx_end - ctx_start)
              : redacted_sv;
      const size_t eff_start =
          (ctx_start < redacted_sv.size() && raw_ctx_end > ctx_start) ? ctx_start : 0;
      const std::string_view bounded =
          explain_detail::truncateUtf8Safe(window, cfg.max_snippet_bytes);
      return {static_cast<uint32_t>(eff_start), std::string(bounded.data(), bounded.size())};
    };

    const std::string_view default_snippet_sv =
        explain_detail::truncateUtf8Safe(redacted_sv, cfg.max_snippet_bytes);
    auto makeDefaultSnippet = [&]() -> std::string {
      return std::string(default_snippet_sv.data(), default_snippet_sv.size());
    };

    rec.evidence.reserve(std::min<size_t>(cfg.max_evidence_atoms, 8u));
    uint32_t emitted_ast_bits = 0;

    // 6a. Syntax AST evidence items
    for (uint8_t i = 0; i < d.syntax.evidence_count && rec.evidence.size() < cfg.max_evidence_atoms;
         ++i) {
      const auto& ev = d.syntax.evidence[i];
      const size_t orig_start = std::min<size_t>(ev.offset, current_view.size());
      const size_t orig_end =
          std::min<size_t>(static_cast<size_t>(ev.offset) + static_cast<size_t>(ev.length),
                           current_view.size());
      const size_t mapped_start = explain_detail::mapOffsetToRedacted(
          orig_start, merged_spans, redacted_sv.size(), false);
      const size_t mapped_end =
          (orig_end > orig_start)
              ? explain_detail::mapOffsetToRedacted(orig_end, merged_spans, redacted_sv.size(),
                                                    true)
              : mapped_start;
      const size_t mapped_len = (mapped_end > mapped_start) ? (mapped_end - mapped_start) : 0;
      const SlicedSnippet snip = sliceSnippet(mapped_start, mapped_len);

      // Decompose multi-bit evidence flags so every AST signal is exported individually
      uint32_t rem_bits = ev.flag;
      do {
        const uint32_t single_bit = (rem_bits != 0) ? (rem_bits & (~rem_bits + 1u)) : 0u;
        emitted_ast_bits |= single_bit;
        const std::string_view sig_code =
            explain_detail::signalCodeForAstFlag(d.syntax.lang, single_bit);
        bool duplicate = false;
        for (const auto& existing : rec.evidence) {
          if (existing.source == LedgerSource::Tier2SyntaxAst &&
              existing.signal_code == sig_code &&
              existing.canonical_offset == static_cast<uint32_t>(mapped_start) &&
              existing.canonical_length == static_cast<uint32_t>(mapped_len)) {
            duplicate = true;
            break;
          }
        }
        if (!duplicate) {
          EvidenceAtom atom;
          atom.source = LedgerSource::Tier2SyntaxAst;
          atom.rule_id = 0;
          atom.signal_code = sig_code;
          atom.signal_flag_bit = single_bit;
          atom.canonical_offset = static_cast<uint32_t>(mapped_start);
          atom.canonical_length = static_cast<uint32_t>(mapped_len);
          atom.snippet_start = snip.start;
          atom.taxonomy = explain_detail::taxonomyForAstFlag(d.syntax.lang, single_bit);
          atom.snippet_redacted = snip.text;
          rec.evidence.push_back(std::move(atom));
        }
        rem_bits &= ~single_bit;
      } while (rem_bits != 0 && rec.evidence.size() < cfg.max_evidence_atoms);
    }

    // 6b. Export any active `d.syntax.ast_flags` bits not present in `d.syntax.evidence[]`
    // (e.g., lexer-level SQL flags like kSqlAstVersionedComment or >8 evidence overflow)
    if ((d.syntax.confidence > 0 || d.syntax.isSuspiciousOrWorse()) &&
        rec.evidence.size() < cfg.max_evidence_atoms) {
      uint32_t unemitted_ast = d.syntax.ast_flags & ~emitted_ast_bits;
      while (unemitted_ast != 0 && rec.evidence.size() < cfg.max_evidence_atoms) {
        const uint32_t single_bit = unemitted_ast & (~unemitted_ast + 1u);
        EvidenceAtom atom;
        atom.source = LedgerSource::Tier2SyntaxAst;
        atom.rule_id = 0;
        atom.signal_code = explain_detail::signalCodeForAstFlag(d.syntax.lang, single_bit);
        atom.signal_flag_bit = single_bit;
        atom.canonical_offset = 0;
        atom.canonical_length = static_cast<uint32_t>(redacted_sv.size());
        atom.snippet_start = 0;
        atom.taxonomy = explain_detail::taxonomyForAstFlag(d.syntax.lang, single_bit);
        atom.snippet_redacted = makeDefaultSnippet();
        rec.evidence.push_back(std::move(atom));
        unemitted_ast &= ~single_bit;
      }
    }

    // 6c. Export active L1 SemanticScorer signals (especially PathTraversal/LFI which has no
    // SyntaxEngine language, plus any non-overlapping or fallback L1 detections!)
    auto emitSemanticCategory = [&](const CategoryScore& cs) {
      if (cs.signals_mask == 0 && cs.evidence_spans.empty()) {
        return;
      }
      uint32_t emitted_sem_bits = 0;
      for (const auto& sp : cs.evidence_spans) {
        if (rec.evidence.size() >= cfg.max_evidence_atoms) {
          return;
        }
        const size_t orig_start = std::min<size_t>(sp.offset, current_view.size());
        const size_t orig_end =
            std::min<size_t>(static_cast<size_t>(sp.offset) + static_cast<size_t>(sp.length),
                             current_view.size());
        const size_t mapped_start = explain_detail::mapOffsetToRedacted(
            orig_start, merged_spans, redacted_sv.size(), false);
        const size_t mapped_end =
            (orig_end > orig_start)
                ? explain_detail::mapOffsetToRedacted(orig_end, merged_spans, redacted_sv.size(),
                                                      true)
                : mapped_start;
        const size_t mapped_len = (mapped_end > mapped_start) ? (mapped_end - mapped_start) : 0;
        const SlicedSnippet snip = sliceSnippet(mapped_start, mapped_len);

        uint32_t rem_bits = sp.signal_bit;
        do {
          const uint32_t single_bit = (rem_bits != 0) ? (rem_bits & (~rem_bits + 1u)) : 0u;
          emitted_sem_bits |= single_bit;
          EvidenceAtom atom;
          atom.source = LedgerSource::Tier3L1Semantic;
          atom.rule_id = 0;
          atom.signal_code = explain_detail::signalCodeForSemanticFlag(cs.category, single_bit);
          atom.signal_flag_bit = single_bit;
          atom.canonical_offset = static_cast<uint32_t>(mapped_start);
          atom.canonical_length = static_cast<uint32_t>(mapped_len);
          atom.snippet_start = snip.start;
          atom.taxonomy = explain_detail::taxonomyForSemanticFlag(cs.category, single_bit);
          atom.snippet_redacted = snip.text;
          rec.evidence.push_back(std::move(atom));
          rem_bits &= ~single_bit;
        } while (rem_bits != 0 && rec.evidence.size() < cfg.max_evidence_atoms);
      }

      uint32_t unemitted_sem = cs.signals_mask & ~emitted_sem_bits;
      while (unemitted_sem != 0 && rec.evidence.size() < cfg.max_evidence_atoms) {
        const uint32_t single_bit = unemitted_sem & (~unemitted_sem + 1u);
        EvidenceAtom atom;
        atom.source = LedgerSource::Tier3L1Semantic;
        atom.rule_id = 0;
        atom.signal_code = explain_detail::signalCodeForSemanticFlag(cs.category, single_bit);
        atom.signal_flag_bit = single_bit;
        atom.canonical_offset = 0;
        atom.canonical_length = static_cast<uint32_t>(redacted_sv.size());
        atom.snippet_start = 0;
        atom.taxonomy = explain_detail::taxonomyForSemanticFlag(cs.category, single_bit);
        atom.snippet_redacted = makeDefaultSnippet();
        rec.evidence.push_back(std::move(atom));
        unemitted_sem &= ~single_bit;
      }
    };

    const bool has_ast_evidence = (emitted_ast_bits != 0 || d.syntax.evidence_count > 0);
    if (d.semantic.path_traversal.score >= 20 ||
        (d.semantic.path_traversal.score > 0 && !has_ast_evidence)) {
      emitSemanticCategory(d.semantic.path_traversal);
    }
    if (d.semantic.sqli.score >= 20 &&
        (!has_ast_evidence || (d.syntax.lang != Syntax::SyntaxLang::Sql &&
                               d.syntax.lang != Syntax::SyntaxLang::DbSql))) {
      emitSemanticCategory(d.semantic.sqli);
    }
    if (d.semantic.xss.score >= 20 &&
        (!has_ast_evidence || d.syntax.lang != Syntax::SyntaxLang::HtmlJs)) {
      emitSemanticCategory(d.semantic.xss);
    }
    if (d.semantic.cmd_injection.score >= 20 &&
        (!has_ast_evidence || d.syntax.lang != Syntax::SyntaxLang::ShellCmd)) {
      emitSemanticCategory(d.semantic.cmd_injection);
    }
    if (!has_ast_evidence) {
      if (d.semantic.ssti.score >= 20) emitSemanticCategory(d.semantic.ssti);
      if (d.semantic.ssrf.score >= 20) emitSemanticCategory(d.semantic.ssrf);
      if (d.semantic.prompt_injection.score >= 20) emitSemanticCategory(d.semantic.prompt_injection);
      if (d.semantic.mcp_tool_abuse.score >= 20) emitSemanticCategory(d.semantic.mcp_tool_abuse);
    }

    // 6d. Canonicalizer depth-limit bomb, Tier-0 contract, Tier-1 CVE, Session, and Rule evidence
    if ((all_canon_flags & kCanonicalizeFlagDepthLimitHit) != 0 && !has_ast_evidence &&
        rec.evidence.size() < cfg.max_evidence_atoms) {
      EvidenceAtom atom;
      atom.source = LedgerSource::Tier2SyntaxAst;
      atom.rule_id = 0;
      atom.signal_code = "canonicalize.depth_limit_hit";
      atom.signal_flag_bit = kCanonicalizeFlagDepthLimitHit;
      atom.canonical_offset = 0;
      atom.canonical_length = static_cast<uint32_t>(redacted_sv.size());
      atom.snippet_start = 0;
      atom.taxonomy = {838, "A03:2021", "T1027", "evasion"};
      atom.snippet_redacted = makeDefaultSnippet();
      rec.evidence.push_back(std::move(atom));
    }
    if (rec.evidence.empty() && (d.reason_flags & kReasonContractViolation) != 0) {
      EvidenceAtom atom;
      atom.source = LedgerSource::Tier0Contract;
      atom.rule_id = matched_rule_id;
      atom.signal_code = "contract.field_violation";
      atom.signal_flag_bit = kReasonContractViolation;
      atom.snippet_start = 0;
      atom.taxonomy = {20, "API3:2023", "T1190", "contract"};
      atom.snippet_redacted = makeDefaultSnippet();
      rec.evidence.push_back(std::move(atom));
    }
    if (rec.evidence.empty() && (d.reason_flags & kReasonTier1CveHit) != 0) {
      EvidenceAtom atom;
      atom.source = LedgerSource::Tier1Cve;
      atom.rule_id = matched_rule_id;
      atom.signal_code = "tier1.cve.virtual_patch";
      atom.signal_flag_bit = kReasonTier1CveHit;
      atom.snippet_start = 0;
      atom.taxonomy = {0, "A06:2021", "T1190", "cve"};
      atom.snippet_redacted = makeDefaultSnippet();
      rec.evidence.push_back(std::move(atom));
    }
    if (rec.evidence.empty() && in.rule_anomaly_score > 0) {
      EvidenceAtom atom;
      atom.source = LedgerSource::Tier2Rule;
      atom.rule_id = matched_rule_id;
      atom.signal_code = "rule.anomaly.hit";
      atom.snippet_start = 0;
      atom.snippet_redacted = makeDefaultSnippet();
      rec.evidence.push_back(std::move(atom));
    }
    if (rec.evidence.empty() && (d.reason_flags & kReasonSessionBehavior) != 0) {
      EvidenceAtom atom;
      atom.source = LedgerSource::Tier3SessionBehavior;
      atom.rule_id = 0;
      atom.signal_code = "session.behavior.risk_boost";
      atom.signal_flag_bit = kReasonSessionBehavior;
      atom.snippet_start = 0;
      atom.taxonomy = {799, "API4:2023", "T1595", "session"};
      atom.snippet_redacted = makeDefaultSnippet();
      rec.evidence.push_back(std::move(atom));
    }

    // 7. Structured Machine-Readable Remediation Hints (consumed by Control Plane UI/Automation)
    if (rec.anti_fp_capped && verdict.action == L2Action::Allow) {
      rec.remediation_hint_codes.push_back("hint.candidate_fp_exemption");
    }
    if (in.field_type == FieldType::Any && !rec.evidence.empty()) {
      rec.remediation_hint_codes.push_back("hint.candidate_field_contract_upgrade");
    }
    if ((d.reason_flags & kReasonSessionBehavior) != 0 || in.session.probing_events_60s >= 3 ||
        in.session.error_oracle_count >= 2 || in.session.id_enum_velocity >= 20) {
      rec.remediation_hint_codes.push_back("hint.escalate_session_block");
    }
    if (verdict.l2_fallback_used) {
      rec.remediation_hint_codes.push_back("hint.check_l2_sidecar_health");
    }
    if (!rec.evasion_codes.empty()) {
      rec.remediation_hint_codes.push_back("hint.review_multi_layer_evasion");
    }

    // 8. Optional real OWASP CRS v4.3.0 evaluation metadata (with mandatory DLP redaction on rule messages)
    if (crs_eval != nullptr && crs_eval->present) {
      rec.crs_eval.present = true;
      rec.crs_eval.mode = crs_eval->mode;
      rec.crs_eval.active_pl = crs_eval->active_pl;
      rec.crs_eval.raw_pl1 = crs_eval->raw_pl1;
      rec.crs_eval.raw_pl2 = crs_eval->raw_pl2;
      rec.crs_eval.raw_pl3 = crs_eval->raw_pl3;
      rec.crs_eval.raw_pl4 = crs_eval->raw_pl4;
      rec.crs_eval.active_raw_score = crs_eval->active_raw_score;
      rec.crs_eval.crs_threshold = crs_eval->crs_threshold;
      rec.crs_eval.normalized_score = crs_eval->normalized_score;
      rec.crs_eval.crs_only_action = crs_eval->crs_only_action;
      rec.crs_eval.crs_eval_us = crs_eval->crs_eval_us;
      rec.crs_eval.matched_count = crs_eval->matched_count;
      const size_t max_crs_rules = std::min<size_t>(4u, crs_eval->matched_rules.size());
      rec.crs_eval.matched_rules.reserve(max_crs_rules);
      for (size_t i = 0; i < max_crs_rules; ++i) {
        const auto& src_mr = crs_eval->matched_rules[i];
        CrsMatchedRule dst_mr;
        dst_mr.id = src_mr.id;
        dst_mr.pl = src_mr.pl;
        dst_mr.score = src_mr.score;
        dst_mr.msg_redacted = explain_detail::redactForExplain(
            src_mr.msg_redacted, cfg.redact_sensitive_spans, 80u, rec.redacted,
            rec.redacted_categories, nullptr,
            std::max<size_t>(256u, src_mr.msg_redacted.size()));
        rec.crs_eval.matched_rules.push_back(std::move(dst_mr));
      }
    }

    return rec;
  }
};

/**
 * Zero-dependency deterministic JSON serializer for ExplainRecord with hard byte cap
 * (anti Log-Amplification DoS).
 * Uses zero `snprintf` calls, 256-entry LUT JSON/UTF-8 escaping, pre-sized single buffer, and
 * zero-copy rollback to guarantee valid RFC 8259 UTF-8 JSON <= `max_bytes` on every input.
 */
class ExplainSerializer final {
public:
  [[nodiscard]] static std::string toJson(const ExplainRecord& r, size_t max_bytes = 4096) {
    using namespace explain_detail;
    if (max_bytes < 2) {
      return {};
    }
    if (max_bytes < 64) {
      return "{}";
    }

    auto buildMinimal = [&]() -> std::string {
      char mbuf[256];
      const size_t mcap = std::min<size_t>(max_bytes, sizeof(mbuf));
      FastJsonWriter mw(mbuf, mcap);
      mw.writeLit("{\"schema_version\":1,\"decision\":{\"final_action\":");
      mw.writeJsonKnownSafe(actionName(r.final_action));
      mw.writeLit(",\"primary_reason_code\":");
      const size_t reason_end = (mcap > 20) ? (mcap - 19) : 0;
      mw.writeJsonEscaped(r.primary_reason_code, 96, reason_end, true);
      mw.writeLit("},\"truncated\":true}");
      if (mw.overflowed() || mw.size() > max_bytes) {
        return "{}";
      }
      return std::string(mbuf, mw.size());
    };

    char stack_buf[4096];
    std::string heap_buf;
    char* target_buf = stack_buf;
    size_t target_cap = max_bytes;
    if (max_bytes > sizeof(stack_buf)) [[unlikely]] {
      size_t upper = 2048;
      for (const auto& s : r.decode_lineage) upper += 128 + s.preview_redacted.size() * 6;
      for (const auto& sc : r.score_ledger) upper += 96 + sc.detail_code.size() * 6;
      for (const auto& e : r.evidence) upper += 192 + e.snippet_redacted.size() * 6;
      upper += (r.evasion_codes.size() + r.redacted_categories.size() +
                r.remediation_hint_codes.size()) *
               128;
      if (r.crs_eval.present) {
        upper += 512;
        for (const auto& mr : r.crs_eval.matched_rules) {
          upper += 128 + mr.msg_redacted.size() * 6;
        }
      }
      target_cap = std::min<size_t>(max_bytes, std::max<size_t>(upper, sizeof(stack_buf)));
      heap_buf.resize(target_cap);
      target_buf = heap_buf.data();
    }

    FastJsonWriter w(target_buf, target_cap);

    // Strict raw + escaped caps on caller-controlled header fields so hostile control/non-UTF-8
    // request_id/route_id cannot blow `max_bytes` or trigger unnecessary fallback.
    const size_t hdr_raw_cap = (max_bytes < 1024) ? 24 : 128;
    const size_t hdr_out_cap = (max_bytes < 1024) ? 40 : 192;

    w.writeLit("{\"schema_version\":");
    w.writeInt(r.schema_version);
    w.writeLit(",\"snapshot_version\":");
    w.writeInt(r.engine_snapshot_version);
    w.writeLit(",\"request_id\":");
    w.writeJsonEscaped(r.request_id, hdr_raw_cap, w.size() + hdr_out_cap, true);
    w.writeLit(",\"route_id\":");
    w.writeJsonEscaped(r.route_id, hdr_raw_cap, w.size() + hdr_out_cap, true);
    w.writeLit(",\"protocol\":");
    w.writeJsonEscaped(r.protocol, 32, w.size() + 48, true);
    w.writeLit(",\"matched_rule_id\":");
    w.writeInt(r.matched_rule_id);
    w.writeLit(",\"field\":{\"name\":");
    w.writeJsonEscaped(r.field_name, hdr_raw_cap, w.size() + hdr_out_cap, true);
    w.writeLit(",\"type\":");
    w.writeJsonKnownSafe(fieldTypeName(r.field_type));
    w.writeLit("},\"decision\":{\"final_action\":");
    w.writeJsonKnownSafe(actionName(r.final_action));
    w.writeLit(",\"tri_route\":");
    w.writeJsonKnownSafe(routeName(r.tri_route));
    w.writeLit(",\"l1_fused_score\":");
    w.writeInt(r.l1_fused_score);
    w.writeLit(",\"primary_reason_code\":");
    w.writeJsonEscaped(r.primary_reason_code, 96, w.size() + 128, true);
    w.writeLit(",\"short_circuited\":");
    w.writeBool(r.short_circuited);
    w.writeLit(",\"anti_fp_capped\":");
    w.writeBool(r.anti_fp_capped);
    w.writeLit(",\"l2_escalated\":");
    w.writeBool(r.l2_escalated);
    w.writeLit(",\"l2_fallback_used\":");
    w.writeBool(r.l2_fallback_used);
    w.writeLit(",\"budget_exhausted\":");
    w.writeBool(r.budget_exhausted);
    w.writeLit(",\"redacted\":");
    w.writeBool(r.redacted);
    w.writeLit(",\"reason_flags\":\"");
    w.writeHex32(r.reason_flags);
    w.writeLit("\",\"canon_flags\":\"");
    w.writeHex32(r.canonicalize_flags);
    w.put('"');

    // Counterfactuals
    w.writeLit(",\"counterfactuals\":{\"would_have_blocked_without_anti_fp\":");
    w.writeBool(r.counterfactuals.would_have_blocked_without_anti_fp);
    w.writeLit(",\"would_have_passed_without_session_boost\":");
    w.writeBool(r.counterfactuals.would_have_passed_without_session_boost);
    w.writeLit(",\"distance_to_block_threshold\":");
    w.writeInt(r.counterfactuals.distance_to_block_threshold);
    w.writeLit("}}");

    // Fingerprint (zero snprintf)
    w.writeLit(",\"fingerprint\":{\"raw_bytes\":");
    w.writeInt(r.fingerprint.raw_bytes);
    w.writeLit(",\"canonical_bytes\":");
    w.writeInt(r.fingerprint.canonical_bytes);
    w.writeLit(",\"entropy_x100\":");
    w.writeInt(r.fingerprint.shannon_entropy_x100);
    w.writeLit(",\"non_ascii_pct\":");
    w.writeInt(r.fingerprint.non_ascii_ratio_pct);
    w.writeLit(",\"special_pct\":");
    w.writeInt(r.fingerprint.special_char_ratio_pct);
    w.writeLit(",\"hash\":\"");
    w.writeHex64Fixed16(r.fingerprint.fnv1a_64_hash);
    w.writeLit("\"}");

    // Cross-matrix (zero snprintf; guarded against non-finite NaN/Inf floats)
    w.writeLit(",\"cross_matrix\":{\"rule\":");
    w.writeInt(r.cross_matrix.rule_anomaly_score);
    w.writeLit(",\"syntax_lang\":");
    w.writeJsonKnownSafe(Syntax::langName(r.cross_matrix.syntax_lang));
    w.writeLit(",\"syntax_context\":");
    w.writeJsonKnownSafe(Syntax::contextName(r.cross_matrix.syntax_context));
    w.writeLit(",\"ast_conf\":");
    w.writeInt(r.cross_matrix.syntax_confidence);
    w.writeLit(",\"ast_tokens\":");
    w.writeInt(r.cross_matrix.syntax_tokens_consumed);
    w.writeLit(",\"l1_top\":");
    w.writeJsonKnownSafe(threatCategoryName(r.cross_matrix.l1_top_category));
    w.writeLit(",\"l1_max\":");
    w.writeInt(r.cross_matrix.l1_max_score);
    w.writeLit(",\"l1_sqli\":");
    w.writeInt(r.cross_matrix.l1_sqli);
    w.writeLit(",\"l1_xss\":");
    w.writeInt(r.cross_matrix.l1_xss);
    w.writeLit(",\"l1_cmdi\":");
    w.writeInt(r.cross_matrix.l1_cmdi);
    w.writeLit(",\"l1_lfi\":");
    w.writeInt(r.cross_matrix.l1_lfi);
    w.writeLit(",\"l1_ssti\":");
    w.writeInt(r.cross_matrix.l1_ssti);
    w.writeLit(",\"l1_ssrf\":");
    w.writeInt(r.cross_matrix.l1_ssrf);
    w.writeLit(",\"l1_prompt\":");
    w.writeInt(r.cross_matrix.l1_prompt);
    w.writeLit(",\"l1_mcp\":");
    w.writeInt(r.cross_matrix.l1_mcp);
    w.writeLit(",\"l2_called\":");
    w.writeBool(r.cross_matrix.l2_called);
    w.writeLit(",\"l2_prob\":");
    w.writeFixed4Clamped01(r.cross_matrix.l2_malicious_prob);
    w.writeLit(",\"l2_action\":");
    w.writeJsonKnownSafe(actionName(r.cross_matrix.l2_action));
    if (!r.cross_matrix.l2_threat_label.empty()) {
      w.writeLit(",\"l2_label\":");
      w.writeJsonEscaped(r.cross_matrix.l2_threat_label, 48, w.size() + 64, true);
    }
    w.put('}');

    // Session snapshot
    w.writeLit(",\"session_snapshot\":{\"probing_60s\":");
    w.writeInt(r.session_snapshot.probing_events_60s);
    w.writeLit(",\"error_oracle\":");
    w.writeInt(r.session_snapshot.error_oracle_count);
    w.writeLit(",\"id_enum_vel\":");
    w.writeInt(r.session_snapshot.id_enum_velocity);
    w.put('}');

    // Exact inline fusion snapshot (allows lossless counterfactual replay in UI/control plane)
    w.writeLit(",\"fusion\":{\"gray_low\":");
    w.writeInt(r.fusion.gray_zone_low);
    w.writeLit(",\"block_thresh\":");
    w.writeInt(r.fusion.block_threshold);
    w.writeLit(",\"anti_fp_cap\":");
    w.writeInt(r.fusion.anti_fp_gray_cap);
    w.writeLit(",\"breakout_sc\":");
    w.writeInt(r.fusion.syntax_breakout_shortcircuit);
    w.writeLit(",\"w_rule\":");
    w.writeInt(r.fusion.weight_rule);
    w.writeLit(",\"w_syntax\":");
    w.writeInt(r.fusion.weight_syntax);
    w.writeLit(",\"w_l1\":");
    w.writeInt(r.fusion.weight_l1_semantic);
    w.writeLit(",\"short_circuit\":");
    w.writeInt(r.fusion.short_circuit);
    w.writeLit(",\"rule_score\":");
    w.writeInt(r.fusion.rule_score);
    w.writeLit(",\"rule_part\":");
    w.writeInt(r.fusion.rule_part);
    w.writeLit(",\"syntax_conf\":");
    w.writeInt(r.fusion.syntax_conf);
    w.writeLit(",\"breakout\":");
    w.writeBool(r.fusion.syntax_breakout);
    w.writeLit(",\"suspicious\":");
    w.writeBool(r.fusion.syntax_suspicious);
    w.writeLit(",\"pure_data\":");
    w.writeBool(r.fusion.syntax_pure_data);
    w.writeLit(",\"evasion_depth\":");
    w.writeInt(r.fusion.syntax_evasion_depth);
    w.writeLit(",\"l1_eff\":");
    w.writeInt(r.fusion.l1_effective);
    w.writeLit(",\"l1_lfi\":");
    w.writeInt(r.fusion.l1_lfi_score);
    w.writeLit(",\"free_or_code\":");
    w.writeBool(r.fusion.field_free_or_code);
    w.writeLit(",\"session_boost\":");
    w.writeInt(r.fusion.session_boost);
    w.writeLit(",\"depth_limit\":");
    w.writeBool(r.fusion.depth_limit_hit);
    w.writeLit(",\"replay_ok\":");
    w.writeBool(r.fusion.replay_consistent);
    w.put('}');

    // Exact per-section tail skeleton reserves (each strictly >= worst-case closing bytes).
    // Worst-case empty tail after fusion is 129 bytes; reserve 144 for safety margin.
    constexpr size_t kReserveAfterHeader = 144;
    constexpr size_t kReserveAfterLineage = 120;
    constexpr size_t kReserveAfterLedger = 100;
    constexpr size_t kReserveAfterEvidence = 84;
    constexpr size_t kReserveAfterEvasion = 64;
    constexpr size_t kReserveAfterRedacted = 40;
    constexpr size_t kReserveAfterHints = 28;

    if (w.overflowed() || w.size() + kReserveAfterHeader > max_bytes) [[unlikely]] {
      return buildMinimal();
    }

    // Decode lineage (direct stack write + O(1) pointer rollback on tight budget)
    w.writeLit(",\"decode_lineage\":[");
    const size_t lineage_lim = (max_bytes > kReserveAfterLineage) ? (max_bytes - kReserveAfterLineage) : 0;
    for (size_t i = 0; i < r.decode_lineage.size(); ++i) {
      char* const cp = w.checkpoint();
      if (i > 0) w.put(',');
      const auto& s = r.decode_lineage[i];
      w.writeLit("{\"layer\":");
      w.writeInt(s.layer);
      w.writeLit(",\"transform\":");
      w.writeJsonEscaped(s.transform_name, 64, lineage_lim, false);
      w.writeLit(",\"in_len\":");
      w.writeInt(s.input_len);
      w.writeLit(",\"out_len\":");
      w.writeInt(s.output_len);
      w.writeLit(",\"flags\":");
      w.writeInt(s.flags);
      w.writeLit(",\"preview\":");
      w.writeJsonEscaped(s.preview_redacted, std::string_view::npos, lineage_lim, false);
      w.put('}');
      if (w.overflowed() || w.size() + kReserveAfterLineage > max_bytes) [[unlikely]] {
        w.rollback(cp);
        break;
      }
    }
    w.put(']');

    // Score ledger
    w.writeLit(",\"score_ledger\":[");
    const size_t ledger_lim = (max_bytes > kReserveAfterLedger) ? (max_bytes - kReserveAfterLedger) : 0;
    for (size_t i = 0; i < r.score_ledger.size(); ++i) {
      char* const cp = w.checkpoint();
      if (i > 0) w.put(',');
      const auto& sc = r.score_ledger[i];
      w.writeLit("{\"source\":");
      w.writeJsonKnownSafe(ledgerSourceName(sc.source));
      w.writeLit(",\"raw\":");
      w.writeInt(sc.raw_score);
      w.writeLit(",\"delta\":");
      w.writeInt(sc.weighted_delta);
      w.writeLit(",\"code\":");
      w.writeJsonEscaped(sc.detail_code, 96, ledger_lim, false);
      w.put('}');
      if (w.overflowed() || w.size() + kReserveAfterLedger > max_bytes) [[unlikely]] {
        w.rollback(cp);
        break;
      }
    }
    w.put(']');

    // Evidence atoms
    w.writeLit(",\"evidence\":[");
    const size_t evidence_lim = (max_bytes > kReserveAfterEvidence) ? (max_bytes - kReserveAfterEvidence) : 0;
    for (size_t i = 0; i < r.evidence.size(); ++i) {
      char* const cp = w.checkpoint();
      if (i > 0) w.put(',');
      const auto& e = r.evidence[i];
      w.writeLit("{\"source\":");
      w.writeJsonKnownSafe(ledgerSourceName(e.source));
      w.writeLit(",\"rule_id\":");
      w.writeInt(e.rule_id);
      w.writeLit(",\"signal_code\":");
      w.writeJsonEscaped(e.signal_code, 96, evidence_lim, false);
      w.writeLit(",\"offset\":");
      w.writeInt(e.canonical_offset);
      w.writeLit(",\"length\":");
      w.writeInt(e.canonical_length);
      w.writeLit(",\"snippet_start\":");
      w.writeInt(e.snippet_start);
      w.writeLit(",\"snippet\":");
      w.writeJsonEscaped(e.snippet_redacted, std::string_view::npos, evidence_lim, false);
      w.writeLit(",\"cwe\":");
      w.writeInt(e.taxonomy.cwe_id);
      w.writeLit(",\"owasp\":");
      w.writeJsonEscaped(e.taxonomy.owasp_code, 32, evidence_lim, false);
      w.writeLit(",\"mitre\":");
      w.writeJsonEscaped(e.taxonomy.mitre_tid, 32, evidence_lim, false);
      w.put('}');
      if (w.overflowed() || w.size() + kReserveAfterEvidence > max_bytes) [[unlikely]] {
        w.rollback(cp);
        break;
      }
    }
    w.put(']');

    // Evasion codes
    w.writeLit(",\"evasion_codes\":[");
    const size_t evasion_lim = (max_bytes > kReserveAfterEvasion) ? (max_bytes - kReserveAfterEvasion) : 0;
    for (size_t i = 0; i < r.evasion_codes.size(); ++i) {
      char* const cp = w.checkpoint();
      if (i > 0) w.put(',');
      w.writeJsonEscaped(r.evasion_codes[i], 96, evasion_lim, false);
      if (w.overflowed() || w.size() + kReserveAfterEvasion > max_bytes) [[unlikely]] {
        w.rollback(cp);
        break;
      }
    }
    w.put(']');

    // Redacted categories
    w.writeLit(",\"redacted_categories\":[");
    const size_t red_lim = (max_bytes > kReserveAfterRedacted) ? (max_bytes - kReserveAfterRedacted) : 0;
    for (size_t i = 0; i < r.redacted_categories.size(); ++i) {
      char* const cp = w.checkpoint();
      if (i > 0) w.put(',');
      w.writeJsonEscaped(r.redacted_categories[i], 64, red_lim, false);
      if (w.overflowed() || w.size() + kReserveAfterRedacted > max_bytes) [[unlikely]] {
        w.rollback(cp);
        break;
      }
    }
    w.put(']');

    // Remediation hints
    w.writeLit(",\"hints\":[");
    const size_t hints_lim = (max_bytes > kReserveAfterHints) ? (max_bytes - kReserveAfterHints) : 0;
    for (size_t i = 0; i < r.remediation_hint_codes.size(); ++i) {
      char* const cp = w.checkpoint();
      if (i > 0) w.put(',');
      w.writeJsonEscaped(r.remediation_hint_codes[i], 96, hints_lim, false);
      if (w.overflowed() || w.size() + kReserveAfterHints > max_bytes) [[unlikely]] {
        w.rollback(cp);
        break;
      }
    }
    w.put(']');

    // Optional OWASP CRS v4.3.0 evaluation summary (rolls back cleanly under tight byte caps)
    if (r.crs_eval.present) {
      char* const crs_cp = w.checkpoint();
      const size_t crs_lim = (max_bytes > kReserveAfterHints) ? (max_bytes - kReserveAfterHints) : 0;
      w.writeLit(",\"crs_eval\":{\"mode\":");
      w.writeJsonEscaped(r.crs_eval.mode, 32, crs_lim, false);
      w.writeLit(",\"active_pl\":");
      w.writeInt(r.crs_eval.active_pl);
      w.writeLit(",\"raw_pl1\":");
      w.writeInt(r.crs_eval.raw_pl1);
      w.writeLit(",\"raw_pl2\":");
      w.writeInt(r.crs_eval.raw_pl2);
      w.writeLit(",\"raw_pl3\":");
      w.writeInt(r.crs_eval.raw_pl3);
      w.writeLit(",\"raw_pl4\":");
      w.writeInt(r.crs_eval.raw_pl4);
      w.writeLit(",\"active_raw\":");
      w.writeInt(r.crs_eval.active_raw_score);
      w.writeLit(",\"threshold\":");
      w.writeInt(r.crs_eval.crs_threshold);
      w.writeLit(",\"norm_score\":");
      w.writeInt(r.crs_eval.normalized_score);
      w.writeLit(",\"crs_only_action\":");
      w.writeJsonKnownSafe(actionName(r.crs_eval.crs_only_action));
      w.writeLit(",\"crs_eval_us\":");
      w.writeInt(r.crs_eval.crs_eval_us);
      w.writeLit(",\"matched_count\":");
      w.writeInt(r.crs_eval.matched_count);
      w.writeLit(",\"matched_rules\":[");
      const size_t rules_lim = (crs_lim > 4) ? (crs_lim - 4) : 0;
      for (size_t i = 0; i < r.crs_eval.matched_rules.size(); ++i) {
        char* const rcp = w.checkpoint();
        if (i > 0) w.put(',');
        const auto& mr = r.crs_eval.matched_rules[i];
        w.writeLit("{\"id\":");
        w.writeInt(mr.id);
        w.writeLit(",\"pl\":");
        w.writeInt(mr.pl);
        w.writeLit(",\"score\":");
        w.writeInt(mr.score);
        w.writeLit(",\"msg\":");
        w.writeJsonEscaped(mr.msg_redacted, 96, rules_lim, false);
        w.put('}');
        if (w.overflowed() || w.size() + kReserveAfterHints + 4 > max_bytes) [[unlikely]] {
          w.rollback(rcp);
          break;
        }
      }
      w.writeLit("]}");
      if (w.overflowed() || w.size() + kReserveAfterHints > max_bytes) [[unlikely]] {
        w.rollback(crs_cp);
      }
    }

    w.writeLit(",\"eval_us\":");
    w.writeInt(r.total_eval_us);
    w.put('}');

    if (w.overflowed() || w.size() > max_bytes) [[unlikely]] {
      return buildMinimal();
    }
    if (!heap_buf.empty()) [[unlikely]] {
      heap_buf.resize(w.size());
      return heap_buf;
    }
    return std::string(stack_buf, w.size());
  }
};

/**
 * Zero-hot-path-overhead wrapper that runs L2GrayZoneDispatcher::adjudicate() and lazily
 * materializes + emits an ExplainRecord ONLY when ExplainBuilder::shouldEmit() is true.
 * On 95%+ PassFast requests under ExplainLevel::OnGrayOrBlock, allocates 0 bytes.
 */
class ExplainableDispatcher final {
public:
  [[nodiscard]] static FinalInlineVerdict adjudicate(
      L2GrayZoneDispatcher& dispatcher, const TriEngineInput& in, const ExplainConfig& explain_cfg,
      IExplainSink* sink, std::string_view request_id = {}, std::string_view route_id = {},
      std::string_view field_name = {}, std::string_view protocol = "http",
      uint64_t matched_rule_id = 0, const TriEngineConfig& tri_cfg = {},
      uint64_t now_ms = L2GrayZoneDispatcher::nowMs(),
      const CrsEvalInfo* crs_eval = nullptr) {
    const bool might_emit = (sink != nullptr && explain_cfg.level != ExplainLevel::Off);
    const auto t0 = might_emit ? std::chrono::steady_clock::now()
                               : std::chrono::steady_clock::time_point{};

    FinalInlineVerdict verdict =
        dispatcher.adjudicate(in, request_id, route_id, field_name, tri_cfg, now_ms);

    if (might_emit && ExplainBuilder::shouldEmit(explain_cfg.level, verdict)) [[unlikely]] {
      const uint32_t eval_us = static_cast<uint32_t>(
          std::chrono::duration_cast<std::chrono::microseconds>(
              std::chrono::steady_clock::now() - t0)
              .count());
      ExplainRecord rec =
          ExplainBuilder::build(in, verdict, explain_cfg, request_id, route_id, field_name,
                                protocol, matched_rule_id, eval_us, tri_cfg, crs_eval);
      sink->emit(rec);
    }
    return verdict;
  }
};

} // namespace Common
} // namespace Wge
