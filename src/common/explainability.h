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
#include <charconv>
#include <cmath>
#include <cstddef>
#include <cstdint>
#include <cstdio>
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
};

struct ScoreContribution {
  LedgerSource source{LedgerSource::Tier2Rule};
  int16_t raw_score{0};
  int16_t weighted_delta{0};
  uint16_t weight_pct{0};
  std::string_view detail_code;
};

struct EvidenceAtom {
  LedgerSource source{LedgerSource::Tier2SyntaxAst};
  uint64_t rule_id{0};
  std::string_view signal_code;
  uint32_t signal_flag_bit{0};
  uint32_t canonical_offset{0};
  uint32_t canonical_length{0};
  std::string snippet_redacted;
  ThreatTaxonomy taxonomy{};
};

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
};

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
  std::string_view primary_reason_code{"allow.clean"};

  CounterfactualInfo counterfactuals{};
  EngineCrossMatrix cross_matrix{};
  PayloadFingerprint fingerprint{};
  SessionRiskContext session_snapshot{};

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
  default: return "Unknown";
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
    return "proto.ast.signal";
  case SyntaxLang::Any:
  default:
    return "ast.signal";
  }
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

  std::array<uint32_t, 256> freq{};
  uint32_t non_ascii = 0;
  uint32_t special = 0;
  const size_t n = std::min<size_t>(raw.size(), 4096);
  for (size_t i = 0; i < n; ++i) {
    const unsigned char u = static_cast<unsigned char>(raw[i]);
    ++freq[u];
    if (u >= 0x80) {
      ++non_ascii;
    } else if (!(Syntax::detail::isAsciiAlnum(static_cast<char>(u)) || u == ' ')) {
      ++special;
    }
  }

  double ent = 0.0;
  const double inv_n = 1.0 / static_cast<double>(n);
  for (uint32_t c : freq) {
    if (c > 0) {
      const double p = static_cast<double>(c) * inv_n;
      ent -= p * std::log2(p);
    }
  }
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
    std::vector<RedactionSpan>* out_merged_spans = nullptr) {
  const std::string_view bounded = text.size() > 2048 ? text.substr(0, 2048) : text;
  if (!enable_redact || bounded.empty()) {
    return std::string(bounded.substr(0, std::min(bounded.size(), max_len)));
  }

  DlpScanConfig dlp_cfg;
  // Exclude noisy generic email/mobile unless high-confidence secrets + checksum PII (CC/CN_ID)
  dlp_cfg.enabled_categories = kDlpSecretsMask | kDlpCreditCard | kDlpCnIdCard;
  dlp_cfg.max_scan_bytes = 2048;
  const DlpScanResult sr = DlpScanner::scan(bounded, dlp_cfg);
  if (!sr.hasFindings()) {
    return std::string(bounded.substr(0, std::min(bounded.size(), max_len)));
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
    *out_merged_spans = rr.merged_spans;
  }
  if (rr.output.size() > max_len) {
    rr.output.resize(max_len);
  }
  return rr.output;
}

/**
 * Exact byte-offset translator from unredacted `canonical` into `redacted_canonical` using the
 * non-overlapping `merged_spans` emitted by RedactionPlan::applyStatic().
 */
[[nodiscard]] inline size_t mapOffsetToRedacted(size_t orig_pos,
                                                const std::vector<RedactionSpan>& merged_spans,
                                                size_t redacted_size) noexcept {
  int64_t delta = 0;
  for (const auto& s : merged_spans) {
    const size_t repl_len = s.replacement.empty() ? 10u : s.replacement.size();
    if (orig_pos >= s.end) {
      delta += static_cast<int64_t>(repl_len) - static_cast<int64_t>(s.end - s.start);
    } else if (orig_pos > s.start) {
      orig_pos = s.start;
      break;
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

template <typename IntT>
inline void appendInt(std::string& out, IntT v) {
  char buf[32];
  auto [ptr, ec] = std::to_chars(buf, buf + sizeof(buf), v);
  if (ec == std::errc{}) {
    out.append(buf, static_cast<size_t>(ptr - buf));
  } else {
    out.push_back('0');
  }
}

inline void appendJsonEscaped(std::string& out, std::string_view sv,
                              size_t max_raw_len = std::string_view::npos) {
  if (sv.size() > max_raw_len) {
    sv = sv.substr(0, max_raw_len);
  }
  out.push_back('"');
  for (char c : sv) {
    const unsigned char u = static_cast<unsigned char>(c);
    switch (c) {
    case '"': out.append("\\\""); break;
    case '\\': out.append("\\\\"); break;
    case '\b': out.append("\\b"); break;
    case '\f': out.append("\\f"); break;
    case '\n': out.append("\\n"); break;
    case '\r': out.append("\\r"); break;
    case '\t': out.append("\\t"); break;
    default:
      if (u < 0x20 || u == 0x7F) {
        static constexpr char kHex[] = "0123456789abcdef";
        char buf[6] = {'\\', 'u', '0', '0', kHex[(u >> 4) & 0x0Fu], kHex[u & 0x0Fu]};
        out.append(buf, 6);
      } else {
        out.push_back(c);
      }
      break;
    }
  }
  out.push_back('"');
}

} // namespace explain_detail

/**
 * Cold-path forensic ExplainRecord builder.
 * NEVER called on PassFast traffic when ExplainLevel <= OnGrayOrBlock.
 */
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
                                           const TriEngineConfig& tri_cfg = {}) {
    ExplainRecord rec;
    rec.schema_version = 1;
    rec.engine_snapshot_version = cfg.engine_snapshot_version;
    rec.request_id = std::string(request_id);
    rec.route_id = std::string(route_id);
    rec.protocol = std::string(protocol);
    rec.field_name = std::string(field_name);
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

    // 1. Primary reason code
    if ((d.reason_flags & kReasonContractFastAllow) != 0) {
      rec.primary_reason_code = "allow.contract_fast_allow";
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
    } else if (d.route == TriEngineRoute::ShadowAudit) {
      rec.primary_reason_code = "audit.shadow_mode";
    } else {
      rec.primary_reason_code = "allow.clean";
    }

    // 2. Step-by-step cold-path Decode Lineage replay (L0 -> L1 -> L2 -> ...)
    std::string current(in.payload.substr(0, std::min<size_t>(in.payload.size(), 2048)));
    for (uint8_t layer = 1; layer <= cfg.max_lineage_steps; ++layer) {
      CanonicalizeConfig step_cfg;
      step_cfg.max_depth = 1;
      auto step = AutoCanonicalize::canonicalize(current, step_cfg);
      if (!step.modified()) {
        break;
      }
      std::string_view tname = "canonicalize";
      if (step.hasFlag(kCanonicalizeFlagUrlDecoded)) tname = "urlDecode";
      else if (step.hasFlag(kCanonicalizeFlagUnicodeUrlDecoded)) tname = "unicodeUrlDecode";
      else if (step.hasFlag(kCanonicalizeFlagHtmlEntityDecoded)) tname = "htmlEntityDecode";
      else if (step.hasFlag(kCanonicalizeFlagBackslashDecoded)) tname = "backslashUnescape";
      else if (step.hasFlag(kCanonicalizeFlagNullStripped)) tname = "nullStrip";

      DecodeLineageStep dls;
      dls.layer = layer;
      dls.transform_name = tname;
      dls.input_len = static_cast<uint32_t>(current.size());
      dls.output_len = static_cast<uint32_t>(step.view().size());
      dls.flags = step.flags_;
      dls.preview_redacted = explain_detail::redactForExplain(
          step.view(), cfg.redact_sensitive_spans, cfg.max_snippet_bytes, rec.redacted,
          rec.redacted_categories);
      rec.decode_lineage.push_back(std::move(dls));
      current = std::string(step.view());
    }

    if (rec.decode_lineage.size() >= 2) {
      rec.evasion_codes.push_back("evasion.multi_layer_encoding");
    }
    if ((d.syntax.ast_flags & Syntax::kSqlAstVersionedComment) != 0 &&
        (d.syntax.lang == Syntax::SyntaxLang::Sql || d.syntax.lang == Syntax::SyntaxLang::DbSql)) {
      rec.evasion_codes.push_back("evasion.mysql_versioned_comment");
    }
    if ((d.syntax.ast_flags & Syntax::kXssAstSchemeObfuscation) != 0 &&
        d.syntax.lang == Syntax::SyntaxLang::HtmlJs) {
      rec.evasion_codes.push_back("evasion.whatwg_ctrl_scheme");
    }
    if ((d.syntax.ast_flags & Syntax::kMcpAstZeroWidthStego) != 0 &&
        d.syntax.lang == Syntax::SyntaxLang::McpJsonRpc) {
      rec.evasion_codes.push_back("evasion.utf8_zero_width_stego");
    }
    if ((d.syntax.ast_flags & Syntax::kSsrfAstObfuscatedIp) != 0 &&
        d.syntax.lang == Syntax::SyntaxLang::SsrfUrl) {
      rec.evasion_codes.push_back("evasion.obfuscated_ip_encoding");
    }

    // 3. Payload statistical fingerprint (entropy + dedup hash)
    rec.fingerprint = explain_detail::computeFingerprint(in.payload, current);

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

    // 5. Score Ledger & Counterfactuals (mirrors TriEngineDecisionMatrix effective terms)
    if ((d.reason_flags & kReasonContractViolation) != 0) {
      rec.score_ledger.push_back(
          {LedgerSource::Tier0Contract, 100, 100, 100, "contract.violation"});
    }
    if (in.tier1_cve_hit) {
      rec.score_ledger.push_back({LedgerSource::Tier1Cve, 100, 100, 100, "tier1.cve_hit"});
    }
    const uint8_t effective_rule_score =
        (in.field_type == FieldType::CodeOrPrompt &&
         in.contract_verdict == ContractVerdict::SkipInjectionRules)
            ? 0
            : in.rule_anomaly_score;
    if (effective_rule_score > 0) {
      const int16_t delta =
          static_cast<int16_t>((effective_rule_score * tri_cfg.weight_rule) / 100u);
      rec.score_ledger.push_back({LedgerSource::Tier2Rule, effective_rule_score, delta,
                                  tri_cfg.weight_rule, "rule.crs_anomaly"});
    }
    if (d.syntax.confidence > 0 || d.syntax.context == Syntax::ExecutionContext::PureData) {
      const int16_t delta = static_cast<int16_t>((d.syntax.confidence * tri_cfg.weight_syntax) / 100u);
      rec.score_ledger.push_back({LedgerSource::Tier2SyntaxAst, d.syntax.confidence, delta,
                                  tri_cfg.weight_syntax,
                                  d.syntax.isBreakout() ? "syntax.confirmed_breakout"
                                                        : "syntax.pure_data_or_suspicious"});
    }
    const uint8_t effective_l1_score =
        (in.field_type == FieldType::FreeText)
            ? std::max({d.semantic.xss.score, d.semantic.ssrf.score, d.semantic.ssti.score,
                        d.semantic.prompt_injection.score, d.semantic.mcp_tool_abuse.score})
            : d.semantic.max_score;
    if (effective_l1_score > 0) {
      const int16_t delta =
          static_cast<int16_t>((effective_l1_score * tri_cfg.weight_l1_semantic) / 100u);
      rec.score_ledger.push_back({LedgerSource::Tier3L1Semantic, effective_l1_score, delta,
                                  tri_cfg.weight_l1_semantic, "l1.micro_semantic"});
    }
    int16_t session_boost = 0;
    if (in.session.probing_events_60s >= 3) session_boost += 12;
    if (in.session.error_oracle_count >= 2) session_boost += 10;
    if (in.session.id_enum_velocity >= 20) session_boost += 15;
    session_boost = std::min<int16_t>(25, session_boost);
    if (session_boost > 0) {
      rec.score_ledger.push_back(
          {LedgerSource::Tier3SessionBehavior, session_boost, session_boost, 100, "session.window_boost"});
    }
    if (rec.anti_fp_capped) {
      // Anti-FP suppression delta is strictly <= 0 (clamped so low rule_anomaly_score never looks positive)
      const int16_t suppressed = static_cast<int16_t>(std::min<int>(
          0, static_cast<int>(tri_cfg.anti_fp_gray_cap) - static_cast<int>(effective_rule_score)));
      rec.score_ledger.push_back({LedgerSource::AntiFpSuppression, effective_rule_score, suppressed,
                                  0, "anti_fp.cap_pure_data_to_gray"});
    }
    if (rec.cross_matrix.l2_called) {
      const float safe_prob = std::isfinite(verdict.l2_response.malicious_prob)
                                  ? std::clamp(verdict.l2_response.malicious_prob, 0.0f, 1.0f)
                                  : 0.0f;
      const int16_t l2_pct = static_cast<int16_t>(safe_prob * 100.0f);
      rec.score_ledger.push_back({LedgerSource::Tier4L2Model, l2_pct,
                                  static_cast<int16_t>(l2_pct - static_cast<int16_t>(d.fused_score)),
                                  100,
                                  verdict.l2_response.action == L2Action::Block ? "l2.block"
                                                                                : "l2.allow"});
    }

    rec.counterfactuals.would_have_blocked_without_anti_fp = rec.anti_fp_capped;
    rec.counterfactuals.would_have_passed_without_session_boost =
        (session_boost > 0 && d.fused_score >= tri_cfg.block_threshold &&
         (static_cast<int>(d.fused_score) - session_boost) < static_cast<int>(tri_cfg.block_threshold));
    rec.counterfactuals.distance_to_block_threshold =
        static_cast<int16_t>(static_cast<int>(d.fused_score) - static_cast<int>(tri_cfg.block_threshold));

    // 6. Atomic Evidence Particles (with redacted context snippets & CWE/OWASP/MITRE taxonomy)
    // SECURITY INVARIANT: Redact the full canonical string ONCE BEFORE slicing ±24B context
    // windows so secrets/PII straddling a window boundary can NEVER partially leak, AND map
    // ev.offset/length through RedactionPlan's merged_spans so offsets & snippets stay aligned!
    std::vector<RedactionSpan> merged_spans;
    const std::string redacted_canonical = explain_detail::redactForExplain(
        current, cfg.redact_sensitive_spans, 2048, rec.redacted, rec.redacted_categories,
        &merged_spans);
    const ThreatTaxonomy tax = explain_detail::taxonomyForLang(d.syntax.lang);
    for (uint8_t i = 0; i < d.syntax.evidence_count && rec.evidence.size() < cfg.max_evidence_atoms;
         ++i) {
      const auto& ev = d.syntax.evidence[i];
      const size_t mapped_start = explain_detail::mapOffsetToRedacted(
          ev.offset, merged_spans, redacted_canonical.size());
      const size_t mapped_end = explain_detail::mapOffsetToRedacted(
          static_cast<size_t>(ev.offset) + ev.length, merged_spans, redacted_canonical.size());
      const size_t mapped_len = (mapped_end > mapped_start) ? (mapped_end - mapped_start) : 0;

      const size_t ctx_start = (mapped_start > 24) ? (mapped_start - 24) : 0;
      const size_t ctx_end =
          std::min<size_t>(redacted_canonical.size(), mapped_start + mapped_len + 24);
      const std::string_view snip =
          (ctx_start < redacted_canonical.size() && ctx_end > ctx_start)
              ? std::string_view(redacted_canonical).substr(ctx_start, ctx_end - ctx_start)
              : std::string_view(redacted_canonical);
      const std::string snip_str(snip.substr(0, std::min(snip.size(), cfg.max_snippet_bytes)));

      // Decompose multi-bit evidence flags so every AST signal is exported individually
      uint32_t rem_bits = ev.flag;
      do {
        const uint32_t single_bit = (rem_bits != 0) ? (rem_bits & (~rem_bits + 1u)) : 0u;
        EvidenceAtom atom;
        atom.source = LedgerSource::Tier2SyntaxAst;
        atom.rule_id = matched_rule_id;
        atom.signal_code = explain_detail::signalCodeForAstFlag(d.syntax.lang, single_bit);
        atom.signal_flag_bit = single_bit;
        atom.canonical_offset = static_cast<uint32_t>(mapped_start);
        atom.canonical_length = static_cast<uint32_t>(mapped_len);
        atom.taxonomy = tax;
        atom.snippet_redacted = snip_str;
        rec.evidence.push_back(std::move(atom));
        rem_bits &= ~single_bit;
      } while (rem_bits != 0 && rec.evidence.size() < cfg.max_evidence_atoms);
    }

    if (rec.evidence.empty() && in.rule_anomaly_score > 0) {
      EvidenceAtom atom;
      atom.source = LedgerSource::Tier2Rule;
      atom.rule_id = matched_rule_id;
      atom.signal_code = "rule.anomaly.hit";
      atom.snippet_redacted = std::string(
          redacted_canonical.substr(0, std::min(redacted_canonical.size(), cfg.max_snippet_bytes)));
      rec.evidence.push_back(std::move(atom));
    }

    // 7. Structured Machine-Readable Remediation Hints (consumed by Control Plane UI/Automation)
    if (rec.anti_fp_capped && verdict.action == L2Action::Allow) {
      rec.remediation_hint_codes.push_back("hint.candidate_fp_exemption");
    }
    if (in.field_type == FieldType::Any && !rec.evidence.empty()) {
      rec.remediation_hint_codes.push_back("hint.candidate_field_contract_upgrade");
    }
    if (in.session.probing_events_60s >= 3 || in.session.id_enum_velocity >= 20) {
      rec.remediation_hint_codes.push_back("hint.escalate_session_block");
    }
    if (verdict.l2_fallback_used) {
      rec.remediation_hint_codes.push_back("hint.check_l2_sidecar_health");
    }
    if (!rec.evasion_codes.empty()) {
      rec.remediation_hint_codes.push_back("hint.review_multi_layer_evasion");
    }

    return rec;
  }
};

/**
 * Zero-dependency deterministic JSON serializer for ExplainRecord with hard byte cap
 * (anti Log-Amplification DoS).
 */
class ExplainSerializer final {
public:
  [[nodiscard]] static std::string toJson(const ExplainRecord& r,
                                          size_t max_bytes = 4096) {
    if (max_bytes < 64) {
      return "{}";
    }
    std::string out;
    out.reserve(std::min<size_t>(max_bytes, 2048));
    char num[256];

    // Reserve strict header-field caps so adversarial request_id/route_id cannot blow `max_bytes`.
    const size_t hdr_cap = (max_bytes < 1024) ? 24 : 128;

    out.append("{\"schema_version\":");
    explain_detail::appendInt(out, r.schema_version);
    out.append(",\"snapshot_version\":");
    explain_detail::appendInt(out, r.engine_snapshot_version);
    out.append(",\"request_id\":");
    explain_detail::appendJsonEscaped(out, r.request_id, hdr_cap);
    out.append(",\"route_id\":");
    explain_detail::appendJsonEscaped(out, r.route_id, hdr_cap);
    out.append(",\"protocol\":");
    explain_detail::appendJsonEscaped(out, r.protocol, 32);
    out.append(",\"matched_rule_id\":");
    explain_detail::appendInt(out, r.matched_rule_id);
    out.append(",\"field\":{\"name\":");
    explain_detail::appendJsonEscaped(out, r.field_name, hdr_cap);
    out.append(",\"type\":");
    explain_detail::appendJsonEscaped(out, explain_detail::fieldTypeName(r.field_type));
    out.append("},\"decision\":{\"final_action\":");
    explain_detail::appendJsonEscaped(out, explain_detail::actionName(r.final_action));
    out.append(",\"tri_route\":");
    explain_detail::appendJsonEscaped(out, explain_detail::routeName(r.tri_route));
    out.append(",\"l1_fused_score\":");
    explain_detail::appendInt(out, r.l1_fused_score);
    out.append(",\"primary_reason_code\":");
    explain_detail::appendJsonEscaped(out, r.primary_reason_code);
    out.append(",\"short_circuited\":");
    out.append(r.short_circuited ? "true" : "false");
    out.append(",\"anti_fp_capped\":");
    out.append(r.anti_fp_capped ? "true" : "false");
    out.append(",\"l2_escalated\":");
    out.append(r.l2_escalated ? "true" : "false");
    out.append(",\"l2_fallback_used\":");
    out.append(r.l2_fallback_used ? "true" : "false");
    out.append(",\"budget_exhausted\":");
    out.append(r.budget_exhausted ? "true" : "false");
    out.append(",\"redacted\":");
    out.append(r.redacted ? "true" : "false");
    std::snprintf(num, sizeof(num), ",\"reason_flags\":\"0x%x\"", r.reason_flags);
    out.append(num);

    // Counterfactuals
    out.append(",\"counterfactuals\":{\"would_have_blocked_without_anti_fp\":");
    out.append(r.counterfactuals.would_have_blocked_without_anti_fp ? "true" : "false");
    out.append(",\"would_have_passed_without_session_boost\":");
    out.append(r.counterfactuals.would_have_passed_without_session_boost ? "true" : "false");
    out.append(",\"distance_to_block_threshold\":");
    explain_detail::appendInt(out, r.counterfactuals.distance_to_block_threshold);
    out.append("}}");

    // Fingerprint
    std::snprintf(num, sizeof(num),
                  ",\"fingerprint\":{\"raw_bytes\":%u,\"canonical_bytes\":%u,"
                  "\"entropy_x100\":%u,\"non_ascii_pct\":%u,\"special_pct\":%u,"
                  "\"hash\":\"%016llx\"}",
                  r.fingerprint.raw_bytes, r.fingerprint.canonical_bytes,
                  r.fingerprint.shannon_entropy_x100, r.fingerprint.non_ascii_ratio_pct,
                  r.fingerprint.special_char_ratio_pct,
                  static_cast<unsigned long long>(r.fingerprint.fnv1a_64_hash));
    out.append(num);

    // Cross-matrix (guarded against non-finite NaN/Inf floats so output is ALWAYS valid JSON)
    const double safe_l2_prob =
        std::isfinite(r.cross_matrix.l2_malicious_prob)
            ? std::clamp(static_cast<double>(r.cross_matrix.l2_malicious_prob), 0.0, 1.0)
            : 0.0;
    std::snprintf(num, sizeof(num),
                  ",\"cross_matrix\":{\"rule\":%u,\"ast_conf\":%u,\"ast_tokens\":%u,"
                  "\"l1_max\":%u,\"l1_sqli\":%u,\"l1_xss\":%u,\"l1_cmdi\":%u,\"l1_lfi\":%u,"
                  "\"l1_ssti\":%u,\"l1_ssrf\":%u,\"l1_prompt\":%u,\"l1_mcp\":%u,"
                  "\"l2_called\":%s,\"l2_prob\":%.4f}",
                  r.cross_matrix.rule_anomaly_score, r.cross_matrix.syntax_confidence,
                  r.cross_matrix.syntax_tokens_consumed, r.cross_matrix.l1_max_score,
                  r.cross_matrix.l1_sqli, r.cross_matrix.l1_xss, r.cross_matrix.l1_cmdi,
                  r.cross_matrix.l1_lfi, r.cross_matrix.l1_ssti, r.cross_matrix.l1_ssrf,
                  r.cross_matrix.l1_prompt, r.cross_matrix.l1_mcp,
                  r.cross_matrix.l2_called ? "true" : "false", safe_l2_prob);
    out.append(num);

    // Session snapshot
    std::snprintf(num, sizeof(num),
                  ",\"session_snapshot\":{\"probing_60s\":%u,\"error_oracle\":%u,"
                  "\"id_enum_vel\":%u}",
                  r.session_snapshot.probing_events_60s, r.session_snapshot.error_oracle_count,
                  r.session_snapshot.id_enum_velocity);
    out.append(num);

    // Exact reserved bytes needed to close all remaining empty arrays + eval_us + '}'
    constexpr size_t kTailSkeletonReserve = 160;
    if (out.size() + kTailSkeletonReserve > max_bytes) {
      // Minimal valid JSON fallback when caller supplies a tiny `max_bytes`
      std::string minimal;
      minimal.reserve(std::min<size_t>(max_bytes, 256));
      minimal.append("{\"schema_version\":1,\"decision\":{\"final_action\":");
      explain_detail::appendJsonEscaped(minimal, explain_detail::actionName(r.final_action));
      minimal.append(",\"primary_reason_code\":");
      explain_detail::appendJsonEscaped(minimal, r.primary_reason_code);
      minimal.append("},\"truncated\":true}");
      return (minimal.size() <= max_bytes) ? minimal : std::string("{}");
    }

    std::string item;
    item.reserve(384);

    // Decode lineage (item-buffered so even 6x \u00xx JSON escaping NEVER exceeds max_bytes!)
    out.append(",\"decode_lineage\":[");
    for (size_t i = 0; i < r.decode_lineage.size(); ++i) {
      item.clear();
      if (i > 0) item.push_back(',');
      const auto& s = r.decode_lineage[i];
      item.append("{\"layer\":");
      explain_detail::appendInt(item, s.layer);
      item.append(",\"transform\":");
      explain_detail::appendJsonEscaped(item, s.transform_name);
      item.append(",\"in_len\":");
      explain_detail::appendInt(item, s.input_len);
      item.append(",\"out_len\":");
      explain_detail::appendInt(item, s.output_len);
      item.append(",\"preview\":");
      explain_detail::appendJsonEscaped(item, s.preview_redacted);
      item.push_back('}');
      if (out.size() + item.size() + kTailSkeletonReserve > max_bytes) break;
      out.append(item);
    }
    out.push_back(']');

    // Score ledger
    out.append(",\"score_ledger\":[");
    for (size_t i = 0; i < r.score_ledger.size(); ++i) {
      item.clear();
      if (i > 0) item.push_back(',');
      const auto& sc = r.score_ledger[i];
      item.append("{\"source\":");
      explain_detail::appendJsonEscaped(item, explain_detail::ledgerSourceName(sc.source));
      item.append(",\"raw\":");
      explain_detail::appendInt(item, sc.raw_score);
      item.append(",\"delta\":");
      explain_detail::appendInt(item, sc.weighted_delta);
      item.append(",\"code\":");
      explain_detail::appendJsonEscaped(item, sc.detail_code);
      item.push_back('}');
      if (out.size() + item.size() + kTailSkeletonReserve > max_bytes) break;
      out.append(item);
    }
    out.push_back(']');

    // Evidence atoms
    out.append(",\"evidence\":[");
    for (size_t i = 0; i < r.evidence.size(); ++i) {
      item.clear();
      if (i > 0) item.push_back(',');
      const auto& e = r.evidence[i];
      item.append("{\"source\":");
      explain_detail::appendJsonEscaped(item, explain_detail::ledgerSourceName(e.source));
      item.append(",\"rule_id\":");
      explain_detail::appendInt(item, e.rule_id);
      item.append(",\"signal_code\":");
      explain_detail::appendJsonEscaped(item, e.signal_code);
      item.append(",\"offset\":");
      explain_detail::appendInt(item, e.canonical_offset);
      item.append(",\"length\":");
      explain_detail::appendInt(item, e.canonical_length);
      item.append(",\"snippet\":");
      explain_detail::appendJsonEscaped(item, e.snippet_redacted);
      item.append(",\"cwe\":");
      explain_detail::appendInt(item, e.taxonomy.cwe_id);
      item.append(",\"owasp\":");
      explain_detail::appendJsonEscaped(item, e.taxonomy.owasp_code);
      item.append(",\"mitre\":");
      explain_detail::appendJsonEscaped(item, e.taxonomy.mitre_tid);
      item.push_back('}');
      if (out.size() + item.size() + kTailSkeletonReserve > max_bytes) break;
      out.append(item);
    }
    out.push_back(']');

    // Evasion codes
    out.append(",\"evasion_codes\":[");
    for (size_t i = 0; i < r.evasion_codes.size(); ++i) {
      item.clear();
      if (i > 0) item.push_back(',');
      explain_detail::appendJsonEscaped(item, r.evasion_codes[i]);
      if (out.size() + item.size() + 96 > max_bytes) break;
      out.append(item);
    }
    out.push_back(']');

    // Redacted categories
    out.append(",\"redacted_categories\":[");
    for (size_t i = 0; i < r.redacted_categories.size(); ++i) {
      item.clear();
      if (i > 0) item.push_back(',');
      explain_detail::appendJsonEscaped(item, r.redacted_categories[i]);
      if (out.size() + item.size() + 64 > max_bytes) break;
      out.append(item);
    }
    out.push_back(']');

    // Remediation hints
    out.append(",\"hints\":[");
    for (size_t i = 0; i < r.remediation_hint_codes.size(); ++i) {
      item.clear();
      if (i > 0) item.push_back(',');
      explain_detail::appendJsonEscaped(item, r.remediation_hint_codes[i]);
      if (out.size() + item.size() + 32 > max_bytes) break;
      out.append(item);
    }
    out.append("],\"eval_us\":");
    explain_detail::appendInt(out, r.total_eval_us);
    out.push_back('}');
    return out;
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
      uint64_t now_ms = L2GrayZoneDispatcher::nowMs()) {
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
                                protocol, matched_rule_id, eval_us, tri_cfg);
      sink->emit(rec);
    }
    return verdict;
  }
};

} // namespace Common
} // namespace Wge
