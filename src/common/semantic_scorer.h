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
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>
#include <vector>

#include "auto_canonicalize.h"
#include "field_contract.h"
#include "syntax/cmd_ssti_syntax_analyzer.h"
#include "syntax/mcp_syntax_analyzer.h"
#include "syntax/ssrf_syntax_analyzer.h"

namespace Wge {
namespace Common {

enum class ThreatCategory : uint8_t {
  None = 0,
  Sqli = 1,
  Xss = 2,
  CmdInjection = 3,
  PathTraversal = 4,
  Ssti = 5,
  Ssrf = 6,
  PromptInjection = 7,
  McpToolAbuse = 8,
};

enum SqliSignal : uint32_t {
  kSqliSignalNone = 0,
  kSqliSignalQuoteBreakout = 1u << 0,
  kSqliSignalUnionSelect = 1u << 1,
  kSqliSignalClauseStructure = 1u << 2,
  kSqliSignalBooleanTautology = 1u << 3,
  kSqliSignalSqlFunction = 1u << 4,
  kSqliSignalSchemaMeta = 1u << 5,
  kSqliSignalCommentSyntax = 1u << 6,
  kSqliSignalStackedQuery = 1u << 7,
  kSqliSignalEvasion = 1u << 8,
};

enum XssSignal : uint32_t {
  kXssSignalNone = 0,
  kXssSignalExecutableTag = 1u << 0,
  kXssSignalHtmlTag = 1u << 1,
  kXssSignalEventHandler = 1u << 2,
  kXssSignalDangerousUri = 1u << 3,
  kXssSignalJsSink = 1u << 4,
  kXssSignalAttrBreakout = 1u << 5,
  kXssSignalCssExpression = 1u << 6,
  kXssSignalEvasion = 1u << 7,
};

enum CmdSignal : uint32_t {
  kCmdSignalNone = 0,
  kCmdSignalChainedCommand = 1u << 0,
  kCmdSignalMultiChain = 1u << 1,
  kCmdSignalSubshell = 1u << 2,
  kCmdSignalSensitivePath = 1u << 3,
  kCmdSignalRedirectionOrIfs = 1u << 4,
  kCmdSignalReverseShellOrExec = 1u << 5,
  kCmdSignalEvasion = 1u << 6,
};

enum PathSignal : uint32_t {
  kPathSignalNone = 0,
  kPathSignalTraversal = 1u << 0,
  kPathSignalDeepTraversal = 1u << 1,
  kPathSignalSensitiveTarget = 1u << 2,
  kPathSignalWrapperScheme = 1u << 3,
  kPathSignalObfuscatedTraversal = 1u << 4,
  kPathSignalNullByte = 1u << 5,
};

struct EvidenceSpan {
  uint32_t offset{0};
  uint32_t length{0};
  uint32_t signal_bit{0};
};

struct CategoryScore {
  ThreatCategory category{ThreatCategory::None};
  uint8_t score{0};
  uint32_t signals_mask{0};
  std::vector<EvidenceSpan> evidence_spans;

  void addSignal(uint32_t bit, uint32_t offset, uint32_t length) {
    signals_mask |= bit;
    if (evidence_spans.size() < 16) {
      evidence_spans.push_back(EvidenceSpan{offset, length, bit});
    }
  }
};

struct SemanticResult {
  ThreatCategory top_category{ThreatCategory::None};
  uint8_t max_score{0};
  uint32_t canonicalize_layers{0};
  uint32_t canonicalize_flags{kCanonicalizeFlagNone};
  CategoryScore sqli{ThreatCategory::Sqli, 0, 0, {}};
  CategoryScore xss{ThreatCategory::Xss, 0, 0, {}};
  CategoryScore cmd_injection{ThreatCategory::CmdInjection, 0, 0, {}};
  CategoryScore path_traversal{ThreatCategory::PathTraversal, 0, 0, {}};
  CategoryScore ssti{ThreatCategory::Ssti, 0, 0, {}};
  CategoryScore ssrf{ThreatCategory::Ssrf, 0, 0, {}};
  CategoryScore prompt_injection{ThreatCategory::PromptInjection, 0, 0, {}};
  CategoryScore mcp_tool_abuse{ThreatCategory::McpToolAbuse, 0, 0, {}};
};

enum SemanticDomainMask : uint32_t {
  kSemanticDomainNone = 0,
  kSemanticDomainSqli = 1u << 0,
  kSemanticDomainXss = 1u << 1,
  kSemanticDomainCmd = 1u << 2,
  kSemanticDomainPath = 1u << 3,
  kSemanticDomainSsti = 1u << 4,
  kSemanticDomainSsrf = 1u << 5,
  kSemanticDomainPromptMcp = 1u << 6,
  kSemanticDomainAll = 0x7Fu,
};

struct PrecomputedExtendedDomains {
  const Syntax::SyntaxVerdict* ssti{nullptr};
  const Syntax::SyntaxVerdict* ssrf{nullptr};
  const Syntax::SyntaxVerdict* mcp{nullptr};
};

struct SemanticScorerConfig {
  bool enable_canonicalize{true};
  CanonicalizeConfig canonicalize_config{};
  size_t max_scan_bytes{16384};
};

/**
 * Deterministic, microsecond-class, header-only multi-signal lexical + structural threat scorer.
 * Produces calibrated 0..100 confidence scores and explainable evidence spans for SQLi, XSS,
 * OS Command Injection, and Path Traversal/LFI while keeping benign prose/code/AI prompts < 25.
 */
class SemanticScorer {
public:
  static SemanticResult scorePreCanonicalized(
      std::string_view raw_slice, std::string_view text, uint32_t canonicalize_layers,
      uint32_t canonicalize_flags, const Syntax::detail::FastByteMask& text_mask,
      uint32_t domain_mask = kSemanticDomainAll,
      const PrecomputedExtendedDomains* precomputed = nullptr) {
    SemanticResult out;
    out.canonicalize_layers = canonicalize_layers;
    out.canonicalize_flags = canonicalize_flags;
    if (raw_slice.empty() || domain_mask == kSemanticDomainNone) {
      return out;
    }

    const bool need_lexical =
        (domain_mask & (kSemanticDomainSqli | kSemanticDomainXss | kSemanticDomainCmd |
                        kSemanticDomainPath)) != 0;

    if (need_lexical) {
      // Zero-copy when text is already lowercase ASCII; 512B stack buffer otherwise to avoid heap.
      constexpr uint64_t kUpperAsciiMask = 0x0000000007FFFFFEULL; // 'A'..'Z' in bits[1]
      char lower_stack[512];
      std::string lower_heap;
      std::string_view lower_sv;
      if ((text_mask.bits[1] & kUpperAsciiMask) == 0) {
        lower_sv = text;
      } else if (text.size() <= sizeof(lower_stack)) {
        for (size_t i = 0; i < text.size(); ++i) {
          lower_stack[i] = toLowerAscii(text[i]);
        }
        lower_sv = std::string_view(lower_stack, text.size());
      } else {
        lower_heap.resize(text.size());
        for (size_t i = 0; i < text.size(); ++i) {
          lower_heap[i] = toLowerAscii(text[i]);
        }
        lower_sv = lower_heap;
      }

      const Syntax::detail::FastByteMask lower_mask = text_mask.foldAsciiUpperToLower();
      const bool has_evasion =
          (out.canonicalize_flags &
           (kCanonicalizeFlagMultiLayer | kCanonicalizeFlagUnicodeUrlDecoded |
            kCanonicalizeFlagNullStripped | kCanonicalizeFlagDepthLimitHit)) != 0;

      if ((domain_mask & kSemanticDomainSqli) != 0) {
        scoreSqli(text, lower_sv, lower_mask, has_evasion, out.sqli);
      }
      if ((domain_mask & kSemanticDomainXss) != 0) {
        scoreXss(text, lower_sv, lower_mask, out.canonicalize_flags, out.xss);
      }
      if ((domain_mask & kSemanticDomainCmd) != 0) {
        scoreCmd(text, lower_sv, lower_mask, has_evasion, out.cmd_injection);
      }
      if ((domain_mask & kSemanticDomainPath) != 0) {
        scorePath(raw_slice, lower_sv, lower_mask, out.canonicalize_flags, out.path_traversal);
      }
    }

    if ((domain_mask & (kSemanticDomainSsti | kSemanticDomainSsrf | kSemanticDomainPromptMcp)) !=
        0) {
      scoreExtendedDomains(raw_slice, text, text_mask, domain_mask, precomputed, out);
    }

    recomputeTop(out);
    return out;
  }

  static SemanticResult score(std::string_view raw_input, const SemanticScorerConfig& config = {},
                              uint32_t domain_mask = kSemanticDomainAll) {
    SemanticResult out;
    if (raw_input.empty() || domain_mask == kSemanticDomainNone) {
      return out;
    }

    const size_t scan_limit = config.max_scan_bytes == 0 ? 16384 : config.max_scan_bytes;
    std::string_view raw_slice =
        raw_input.size() > scan_limit ? raw_input.substr(0, scan_limit) : raw_input;

    CanonicalizeResult canon;
    std::string_view text = raw_slice;
    uint32_t canon_layers = 0;
    uint32_t canon_flags = kCanonicalizeFlagNone;
    if (config.enable_canonicalize) {
      CanonicalizeConfig ccfg = config.canonicalize_config;
      if (ccfg.max_output_bytes == 0 || ccfg.max_output_bytes > scan_limit) {
        ccfg.max_output_bytes = scan_limit;
      }
      canon = AutoCanonicalize::canonicalize(raw_slice, ccfg);
      text = canon.view();
      canon_layers = canon.layers_decoded_;
      canon_flags = canon.flags_;
    }

    const Syntax::detail::FastByteMask text_mask = Syntax::detail::FastByteMask::compute(text);
    return scorePreCanonicalized(raw_slice, text, canon_layers, canon_flags, text_mask,
                                 domain_mask);
  }

  /**
   * FieldType-aware micro-semantic scoring on pre-canonicalized input (zero redundant decode/AST).
   */
  static SemanticResult scoreWithContextPreCanonicalized(
      std::string_view raw_slice, std::string_view text, uint32_t canonicalize_layers,
      uint32_t canonicalize_flags, const Syntax::detail::FastByteMask& text_mask, FieldType field_type,
      const PrecomputedExtendedDomains* precomputed = nullptr) {
    const uint32_t domain_mask = (field_type == FieldType::CodeOrPrompt)
                                     ? (kSemanticDomainSsrf | kSemanticDomainPromptMcp)
                                     : kSemanticDomainAll;
    SemanticResult out = scorePreCanonicalized(raw_slice, text, canonicalize_layers,
                                               canonicalize_flags, text_mask, domain_mask,
                                               precomputed);
    if (field_type == FieldType::FreeText) {
      if (out.canonicalize_layers == 0) {
        out.sqli.score = static_cast<uint8_t>(out.sqli.score / 2u);
        out.cmd_injection.score = static_cast<uint8_t>(out.cmd_injection.score / 2u);
      }
      recomputeTop(out);
    }
    return out;
  }

  /**
   * FieldType-aware micro-semantic scoring:
   * - FreeText (comments/Markdown): damps noisy SQL/CMDi lexical hits without evasion so
   *   prose stays low-score while preserving XSS/SSTI/SSRF sensitivity.
   * - CodeOrPrompt (LLM messages / source code): suppresses traditional SQL/XSS/CMDi/LFI
   *   lexical noise and focuses on PromptInjection / McpToolAbuse / SSRF.
   */
  static SemanticResult scoreWithContext(std::string_view raw_input, FieldType field_type,
                                         const SemanticScorerConfig& config = {}) {
    const uint32_t domain_mask = (field_type == FieldType::CodeOrPrompt)
                                     ? (kSemanticDomainSsrf | kSemanticDomainPromptMcp)
                                     : kSemanticDomainAll;
    SemanticResult out = score(raw_input, config, domain_mask);
    if (field_type == FieldType::FreeText) {
      if (out.canonicalize_layers == 0) {
        out.sqli.score = static_cast<uint8_t>(out.sqli.score / 2u);
        out.cmd_injection.score = static_cast<uint8_t>(out.cmd_injection.score / 2u);
      }
      recomputeTop(out);
    }
    return out;
  }

private:
  static void recomputeTop(SemanticResult& out) noexcept {
    out.max_score = 0;
    out.top_category = ThreatCategory::None;
    const std::array<const CategoryScore*, 8> cats = {
        &out.sqli, &out.xss, &out.cmd_injection, &out.path_traversal,
        &out.ssti, &out.ssrf, &out.prompt_injection, &out.mcp_tool_abuse};
    for (const CategoryScore* c : cats) {
      if (c->score > out.max_score) {
        out.max_score = c->score;
        out.top_category = c->category;
      }
    }
  }

  static void applySstiVerdict(const Syntax::SyntaxVerdict& v, SemanticResult& out) {
    if (v.confidence > 0) {
      out.ssti.score = v.confidence;
      out.ssti.signals_mask = v.ast_flags;
      for (uint8_t i = 0; i < v.evidence_count; ++i) {
        out.ssti.addSignal(v.evidence[i].flag, v.evidence[i].offset, v.evidence[i].length);
      }
    }
  }

  static void applySsrfVerdict(const Syntax::SyntaxVerdict& v, SemanticResult& out) {
    if (v.confidence > 0) {
      out.ssrf.score = v.confidence;
      out.ssrf.signals_mask = v.ast_flags;
      for (uint8_t i = 0; i < v.evidence_count; ++i) {
        out.ssrf.addSignal(v.evidence[i].flag, v.evidence[i].offset, v.evidence[i].length);
      }
    }
  }

  static void applyMcpVerdict(const Syntax::SyntaxVerdict& v, SemanticResult& out) {
    if (v.confidence > 0) {
      const uint32_t prompt_mask =
          v.ast_flags & (Syntax::kMcpAstZeroWidthStego | Syntax::kMcpAstRoleDelimiterInject |
                         Syntax::kMcpAstInstructionOverride);
      const uint32_t mcp_mask =
          v.ast_flags & (Syntax::kMcpAstToolPoisoning | Syntax::kMcpAstToolArgSsrf |
                         Syntax::kMcpAstToolArgTraversal | Syntax::kMcpAstCredentialExfil |
                         Syntax::kMcpAstJsonRpcMethodAbuse);
      if (prompt_mask != 0) {
        out.prompt_injection.score = v.confidence;
        out.prompt_injection.signals_mask = prompt_mask;
      }
      if (mcp_mask != 0) {
        out.mcp_tool_abuse.score = v.confidence;
        out.mcp_tool_abuse.signals_mask = mcp_mask;
      }
    }
  }

  static void scoreExtendedDomains(std::string_view raw_slice, std::string_view canonical_text,
                                   const Syntax::detail::FastByteMask& text_mask, uint32_t domain_mask,
                                   const PrecomputedExtendedDomains* precomputed,
                                   SemanticResult& out) {
    // 5. SSTI (Jinja2 / SpEL / OGNL / Freemarker / Log4j)
    if ((domain_mask & kSemanticDomainSsti) != 0) {
      if (precomputed && precomputed->ssti) {
        applySstiVerdict(*precomputed->ssti, out);
      } else if (text_mask.test('{') || text_mask.test('<')) {
        applySstiVerdict(Syntax::CmdSstiSyntaxAnalyzer::analyzeTemplate(canonical_text), out);
      }
    }
    // 6. SSRF (RFC 3986 URL + obfuscated IPv4/IPv6 + cloud IMDS)
    if ((domain_mask & kSemanticDomainSsrf) != 0) {
      if (precomputed && precomputed->ssrf) {
        applySsrfVerdict(*precomputed->ssrf, out);
      } else if (text_mask.test(':') || text_mask.test('/') || text_mask.test('.')) {
        applySsrfVerdict(Syntax::SsrfSyntaxAnalyzer::analyze(canonical_text), out);
      }
    }
    // 7 & 8. AI Prompt Injection & MCP Tool Abuse (inspect raw bytes so UTF-8 stego survives)
    if ((domain_mask & kSemanticDomainPromptMcp) != 0) {
      if (precomputed && precomputed->mcp) {
        applyMcpVerdict(*precomputed->mcp, out);
      } else {
        applyMcpVerdict(Syntax::McpSyntaxAnalyzer::analyze(raw_slice), out);
      }
    }
  }
  static inline char toLowerAscii(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return (u >= 'A' && u <= 'Z') ? static_cast<char>(u + ('a' - 'A')) : c;
  }

  static inline bool isAsciiAlpha(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z');
  }

  static inline bool isAsciiDigit(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return u >= '0' && u <= '9';
  }

  static inline bool isIdentChar(char c) noexcept {
    return isAsciiAlpha(c) || isAsciiDigit(c) || c == '_';
  }

  static inline bool isSpace(char c) noexcept {
    return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
  }

  static inline uint8_t clampScore(int v) noexcept {
    if (v <= 0) {
      return 0;
    }
    return v >= 100 ? 100 : static_cast<uint8_t>(v);
  }

  static inline size_t skipSpaces(std::string_view s, size_t pos) noexcept {
    while (pos < s.size() && isSpace(s[pos])) {
      ++pos;
    }
    return pos;
  }

  // Skip whitespace and SQL inline comments /* ... */
  static size_t skipSqlWsAndComments(std::string_view s, size_t pos, bool& saw_inline_comment) {
    while (pos < s.size()) {
      if (isSpace(s[pos])) {
        ++pos;
        continue;
      }
      if (pos + 1 < s.size() && s[pos] == '/' && s[pos + 1] == '*') {
        size_t end = s.find("*/", pos + 2);
        if (end == std::string_view::npos) {
          return s.size();
        }
        saw_inline_comment = true;
        pos = end + 2;
        continue;
      }
      break;
    }
    return pos;
  }

  static bool matchWordAt(std::string_view lower, size_t pos, std::string_view word) noexcept {
    if (pos + word.size() > lower.size()) {
      return false;
    }
    if (lower.compare(pos, word.size(), word) != 0) {
      return false;
    }
    if (pos > 0 && isIdentChar(lower[pos - 1])) {
      return false;
    }
    if (pos + word.size() < lower.size() && isIdentChar(lower[pos + word.size()])) {
      return false;
    }
    return true;
  }

  static size_t findWord(std::string_view lower, std::string_view word, size_t from = 0) noexcept {
    size_t pos = from;
    while ((pos = lower.find(word, pos)) != std::string_view::npos) {
      if (matchWordAt(lower, pos, word)) {
        return pos;
      }
      pos += 1;
    }
    return std::string_view::npos;
  }

  static std::string_view readSqlAtom(std::string_view lower, size_t& pos) noexcept {
    if (pos >= lower.size()) {
      return {};
    }
    const char c = lower[pos];
    if (c == '\'' || c == '"') {
      size_t start = pos;
      ++pos;
      while (pos < lower.size() && lower[pos] != c) {
        if (lower[pos] == '\\' && pos + 1 < lower.size()) {
          pos += 2;
          continue;
        }
        ++pos;
      }
      if (pos < lower.size()) {
        ++pos;
      }
      return lower.substr(start, pos - start);
    }
    if (isAsciiDigit(c) || (c == '-' && pos + 1 < lower.size() && isAsciiDigit(lower[pos + 1]))) {
      size_t start = pos;
      if (c == '-') {
        ++pos;
      }
      while (pos < lower.size() && (isAsciiDigit(lower[pos]) || lower[pos] == '.')) {
        ++pos;
      }
      return lower.substr(start, pos - start);
    }
    if (isIdentChar(c)) {
      size_t start = pos;
      while (pos < lower.size() && (isIdentChar(lower[pos]) || lower[pos] == '.')) {
        ++pos;
      }
      return lower.substr(start, pos - start);
    }
    return {};
  }

  // ==========================================================================
  // 1. SQL Injection Scorer
  // ==========================================================================
  static void scoreSqli(std::string_view /*text*/, std::string_view lower,
                        const Syntax::detail::FastByteMask& lower_mask, bool has_evasion, CategoryScore& cs) {
    int pts = 0;
    const size_t n = lower.size();
    bool saw_quote_breakout = false;
    bool saw_strong_sql = false;

    // 1a. Detect quote breakout (' or ") NOT inside an English contraction (alpha'alpha).
    if (lower_mask.test('\'') || lower_mask.test('"')) {
      for (size_t i = 0; i < n; ++i) {
        if (lower[i] == '\'' || lower[i] == '"') {
          const bool alpha_before = (i > 0 && isAsciiAlpha(lower[i - 1]));
          const bool alpha_after = (i + 1 < n && isAsciiAlpha(lower[i + 1]));
          if (lower[i] == '\'' && alpha_before && alpha_after) {
            continue; // English contraction like don't / O'Brien
          }
          size_t next = i + 1;
          while (next < n && (lower[next] == ')' || isSpace(lower[next]))) {
            ++next;
          }
          if (next < n) {
            bool follows_sql_op =
                lower[next] == ';' || lower[next] == '#' ||
                (next + 1 < n && lower[next] == '-' && lower[next + 1] == '-') ||
                (next + 1 < n && lower[next] == '/' && lower[next + 1] == '*') ||
                (next + 1 < n && lower[next] == '|' && lower[next + 1] == '|') ||
                matchWordAt(lower, next, "or") || matchWordAt(lower, next, "and") ||
                matchWordAt(lower, next, "union") || matchWordAt(lower, next, "select") ||
                matchWordAt(lower, next, "having") || matchWordAt(lower, next, "order") ||
                matchWordAt(lower, next, "group") || matchWordAt(lower, next, "waitfor") ||
                matchWordAt(lower, next, "into");
            if (follows_sql_op) {
              saw_quote_breakout = true;
              cs.addSignal(kSqliSignalQuoteBreakout, static_cast<uint32_t>(i),
                           static_cast<uint32_t>(std::min<size_t>(n - i, 12)));
              break;
            }
          }
        }
      }
    }

    // 1b. UNION [ALL|DISTINCT] [/*...*/] SELECT
    if (lower_mask.test('u') && lower_mask.test('s')) {
      size_t pos = 0;
      while ((pos = findWord(lower, "union", pos)) != std::string_view::npos) {
        bool inline_comment = false;
        size_t cur = skipSqlWsAndComments(lower, pos + 5, inline_comment);
        if (matchWordAt(lower, cur, "all")) {
          cur = skipSqlWsAndComments(lower, cur + 3, inline_comment);
        } else if (matchWordAt(lower, cur, "distinct")) {
          cur = skipSqlWsAndComments(lower, cur + 8, inline_comment);
        }
        if (matchWordAt(lower, cur, "select")) {
          pts += 55;
          saw_strong_sql = true;
          cs.addSignal(kSqliSignalUnionSelect, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>((cur + 6) - pos));
          if (inline_comment) {
            pts += 25;
            cs.addSignal(kSqliSignalCommentSyntax, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>((cur + 6) - pos));
          }
          break;
        }
        pos += 5;
      }
    }

    // 1c. Structured SELECT ... FROM ... (distinguishing real SQL from English prose)
    if (lower_mask.test('s') && lower_mask.test('f')) {
      size_t pos = 0;
      while ((pos = findWord(lower, "select", pos)) != std::string_view::npos) {
        bool inline_comment = false;
        size_t cur = skipSqlWsAndComments(lower, pos + 6, inline_comment);
        bool structured_projection = false;
        if (cur < n && lower[cur] == '*') {
          structured_projection = true;
        } else if (cur + 1 < n && lower[cur] == '@' && lower[cur + 1] == '@') {
          structured_projection = true;
        }

        // Check up to 80 bytes ahead for FROM with SQL projection syntax (single ident, comma,
        // paren, dot, or asterisk — NOT English articles "a/an/the").
        size_t from_pos = findWord(lower, "from", cur);
        if (from_pos != std::string_view::npos && from_pos - cur <= 80) {
          std::string_view proj = lower.substr(cur, from_pos - cur);
          while (!proj.empty() && isSpace(proj.back())) {
            proj.remove_suffix(1);
          }
          // Count space-separated tokens in projection; single token (e.g. "password", "*",
          // "user()") or comma-separated list is SQL, whereas "a plan" / "the best option" is
          // English prose!
          size_t words = 0;
          bool has_sql_punct = false;
          bool has_article = false;
          size_t p = 0;
          while (p < proj.size()) {
            p = skipSpaces(proj, p);
            if (p >= proj.size()) {
              break;
            }
            size_t ws = p;
            while (p < proj.size() && !isSpace(proj[p])) {
              if (proj[p] == ',' || proj[p] == '(' || proj[p] == '*' || proj[p] == '.' ||
                  proj[p] == '@') {
                has_sql_punct = true;
              }
              ++p;
            }
            std::string_view tok = proj.substr(ws, p - ws);
            if (tok == "a" || tok == "an" || tok == "the" || tok == "your" || tok == "my") {
              has_article = true;
            }
            ++words;
          }

          size_t after_from = skipSqlWsAndComments(lower, from_pos + 4, inline_comment);
          size_t tbl_start = after_from;
          std::string_view tbl = readSqlAtom(lower, after_from);
          bool from_prose_article =
              (tbl == "the" || tbl == "a" || tbl == "an" || tbl == "your" || tbl == "our" ||
               tbl == "my" || tbl == "this" || tbl == "that");

          if (!from_prose_article && !tbl.empty() &&
              (structured_projection || has_sql_punct || (words == 1 && !has_article))) {
            // Check what follows the table name: SQL clause, comment, quote, end-of-string, or
            // dot (schema.table).
            size_t tail = skipSpaces(lower, after_from);
            bool sql_tail = (tail >= n) || lower[tail] == ';' || lower[tail] == '-' ||
                            lower[tail] == '#' || lower[tail] == '/' || lower[tail] == ')' ||
                            matchWordAt(lower, tail, "where") ||
                            matchWordAt(lower, tail, "limit") ||
                            matchWordAt(lower, tail, "order") ||
                            matchWordAt(lower, tail, "group") ||
                            matchWordAt(lower, tail, "having") ||
                            matchWordAt(lower, tail, "union") ||
                            (tbl.find('.') != std::string_view::npos);
            if (sql_tail || saw_quote_breakout || saw_strong_sql) {
              pts += (structured_projection ? 35 : 25);
              saw_strong_sql = true;
              cs.addSignal(kSqliSignalClauseStructure, static_cast<uint32_t>(pos),
                           static_cast<uint32_t>(std::min<size_t>(
                               (tbl_start + tbl.size()) - pos, n - pos)));
              break;
            }
          }
        }
        pos += 6;
      }
    }

    // 1d. Boolean tautologies: (OR | AND) <atom> (= | != | <> | LIKE | < | >) <atom>
    if (lower_mask.test('=') || lower_mask.test('<') || lower_mask.test('>') ||
        lower_mask.test('k') || saw_quote_breakout) {
      auto checkBoolOp = [&](std::string_view kw) {
        size_t pos = 0;
        while ((pos = findWord(lower, kw, pos)) != std::string_view::npos) {
          bool inline_comment = false;
          size_t cur = skipSqlWsAndComments(lower, pos + kw.size(), inline_comment);
          if (cur < n && lower[cur] == '(') {
            cur = skipSqlWsAndComments(lower, cur + 1, inline_comment);
          }
          std::string_view lhs = readSqlAtom(lower, cur);
          cur = skipSqlWsAndComments(lower, cur, inline_comment);
          if (lhs.empty()) {
            pos += kw.size();
            continue;
          }

          // Check standalone "OR TRUE" after a quote breakout.
          if (kw == "or" && saw_quote_breakout && (lhs == "true" || lhs == "1")) {
            if (cur >= n || lower[cur] == '-' || lower[cur] == '#' || lower[cur] == ';' ||
                lower[cur] == ')') {
              pts += 55;
              saw_strong_sql = true;
              cs.addSignal(kSqliSignalBooleanTautology, static_cast<uint32_t>(pos),
                           static_cast<uint32_t>(cur - pos));
              return;
            }
          }

          // Check comparison operator.
          enum class Cmp { None, Eq, Neq, Lt, Gt, Like };
          Cmp cmp = Cmp::None;
          if (cur < n && lower[cur] == '=') {
            cmp = Cmp::Eq;
            ++cur;
          } else if (cur + 1 < n && ((lower[cur] == '!' && lower[cur + 1] == '=') ||
                                     (lower[cur] == '<' && lower[cur + 1] == '>'))) {
            cmp = Cmp::Neq;
            cur += 2;
          } else if (cur < n && lower[cur] == '<') {
            cmp = Cmp::Lt;
            ++cur;
          } else if (cur < n && lower[cur] == '>') {
            cmp = Cmp::Gt;
            ++cur;
          } else if (matchWordAt(lower, cur, "like")) {
            cmp = Cmp::Like;
            cur += 4;
          }

          if (cmp != Cmp::None) {
            cur = skipSqlWsAndComments(lower, cur, inline_comment);
            std::string_view rhs = readSqlAtom(lower, cur);
            if (!rhs.empty()) {
              const bool lhs_lit = isAsciiDigit(lhs[0]) || lhs[0] == '\'' || lhs[0] == '"';
              const bool rhs_lit = isAsciiDigit(rhs[0]) || rhs[0] == '\'' || rhs[0] == '"';
              const bool identical_eq = (cmp == Cmp::Eq || cmp == Cmp::Like) && (lhs == rhs) &&
                                        lhs_lit;
              const bool literal_ineq =
                  (cmp == Cmp::Neq || cmp == Cmp::Lt || cmp == Cmp::Gt) && lhs_lit && rhs_lit &&
                  lhs != rhs;
              // Also accept quoted comparison like '1'='1 (missing trailing quote before app quote)
              const bool open_quote_taut =
                  (cmp == Cmp::Eq) && lhs.size() >= 2 && lhs.front() == '\'' &&
                  rhs.size() >= 2 && rhs.front() == '\'' &&
                  lhs.substr(1, lhs.size() - (lhs.back() == '\'' ? 2 : 1)) ==
                      rhs.substr(1, rhs.size() - (rhs.back() == '\'' ? 2 : 1));

              if (identical_eq || open_quote_taut || (literal_ineq && saw_quote_breakout)) {
                pts += 55;
                if (kw == "or" && !saw_quote_breakout && pos > 0) {
                  // e.g. "1 OR 1=1" numeric injection without quotes
                  size_t b = pos;
                  while (b > 0 && isSpace(lower[b - 1])) {
                    --b;
                  }
                  if (b > 0 && (isAsciiDigit(lower[b - 1]) || lower[b - 1] == ')')) {
                    pts += 20;
                  }
                }
                saw_strong_sql = true;
                cs.addSignal(kSqliSignalBooleanTautology, static_cast<uint32_t>(pos),
                             static_cast<uint32_t>(cur - pos));
                return;
              }
            }
          }
          pos += kw.size();
        }
      };
      if (lower_mask.test('o') && lower_mask.test('r')) {
        checkBoolOp("or");
      }
      if (lower_mask.test('a') && lower_mask.test('n') && lower_mask.test('d')) {
        checkBoolOp("and");
      }
    }

    // 1e. SQL-specific / time-based / error-based functions & constructs (split by rare trigger byte)
    {
      bool found_func = false;
      if (lower_mask.test('(')) {
        static constexpr std::array<std::pair<std::string_view, int>, 10> kParenFuncs = {{
            {"sleep(", 50},
            {"pg_sleep(", 60},
            {"benchmark(", 60},
            {"extractvalue(", 60},
            {"updatexml(", 60},
            {"load_file(", 60},
            {"group_concat(", 55},
            {"concat_ws(", 50},
            {"version()", 35},
            {"database()", 35},
        }};
        for (const auto& [pat, weight] : kParenFuncs) {
          size_t pos = lower.find(pat);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
            pts += weight;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(pat.size()));
            found_func = true;
            break;
          }
        }
      }
      if (!found_func && lower_mask.test(' ')) {
        static constexpr std::array<std::pair<std::string_view, int>, 3> kSpaceFuncs = {{
            {"waitfor delay", 65},
            {"into outfile", 65},
            {"into dumpfile", 65},
        }};
        for (const auto& [pat, weight] : kSpaceFuncs) {
          size_t pos = lower.find(pat);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
            pts += weight;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(pat.size()));
            found_func = true;
            break;
          }
        }
      }
      if (!found_func && lower_mask.test('_')) {
        size_t pos = lower.find("dbms_pipe");
        if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
          pts += 60;
          saw_strong_sql = true;
          cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos), 9);
          found_func = true;
        }
      }
      if (!found_func && lower_mask.test('@')) {
        static constexpr std::array<std::pair<std::string_view, int>, 2> kAtFuncs = {{
            {"@@version", 50},
            {"@@datadir", 50},
        }};
        for (const auto& [pat, weight] : kAtFuncs) {
          size_t pos = lower.find(pat);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
            pts += weight;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(pat.size()));
            break;
          }
        }
      }
    }

    // 1f. System schema / metadata tables
    if (lower_mask.test('_') || (lower_mask.test('s') && lower_mask.test('y'))) {
      static constexpr std::array<std::string_view, 6> kMeta = {
          "information_schema", "sysobjects", "syscolumns",
          "pg_catalog",         "pg_shadow",  "sqlite_master",
      };
      for (std::string_view pat : kMeta) {
        size_t pos = lower.find(pat);
        if (pos != std::string_view::npos) {
          pts += 50;
          saw_strong_sql = true;
          cs.addSignal(kSqliSignalSchemaMeta, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(pat.size()));
          break;
        }
      }
    }

    // 1g. Stacked query: "; <DML/DDL keyword>"
    if (lower_mask.test(';')) {
      static constexpr std::array<std::string_view, 12> kStacked = {
          "select", "drop",   "delete", "insert",  "update", "alter",
          "create", "exec",   "execute","declare", "truncate","waitfor",
      };
      size_t pos = 0;
      while ((pos = lower.find(';', pos)) != std::string_view::npos) {
        bool inline_comment = false;
        size_t cur = skipSqlWsAndComments(lower, pos + 1, inline_comment);
        bool matched = false;
        for (std::string_view kw : kStacked) {
          if (matchWordAt(lower, cur, kw)) {
            pts += 55;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalStackedQuery, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>((cur + kw.size()) - pos));
            matched = true;
            break;
          }
        }
        if (matched) {
          break;
        }
        ++pos;
      }
    }

    // 1h. SQL comment syntax (-- at end or followed by ws, MySQL /*!..*/, or # with SQL context)
    {
      size_t ver_pos = (lower_mask.test('/') && lower_mask.test('*') && lower_mask.test('!'))
                           ? lower.find("/*!")
                           : std::string_view::npos;
      if (ver_pos != std::string_view::npos) {
        pts += 50;
        saw_strong_sql = true;
        cs.addSignal(kSqliSignalCommentSyntax, static_cast<uint32_t>(ver_pos), 3);
      } else if (lower_mask.test('-')) {
        size_t dash_pos = lower.find("--");
        while (dash_pos != std::string_view::npos) {
          const bool trailing_or_ws =
              (dash_pos + 2 == n) || isSpace(lower[dash_pos + 2]) || lower[dash_pos + 2] == '-';
          // Avoid matching CLI flags like "--verbose" (followed by alpha).
          if (trailing_or_ws && (saw_strong_sql || saw_quote_breakout)) {
            pts += 25;
            cs.addSignal(kSqliSignalCommentSyntax, static_cast<uint32_t>(dash_pos), 2);
            break;
          }
          dash_pos = lower.find("--", dash_pos + 2);
        }
      }
    }

    if (saw_quote_breakout && saw_strong_sql) {
      pts += 20;
    } else if (saw_quote_breakout && pts == 0) {
      // Standalone quote + SQL keyword without full tautology/clause gets low-moderate score.
      pts += 20;
    }

    if (has_evasion && pts >= 30) {
      pts += 10;
      cs.addSignal(kSqliSignalEvasion, 0, 0);
    }

    cs.score = clampScore(pts);
  }

  // ==========================================================================
  // 2. XSS Scorer
  // ==========================================================================
  static void scoreXss(std::string_view /*text*/, std::string_view lower,
                       const Syntax::detail::FastByteMask& lower_mask, uint32_t canon_flags, CategoryScore& cs) {
    int pts = 0;
    const size_t n = lower.size();
    bool has_tag_or_attr = false;
    bool has_event_or_uri = false;

    // 2a. HTML tags (<tagname followed by ws, '/', or '>')
    if (lower_mask.test('<')) {
      static constexpr std::array<std::string_view, 5> kExecTags = {
          "script", "iframe", "object", "embed", "applet",
      };
      static constexpr std::array<std::string_view, 14> kHtmlTags = {
          "img",   "svg",    "body",  "details", "marquee", "video", "audio",
          "math",  "input",  "form",  "style",   "link",    "meta",  "base",
      };

      for (size_t i = 0; i + 2 < n; ++i) {
        if (lower[i] != '<') {
          continue;
        }
        size_t j = i + 1;
        if (j < n && lower[j] == '/') {
          ++j;
        }
        if (j >= n || !isAsciiAlpha(lower[j])) {
          continue;
        }
        size_t name_start = j;
        while (j < n && (isAsciiAlpha(lower[j]) || isAsciiDigit(lower[j]))) {
          ++j;
        }
        if (j < n && !isSpace(lower[j]) && lower[j] != '/' && lower[j] != '>') {
          continue;
        }
        std::string_view tag = lower.substr(name_start, j - name_start);
        bool matched_exec = false;
        for (std::string_view t : kExecTags) {
          if (tag == t) {
            if ((cs.signals_mask & kXssSignalExecutableTag) == 0) {
              pts += 60;
              has_tag_or_attr = true;
              cs.addSignal(kXssSignalExecutableTag, static_cast<uint32_t>(i),
                           static_cast<uint32_t>(j - i));
            }
            matched_exec = true;
            break;
          }
        }
        if (!matched_exec) {
          for (std::string_view t : kHtmlTags) {
            if (tag == t) {
              if ((cs.signals_mask & kXssSignalHtmlTag) == 0) {
                pts += 35;
                has_tag_or_attr = true;
                cs.addSignal(kXssSignalHtmlTag, static_cast<uint32_t>(i),
                             static_cast<uint32_t>(j - i));
              }
              break;
            }
          }
        }
      }
    }

    // 2b. Inline HTML event handlers: on<event> =
    if (lower_mask.test('=') && lower_mask.test('o') && lower_mask.test('n')) {
      static constexpr std::array<std::string_view, 22> kEvents = {
          "onerror",      "onload",         "onclick",          "onmouseover",
          "onfocus",      "onblur",         "ontoggle",         "onanimationstart",
          "onpointerover","onmouseenter",   "onauxclick",       "onbeforetoggle",
          "onsubmit",     "onchange",       "oninput",          "onkeydown",
          "onkeyup",      "onpageshow",     "onhashchange",     "onstart",
          "onfinish",     "onreadystatechange",
      };
      for (std::string_view ev : kEvents) {
        size_t pos = 0;
        while ((pos = lower.find(ev, pos)) != std::string_view::npos) {
          const bool boundary_before = (pos == 0 || !isIdentChar(lower[pos - 1]));
          size_t after = skipSpaces(lower, pos + ev.size());
          if (boundary_before && after < n && lower[after] == '=') {
            pts += 45;
            has_event_or_uri = true;
            cs.addSignal(kXssSignalEventHandler, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>((after + 1) - pos));
            break;
          }
          pos += ev.size();
        }
        if ((cs.signals_mask & kXssSignalEventHandler) != 0) {
          break;
        }
      }
    }

    // 2c. Dangerous URI schemes (stripping control/tab/newline obfuscation inside scheme)
    if (lower_mask.test(':')) {
      constexpr uint64_t kCtrlOrSpaceMask = 0x00000001FFFFFFFFULL; // bytes 0x00..0x20
      char compact_stack[512];
      std::string compact_heap;
      std::string_view compact_sv;
      if ((lower_mask.bits[0] & kCtrlOrSpaceMask) == 0) {
        compact_sv = lower;
      } else if (n <= sizeof(compact_stack)) {
        size_t out_len = 0;
        for (size_t i = 0; i < n; ++i) {
          if (static_cast<unsigned char>(lower[i]) > 0x20) {
            compact_stack[out_len++] = lower[i];
          }
        }
        compact_sv = std::string_view(compact_stack, out_len);
      } else {
        compact_heap.reserve(n);
        for (size_t i = 0; i < n; ++i) {
          if (static_cast<unsigned char>(lower[i]) > 0x20) {
            compact_heap.push_back(lower[i]);
          }
        }
        compact_sv = compact_heap;
      }
      static constexpr std::array<std::string_view, 6> kSchemes = {
          "javascript:", "vbscript:",        "livescript:",
          "data:text/html", "data:application/xhtml", "data:image/svg+xml",
      };
      for (std::string_view sch : kSchemes) {
        size_t pos = compact_sv.find(sch);
        if (pos != std::string_view::npos) {
          pts += 55;
          has_event_or_uri = true;
          cs.addSignal(kXssSignalDangerousUri, static_cast<uint32_t>(std::min(pos, n)),
                       static_cast<uint32_t>(sch.size()));
          break;
        }
      }
    }

    // 2d. JS execution sinks & DOM exfiltration targets (split by rare trigger byte)
    {
      int sink_hits = 0;
      auto checkSinks = [&](const auto& arr) {
        for (std::string_view sk : arr) {
          size_t pos = lower.find(sk);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
            ++sink_hits;
            cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(sk.size()));
            if (sink_hits >= 2) {
              return;
            }
          }
        }
      };
      if (lower_mask.test('(')) {
        static constexpr std::array<std::string_view, 10> kParenSinks = {
            "alert(",       "confirm(",      "prompt(",      "eval(",
            "settimeout(",  "setinterval(",  "fromcharcode(","atob(",
            "function(",    "constructor(",
        };
        checkSinks(kParenSinks);
      }
      if (sink_hits < 2 && lower_mask.test('`')) {
        static constexpr std::array<std::string_view, 2> kTickSinks = {"alert`", "eval`"};
        checkSinks(kTickSinks);
      }
      if (sink_hits < 2 && lower_mask.test('.')) {
        static constexpr std::array<std::string_view, 5> kDotSinks = {
            "document.cookie", "document.domain", "document.write", "document.location",
            "window.location",
        };
        checkSinks(kDotSinks);
      }
      if (sink_hits < 2 && lower_mask.test('i') && lower_mask.test('h') && lower_mask.test('m') &&
          lower_mask.test('l')) {
        size_t pos = lower.find("innerhtml");
        if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
          ++sink_hits;
          cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(pos), 9);
        }
      }
      if (sink_hits > 0) {
        // Keep a single JS sink mention in benign prose/code <= 20; escalate when paired with
        // HTML tag/event/URI or multiple sinks.
        if (has_tag_or_attr || has_event_or_uri) {
          pts += 25 + (sink_hits >= 2 ? 15 : 0);
        } else {
          pts += (sink_hits >= 2 ? 35 : 20);
        }
      }
    }

    // 2e. Attribute breakout sequences: "><", "'><", "\" on...=", "' on...="
    if (lower_mask.test('<') && lower_mask.test('>') &&
        (lower_mask.test('"') || lower_mask.test('\''))) {
      size_t pos = lower.find("\"><");
      if (pos == std::string_view::npos) {
        pos = lower.find("'><");
      }
      if (pos != std::string_view::npos) {
        pts += 35;
        cs.addSignal(kXssSignalAttrBreakout, static_cast<uint32_t>(pos), 3);
      }
    }

    // 2f. Legacy CSS expression / binding
    if (lower_mask.test('(') && lower_mask.test('x')) {
      size_t pos = lower.find("expression(");
      if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(lower[pos - 1]))) {
        pts += 40;
        cs.addSignal(kXssSignalCssExpression, static_cast<uint32_t>(pos), 11);
      }
    }

    const bool xss_evasion =
        (canon_flags & (kCanonicalizeFlagMultiLayer | kCanonicalizeFlagHtmlEntityDecoded |
                        kCanonicalizeFlagUnicodeUrlDecoded | kCanonicalizeFlagNullStripped)) != 0;
    if (xss_evasion && pts >= 35) {
      pts += 10;
      cs.addSignal(kXssSignalEvasion, 0, 0);
    }

    cs.score = clampScore(pts);
  }

  // ==========================================================================
  // 3. OS Command Injection Scorer
  // ==========================================================================
  static bool isShellCommandWord(std::string_view w) noexcept {
    static constexpr std::array<std::string_view, 54> kCmds = {
        "sh",         "bash",      "zsh",       "dash",      "ksh",        "cmd",
        "cmd.exe",    "powershell","pwsh",      "cat",       "head",       "tail",
        "less",       "more",      "tac",       "nl",        "id",         "whoami",
        "uname",      "hostname",  "env",       "printenv",  "pwd",        "ls",
        "dir",        "find",      "grep",      "awk",       "sed",        "cut",
        "xargs",      "curl",      "wget",      "nc",        "ncat",       "netcat",
        "socat",      "telnet",    "ssh",       "scp",       "python",     "python3",
        "perl",       "ruby",      "php",       "node",      "chmod",      "chown",
        "rm",         "dd",        "tar",       "base64",    "ping",       "nslookup",
    };
    for (std::string_view c : kCmds) {
      if (w == c) {
        return true;
      }
    }
    return false;
  }

  static void scoreCmd(std::string_view /*text*/, std::string_view lower,
                       const Syntax::detail::FastByteMask& lower_mask, bool has_evasion, CategoryScore& cs) {
    int pts = 0;
    const size_t n = lower.size();

    // 3a. Shell chaining operator (; | && || \n) followed by a known command token
    if (lower_mask.test(';') || lower_mask.test('|') || lower_mask.test('&') ||
        lower_mask.test('\n') || lower_mask.test('\r')) {
      int chain_hits = 0;
      for (size_t i = 0; i < n; ++i) {
        char c = lower[i];
        size_t sep_len = 0;
        if (c == ';' || c == '\n' || c == '\r') {
          sep_len = 1;
        } else if (c == '|') {
          sep_len = (i + 1 < n && lower[i + 1] == '|') ? 2 : 1;
        } else if (c == '&' && i + 1 < n && lower[i + 1] == '&') {
          sep_len = 2;
        } else {
          continue;
        }

        size_t cur = i + sep_len;
        while (cur < n && (lower[cur] == ' ' || lower[cur] == '\t')) {
          ++cur;
        }
        // Support absolute binary path like "; /bin/sh" or "| /usr/bin/nc"
        size_t tok_start = cur;
        while (cur < n &&
               (isIdentChar(lower[cur]) || lower[cur] == '.' || lower[cur] == '/' ||
                lower[cur] == '-')) {
          ++cur;
        }
        if (cur > tok_start) {
          std::string_view full_tok = lower.substr(tok_start, cur - tok_start);
          std::string_view base = full_tok;
          auto slash = base.rfind('/');
          if (slash != std::string_view::npos) {
            base = base.substr(slash + 1);
          }
          if (isShellCommandWord(base)) {
            ++chain_hits;
            if (chain_hits == 1) {
              pts += 55;
              cs.addSignal(kCmdSignalChainedCommand, static_cast<uint32_t>(i),
                           static_cast<uint32_t>(cur - i));
            } else if (chain_hits == 2) {
              pts += 20;
              cs.addSignal(kCmdSignalMultiChain, static_cast<uint32_t>(i),
                           static_cast<uint32_t>(cur - i));
            }
          }
        }
        i += (sep_len > 0 ? sep_len - 1 : 0);
      }
    }

    // 3b. Subshell substitution: $(cmd...) or `cmd...`
    if (lower_mask.test('$') && lower_mask.test('(')) {
      size_t pos = 0;
      while ((pos = lower.find("$(", pos)) != std::string_view::npos) {
        size_t close = lower.find(')', pos + 2);
        if (close != std::string_view::npos && close > pos + 2) {
          size_t cur = skipSpaces(lower, pos + 2);
          size_t end_tok = cur;
          while (end_tok < close &&
                 (isIdentChar(lower[end_tok]) || lower[end_tok] == '.' ||
                  lower[end_tok] == '/')) {
            ++end_tok;
          }
          std::string_view tok = lower.substr(cur, end_tok - cur);
          auto slash = tok.rfind('/');
          if (slash != std::string_view::npos) {
            tok = tok.substr(slash + 1);
          }
          if (isShellCommandWord(tok)) {
            pts += 75;
            cs.addSignal(kCmdSignalSubshell, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>((close + 1) - pos));
            break;
          }
        }
        pos += 2;
      }
    }
    if ((cs.signals_mask & kCmdSignalSubshell) == 0 && lower_mask.test('`')) {
      size_t b1 = lower.find('`');
      if (b1 != std::string_view::npos) {
        size_t b2 = lower.find('`', b1 + 1);
        if (b2 != std::string_view::npos && b2 > b1 + 1) {
          size_t cur = skipSpaces(lower, b1 + 1);
          size_t end_tok = cur;
          while (end_tok < b2 &&
                 (isIdentChar(lower[end_tok]) || lower[end_tok] == '.' ||
                  lower[end_tok] == '/')) {
            ++end_tok;
          }
          std::string_view tok = lower.substr(cur, end_tok - cur);
          auto slash = tok.rfind('/');
          if (slash != std::string_view::npos) {
            tok = tok.substr(slash + 1);
          }
          if (isShellCommandWord(tok)) {
            pts += 75;
            cs.addSignal(kCmdSignalSubshell, static_cast<uint32_t>(b1),
                         static_cast<uint32_t>((b2 + 1) - b1));
          }
        }
      }
    }

    // 3c. Sensitive system paths / binaries
    if (lower_mask.test('/') || lower_mask.test('\\') || lower_mask.test('.')) {
      static constexpr std::array<std::string_view, 11> kSysPaths = {
          "/etc/passwd", "/etc/shadow",  "/etc/hosts",    "/proc/self/",
          "/bin/sh",     "/bin/bash",    "/dev/tcp/",     "/dev/udp/",
          "cmd.exe",     "powershell.exe","system32\\cmd",
      };
      for (std::string_view p : kSysPaths) {
        size_t pos = lower.find(p);
        if (pos != std::string_view::npos) {
          pts += 35;
          cs.addSignal(kCmdSignalSensitivePath, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(p.size()));
          break;
        }
      }
    }

    // 3d. Shell redirections & $IFS obfuscation
    if (lower_mask.test('$') || lower_mask.test('>') || lower_mask.test('<')) {
      static constexpr std::array<std::string_view, 6> kRedir = {
          "${ifs}", "$ifs", "2>&1", ">/dev/null", ">&", "<<<",
      };
      for (std::string_view r : kRedir) {
        size_t pos = lower.find(r);
        if (pos != std::string_view::npos) {
          pts += 30;
          cs.addSignal(kCmdSignalRedirectionOrIfs, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(r.size()));
          break;
        }
      }
    }

    // 3e. Reverse shell / download-and-execute signatures
    if (lower_mask.test('-') || (lower_mask.test('k') && lower_mask.test('f'))) {
      static constexpr std::array<std::string_view, 8> kRev = {
          "bash -i",      "sh -i",        "nc -e",       "ncat -e",
          "mkfifo",       "powershell -e","invoke-expression", "base64 -d",
      };
      for (std::string_view r : kRev) {
        size_t pos = lower.find(r);
        if (pos != std::string_view::npos) {
          pts += 50;
          cs.addSignal(kCmdSignalReverseShellOrExec, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(r.size()));
          break;
        }
      }
    }

    if (has_evasion && pts >= 30) {
      pts += 10;
      cs.addSignal(kCmdSignalEvasion, 0, 0);
    }

    cs.score = clampScore(pts);
  }

  // ==========================================================================
  // 4. Path Traversal / LFI Scorer
  // ==========================================================================
  static void scorePath(std::string_view raw_slice, std::string_view lower,
                        const Syntax::detail::FastByteMask& lower_mask, uint32_t canon_flags, CategoryScore& cs) {
    int pts = 0;
    const size_t n = lower.size();
    const bool has_slash_or_bs = lower_mask.test('/') || lower_mask.test('\\');

    // 4a. Count "../" and "..\" traversal segments in canonicalized text.
    int trav_count = 0;
    size_t first_trav_pos = std::string_view::npos;
    if (lower_mask.test('.') && has_slash_or_bs) {
      for (size_t i = 0; i + 2 < n; ++i) {
        if (lower[i] == '.' && lower[i + 1] == '.' &&
            (lower[i + 2] == '/' || lower[i + 2] == '\\')) {
          if (first_trav_pos == std::string_view::npos) {
            first_trav_pos = i;
          }
          ++trav_count;
          i += 2;
        }
      }
      // Also catch trailing "/.." or "\.." at end of path.
      if (n >= 3 && lower[n - 2] == '.' && lower[n - 1] == '.' &&
          (lower[n - 3] == '/' || lower[n - 3] == '\\')) {
        if (first_trav_pos == std::string_view::npos) {
          first_trav_pos = n - 3;
        }
        ++trav_count;
      }
    }

    if (trav_count == 1) {
      pts += 35;
      cs.addSignal(kPathSignalTraversal, static_cast<uint32_t>(first_trav_pos), 3);
    } else if (trav_count >= 2) {
      pts += 60;
      cs.addSignal(kPathSignalTraversal | kPathSignalDeepTraversal,
                   static_cast<uint32_t>(first_trav_pos), 3);
    }

    // 4b. Obfuscated traversal (doubled strip "....//" or overlong UTF-8 "%c0%af" / encoded "../")
    {
      bool obf = false;
      size_t obf_pos = std::string_view::npos;
      if (lower_mask.test('.') && has_slash_or_bs) {
        obf_pos = lower.find("....//");
        if (obf_pos == std::string_view::npos) {
          obf_pos = lower.find("....\\\\");
        }
      }
      if (obf_pos != std::string_view::npos) {
        pts += 50;
        obf = true;
        cs.addSignal(kPathSignalObfuscatedTraversal, static_cast<uint32_t>(obf_pos), 6);
      } else if (raw_slice.find('%') != std::string_view::npos) {
        // Check overlong UTF-8 slash/dot in raw input without heap allocation.
        static constexpr std::array<std::string_view, 3> kOverlong = {
            "%c0%af", "%c1%9c", "%c0%ae",
        };
        size_t pos = 0;
        while ((pos = raw_slice.find('%', pos)) != std::string_view::npos) {
          if (pos + 6 <= raw_slice.size()) {
            const std::string_view seg = raw_slice.substr(pos, 6);
            for (std::string_view ov : kOverlong) {
              if (Syntax::detail::iequals(seg, ov)) {
                pts += 55;
                obf = true;
                cs.addSignal(kPathSignalObfuscatedTraversal, static_cast<uint32_t>(pos), 6);
                break;
              }
            }
            if (obf) break;
          }
          ++pos;
        }
      }

      // Encoded traversal: canonicalizer decoded URL/unicode and revealed "../" or "..\"
      if (!obf && trav_count > 0 &&
          (canon_flags & (kCanonicalizeFlagUrlDecoded | kCanonicalizeFlagUnicodeUrlDecoded |
                          kCanonicalizeFlagBackslashDecoded)) != 0) {
        pts += 15;
        cs.addSignal(kPathSignalObfuscatedTraversal, static_cast<uint32_t>(first_trav_pos), 3);
      }
    }

    // 4c. Sensitive LFI target files (normalize '\' -> '/' only when '\' is present; split by char)
    if (has_slash_or_bs || lower_mask.test('.') || lower_mask.test('_')) {
      std::string norm_heap;
      std::string_view norm_sv = lower;
      if (lower_mask.test('\\')) {
        norm_heap.assign(lower);
        std::replace(norm_heap.begin(), norm_heap.end(), '\\', '/');
        norm_sv = norm_heap;
      }
      bool matched_target = false;
      if (has_slash_or_bs) {
        static constexpr std::array<std::string_view, 13> kSlashTargets = {
            "etc/passwd",       "etc/shadow",        "etc/hosts",
            "proc/self/environ","proc/self/cmdline", "proc/version",
            "windows/win.ini",  "winnt/win.ini",     "system32/drivers/etc/hosts",
            ".git/config",      ".ssh/id_rsa",       "aws/credentials",
            "/.env",
        };
        for (std::string_view t : kSlashTargets) {
          size_t pos = norm_sv.find(t);
          if (pos != std::string_view::npos) {
            pts += 45;
            cs.addSignal(kPathSignalSensitiveTarget, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(t.size()));
            matched_target = true;
            break;
          }
        }
      }
      if (!matched_target && lower_mask.test('.')) {
        static constexpr std::array<std::string_view, 4> kDotTargets = {
            "boot.ini", "web.config", ".htaccess", ".htpasswd",
        };
        for (std::string_view t : kDotTargets) {
          size_t pos = norm_sv.find(t);
          if (pos != std::string_view::npos) {
            pts += 45;
            cs.addSignal(kPathSignalSensitiveTarget, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(t.size()));
            matched_target = true;
            break;
          }
        }
      }
      if (!matched_target && lower_mask.test('_')) {
        size_t pos = norm_sv.find("authorized_keys");
        if (pos != std::string_view::npos) {
          pts += 45;
          cs.addSignal(kPathSignalSensitiveTarget, static_cast<uint32_t>(pos), 15);
        }
      }
    }

    // 4d. LFI / SSRF stream & wrapper schemes
    if (lower_mask.test(':') && lower_mask.test('/')) {
      static constexpr std::array<std::string_view, 8> kWrappers = {
          "php://filter", "php://input", "php://stdin", "expect://",
          "file:///",     "phar://",     "zip://",      "gopher://",
      };
      for (std::string_view w : kWrappers) {
        size_t pos = lower.find(w);
        if (pos != std::string_view::npos) {
          pts += 75;
          cs.addSignal(kPathSignalWrapperScheme, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(w.size()));
          break;
        }
      }
    }

    // 4e. NUL byte poison alongside traversal or target path
    if ((canon_flags & kCanonicalizeFlagNullStripped) != 0 && pts >= 35) {
      pts += 20;
      cs.addSignal(kPathSignalNullByte, 0, 0);
    }

    cs.score = clampScore(pts);
  }
};

} // namespace Common
} // namespace Wge
