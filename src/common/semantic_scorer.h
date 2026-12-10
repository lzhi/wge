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
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#if defined(__SSE2__) && !defined(WGE_FORCE_SWAR_FOR_TEST)
#include <emmintrin.h>
#endif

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
        toLowerAsciiSpan(text.data(), lower_stack, text.size());
        lower_sv = std::string_view(lower_stack, text.size());
      } else {
        lower_heap.resize(text.size());
        toLowerAsciiSpan(text.data(), lower_heap.data(), text.size());
        lower_sv = lower_heap;
      }

      const Syntax::detail::FastByteMask lower_mask = text_mask.foldAsciiUpperToLower();
      const bool has_evasion =
          (out.canonicalize_flags &
           (kCanonicalizeFlagMultiLayer | kCanonicalizeFlagUnicodeUrlDecoded |
            kCanonicalizeFlagNullStripped | kCanonicalizeFlagDepthLimitHit |
            kCanonicalizeFlagOverlongUtf8)) != 0;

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
        scorePath(raw_slice, lower_sv, lower_mask, out.canonicalize_layers, out.canonicalize_flags,
                  out.path_traversal);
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

  struct AsciiMask2 {
    uint64_t w0{0};
    uint64_t w1{0};

    [[nodiscard]] constexpr bool subsetOf(const Syntax::detail::FastByteMask& m) const noexcept {
      return ((m.bits[0] & w0) == w0) && ((m.bits[1] & w1) == w1);
    }
  };

  static consteval AsciiMask2 makeMask(std::string_view s) noexcept {
    AsciiMask2 out{};
    for (char c : s) {
      const uint8_t u = static_cast<uint8_t>(c);
      if (u < 64) {
        out.w0 |= (1ULL << u);
      } else if (u < 128) {
        out.w1 |= (1ULL << (u - 64));
      }
    }
    return out;
  }

  static inline void toLowerAsciiSpan(const char* src, char* dst, size_t n) noexcept {
    size_t i = 0;
#if defined(__SSE2__) && !defined(WGE_FORCE_SWAR_FOR_TEST)
    const __m128i v_lo = _mm_set1_epi8('A' - 1);
    const __m128i v_hi = _mm_set1_epi8('Z' + 1);
    const __m128i v_diff = _mm_set1_epi8(0x20);
    for (; i + 16 <= n; i += 16) {
      const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(src + i));
      const __m128i is_upper = _mm_and_si128(_mm_cmpgt_epi8(v, v_lo), _mm_cmplt_epi8(v, v_hi));
      const __m128i lowered = _mm_or_si128(v, _mm_and_si128(is_upper, v_diff));
      _mm_storeu_si128(reinterpret_cast<__m128i*>(dst + i), lowered);
    }
#endif
    for (; i < n; ++i) {
      dst[i] = toLowerAscii(src[i]);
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

  struct SqlCommentCache {
    size_t close_search_from{0};
    size_t close_found_pos{0};
    bool has_close{false};
    size_t chain_start{0};
    size_t chain_end{0};
  };

  // Skip whitespace and SQL inline comments /* ... */ in amortized O(1) across monotonic scans.
  static size_t skipSqlWsAndComments(std::string_view s, size_t pos, bool& saw_inline_comment,
                                     SqlCommentCache* cache) noexcept {
    const size_t start_pos = pos;
    size_t comments_skipped = 0;
    while (pos < s.size()) {
      if (isSpace(s[pos])) {
        ++pos;
        continue;
      }
      if (pos + 1 < s.size() && s[pos] == '/' && s[pos + 1] == '*') {
        const size_t body = pos + 2;
        size_t end = std::string_view::npos;
        if (cache && cache->has_close && body >= cache->close_search_from &&
            (cache->close_found_pos == std::string_view::npos || body <= cache->close_found_pos)) {
          end = cache->close_found_pos;
        } else {
          end = s.find("*/", body);
          if (cache && comments_skipped == 0) {
            cache->close_search_from = body;
            cache->close_found_pos = end;
            cache->has_close = true;
          }
        }
        if (end == std::string_view::npos) {
          if (cache && comments_skipped >= 1 && s.size() > cache->chain_end) {
            cache->chain_start = start_pos;
            cache->chain_end = s.size();
          }
          return s.size();
        }
        saw_inline_comment = true;
        ++comments_skipped;
        pos = end + 2;
        if (cache && cache->chain_end > cache->chain_start && pos >= cache->chain_start &&
            pos < cache->chain_end) {
          return cache->chain_end;
        }
        continue;
      }
      break;
    }
    if (cache && comments_skipped >= 2 && pos > cache->chain_end) {
      cache->chain_start = start_pos;
      cache->chain_end = pos;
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
                        const Syntax::detail::FastByteMask& lower_mask, bool has_evasion,
                        CategoryScore& cs) {
    int pts = 0;
    const char* const data = lower.data();
    const size_t n = lower.size();
    bool saw_quote_breakout = false;
    bool saw_strong_sql = false;

    // 1a. Detect quote breakout (' or ") NOT inside an English contraction (alpha'alpha).
    const bool has_sq = lower_mask.test('\'');
    const bool has_dq = lower_mask.test('"');
    if (has_sq || has_dq) {
      auto findNextQuote = [&](size_t from) noexcept -> size_t {
        if (has_sq && !has_dq) {
          const void* p = std::memchr(data + from, '\'', n - from);
          return p ? static_cast<size_t>(static_cast<const char*>(p) - data) : n;
        }
        if (has_dq && !has_sq) {
          const void* p = std::memchr(data + from, '"', n - from);
          return p ? static_cast<size_t>(static_cast<const char*>(p) - data) : n;
        }
        for (size_t k = from; k < n; ++k) {
          if (data[k] == '\'' || data[k] == '"') {
            return k;
          }
        }
        return n;
      };
      for (size_t i = findNextQuote(0); i < n; i = findNextQuote(i + 1)) {
        const bool alpha_before = (i > 0 && isAsciiAlpha(data[i - 1]));
        const bool alpha_after = (i + 1 < n && isAsciiAlpha(data[i + 1]));
        if (data[i] == '\'' && alpha_before && alpha_after) {
          continue; // English contraction like don't / O'Brien
        }
        size_t next = i + 1;
        while (next < n && (data[next] == ')' || isSpace(data[next]))) {
          ++next;
        }
        if (next < n) {
          const char nc = data[next];
          bool follows_sql_op =
              nc == ';' || nc == '#' ||
              (next + 1 < n && nc == '-' && data[next + 1] == '-') ||
              (next + 1 < n && nc == '/' && data[next + 1] == '*') ||
              (next + 1 < n && nc == '|' && data[next + 1] == '|');
          if (!follows_sql_op) {
            switch (nc) {
            case 'o':
              follows_sql_op = matchWordAt(lower, next, "or") || matchWordAt(lower, next, "order");
              break;
            case 'a':
              follows_sql_op = matchWordAt(lower, next, "and");
              break;
            case 'u':
              follows_sql_op = matchWordAt(lower, next, "union");
              break;
            case 's':
              follows_sql_op = matchWordAt(lower, next, "select");
              break;
            case 'h':
              follows_sql_op = matchWordAt(lower, next, "having");
              break;
            case 'g':
              follows_sql_op = matchWordAt(lower, next, "group");
              break;
            case 'w':
              follows_sql_op = matchWordAt(lower, next, "waitfor");
              break;
            case 'i':
              follows_sql_op = matchWordAt(lower, next, "into");
              break;
            default:
              break;
            }
          }
          if (follows_sql_op) {
            saw_quote_breakout = true;
            cs.addSignal(kSqliSignalQuoteBreakout, static_cast<uint32_t>(i),
                         static_cast<uint32_t>(std::min<size_t>(n - i, 12)));
            break;
          }
        }
      }
    }

    // 1b. UNION [ALL|DISTINCT] [/*...*/] SELECT
    static constexpr AsciiMask2 kUnionSelectMask = makeMask("unionselect");
    if (kUnionSelectMask.subsetOf(lower_mask)) {
      SqlCommentCache cmt_cache;
      SqlCommentCache mod_cmt_cache;
      size_t pos = 0;
      while ((pos = findWord(lower, "union", pos)) != std::string_view::npos) {
        bool inline_comment = false;
        size_t cur = skipSqlWsAndComments(lower, pos + 5, inline_comment, &cmt_cache);
        if (matchWordAt(lower, cur, "all")) {
          cur = skipSqlWsAndComments(lower, cur + 3, inline_comment, &mod_cmt_cache);
        } else if (matchWordAt(lower, cur, "distinct")) {
          cur = skipSqlWsAndComments(lower, cur + 8, inline_comment, &mod_cmt_cache);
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
    static constexpr AsciiMask2 kSelectFromMask = makeMask("selectfrom");
    if (kSelectFromMask.subsetOf(lower_mask)) {
      SqlCommentCache cmt_cache;
      SqlCommentCache from_cmt_cache;
      size_t pos = 0;
      while ((pos = findWord(lower, "select", pos)) != std::string_view::npos) {
        bool inline_comment = false;
        size_t cur = skipSqlWsAndComments(lower, pos + 6, inline_comment, &cmt_cache);
        bool structured_projection = false;
        if (cur < n && data[cur] == '*') {
          structured_projection = true;
        } else if (cur + 1 < n && data[cur] == '@' && data[cur + 1] == '@') {
          structured_projection = true;
        }

        // Check up to 80 bytes ahead for FROM with SQL projection syntax (single ident, comma,
        // paren, dot, or asterisk — NOT English articles "a/an/the").
        // Bound the search slice to cur + 85 (80 + 4 for "from" + 1 boundary byte) to stay O(1).
        const size_t from_search_end = (n - cur > 85) ? (cur + 85) : n;
        size_t from_pos = findWord(lower.substr(0, from_search_end), "from", cur);
        if (from_pos != std::string_view::npos && from_pos - cur <= 80) {
          std::string_view proj = lower.substr(cur, from_pos - cur);
          while (!proj.empty() && isSpace(proj.back())) {
            proj.remove_suffix(1);
          }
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

          size_t after_from =
              skipSqlWsAndComments(lower, from_pos + 4, inline_comment, &from_cmt_cache);
          size_t tbl_start = after_from;
          std::string_view tbl = readSqlAtom(lower, after_from);
          bool from_prose_article =
              (tbl == "the" || tbl == "a" || tbl == "an" || tbl == "your" || tbl == "our" ||
               tbl == "my" || tbl == "this" || tbl == "that");

          if (!from_prose_article && !tbl.empty() &&
              (structured_projection || has_sql_punct || (words == 1 && !has_article))) {
            size_t tail = skipSpaces(lower, after_from);
            bool sql_tail = (tail >= n) || data[tail] == ';' || data[tail] == '-' ||
                            data[tail] == '#' || data[tail] == '/' || data[tail] == ')' ||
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
    static constexpr AsciiMask2 kLikeMask = makeMask("like");
    static constexpr AsciiMask2 kOrMask = makeMask("or");
    static constexpr AsciiMask2 kAndMask = makeMask("and");
    if (lower_mask.test('=') || lower_mask.test('<') || lower_mask.test('>') ||
        kLikeMask.subsetOf(lower_mask) || saw_quote_breakout) {
      auto checkBoolOp = [&](std::string_view kw) {
        SqlCommentCache cmt_cache;
        SqlCommentCache paren_cmt_cache;
        SqlCommentCache lhs_cmt_cache;
        SqlCommentCache cmp_cmt_cache;
        size_t pos = 0;
        while ((pos = findWord(lower, kw, pos)) != std::string_view::npos) {
          bool inline_comment = false;
          size_t cur = skipSqlWsAndComments(lower, pos + kw.size(), inline_comment, &cmt_cache);
          if (cur < n && data[cur] == '(') {
            cur = skipSqlWsAndComments(lower, cur + 1, inline_comment, &paren_cmt_cache);
          }
          std::string_view lhs = readSqlAtom(lower, cur);
          cur = skipSqlWsAndComments(lower, cur, inline_comment, &lhs_cmt_cache);
          if (lhs.empty()) {
            pos += kw.size();
            continue;
          }

          // Check standalone "OR TRUE" after a quote breakout.
          if (kw == "or" && saw_quote_breakout && (lhs == "true" || lhs == "1")) {
            if (cur >= n || data[cur] == '-' || data[cur] == '#' || data[cur] == ';' ||
                data[cur] == ')') {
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
          if (cur < n && data[cur] == '=') {
            cmp = Cmp::Eq;
            ++cur;
          } else if (cur + 1 < n && ((data[cur] == '!' && data[cur + 1] == '=') ||
                                     (data[cur] == '<' && data[cur + 1] == '>'))) {
            cmp = Cmp::Neq;
            cur += 2;
          } else if (cur < n && data[cur] == '<') {
            cmp = Cmp::Lt;
            ++cur;
          } else if (cur < n && data[cur] == '>') {
            cmp = Cmp::Gt;
            ++cur;
          } else if (matchWordAt(lower, cur, "like")) {
            cmp = Cmp::Like;
            cur += 4;
          }

          if (cmp != Cmp::None) {
            cur = skipSqlWsAndComments(lower, cur, inline_comment, &cmp_cmt_cache);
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
                  while (b > 0 && isSpace(data[b - 1])) {
                    --b;
                  }
                  if (b > 0 && (isAsciiDigit(data[b - 1]) || data[b - 1] == ')')) {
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
      if (kOrMask.subsetOf(lower_mask)) {
        checkBoolOp("or");
      }
      if (kAndMask.subsetOf(lower_mask)) {
        checkBoolOp("and");
      }
    }

    // 1e. SQL-specific / time-based / error-based functions & constructs
    {
      bool found_func = false;
      if (lower_mask.test('(')) {
        // Single-pass memchr('(') scan instead of 10 separate substring scans; preserves priority.
        int best_idx = 100;
        int best_weight = 0;
        size_t best_pos = 0;
        size_t best_len = 0;
        size_t p = 0;
        while (p < n) {
          const void* hit = std::memchr(data + p, '(', n - p);
          if (!hit) break;
          const size_t paren = static_cast<size_t>(static_cast<const char*>(hit) - data);
          size_t start = paren;
          const size_t min_start = (paren > 12) ? (paren - 12) : 0;
          while (start > min_start && isIdentChar(data[start - 1])) {
            --start;
          }
          if (start == 0 || !isIdentChar(data[start - 1])) {
            const std::string_view fn = lower.substr(start, paren - start);
            int idx = 100;
            int w = 0;
            size_t mlen = 0;
            switch (fn.size()) {
            case 5:
              if (fn == "sleep") { idx = 0; w = 50; mlen = 6; }
              break;
            case 7:
              if (fn == "version" && paren + 1 < n && data[paren + 1] == ')') {
                idx = 8; w = 35; mlen = 9;
              }
              break;
            case 8:
              if (fn == "pg_sleep") { idx = 1; w = 60; mlen = 9; }
              else if (fn == "database" && paren + 1 < n && data[paren + 1] == ')') {
                idx = 9; w = 35; mlen = 10;
              }
              break;
            case 9:
              if (fn == "benchmark") { idx = 2; w = 60; mlen = 10; }
              else if (fn == "updatexml") { idx = 4; w = 60; mlen = 10; }
              else if (fn == "load_file") { idx = 5; w = 60; mlen = 10; }
              else if (fn == "concat_ws") { idx = 7; w = 50; mlen = 10; }
              break;
            case 12:
              if (fn == "extractvalue") { idx = 3; w = 60; mlen = 13; }
              else if (fn == "group_concat") { idx = 6; w = 55; mlen = 13; }
              break;
            default:
              break;
            }
            if (idx < best_idx) {
              best_idx = idx;
              best_weight = w;
              best_pos = start;
              best_len = mlen;
              if (best_idx == 0) break;
            }
          }
          p = paren + 1;
        }
        if (best_idx < 100) {
          pts += best_weight;
          saw_strong_sql = true;
          cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(best_pos),
                       static_cast<uint32_t>(best_len));
          found_func = true;
        }
      }
      if (!found_func && lower_mask.test(' ')) {
        struct MaskedPat {
          std::string_view pat;
          AsciiMask2 mask;
          int weight;
        };
        static constexpr std::array<MaskedPat, 3> kSpaceFuncs = {{
            {"waitfor delay", makeMask("waitfor delay"), 65},
            {"into outfile", makeMask("into outfile"), 65},
            {"into dumpfile", makeMask("into dumpfile"), 65},
        }};
        for (const auto& mp : kSpaceFuncs) {
          if (!mp.mask.subsetOf(lower_mask)) continue;
          size_t pos = lower.find(mp.pat);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
            pts += mp.weight;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(mp.pat.size()));
            found_func = true;
            break;
          }
        }
      }
      static constexpr AsciiMask2 kDbmsPipeMask = makeMask("dbms_pipe");
      if (!found_func && kDbmsPipeMask.subsetOf(lower_mask)) {
        size_t pos = lower.find("dbms_pipe");
        if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
          pts += 60;
          saw_strong_sql = true;
          cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos), 9);
          found_func = true;
        }
      }
      if (!found_func && lower_mask.test('@')) {
        struct MaskedPat {
          std::string_view pat;
          AsciiMask2 mask;
          int weight;
        };
        static constexpr std::array<MaskedPat, 2> kAtFuncs = {{
            {"@@version", makeMask("@@version"), 50},
            {"@@datadir", makeMask("@@datadir"), 50},
        }};
        for (const auto& mp : kAtFuncs) {
          if (!mp.mask.subsetOf(lower_mask)) continue;
          size_t pos = lower.find(mp.pat);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
            pts += mp.weight;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalSqlFunction, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(mp.pat.size()));
            break;
          }
        }
      }
    }

    // 1f. System schema / metadata tables (sound per-pattern bitmask pre-gating)
    if (lower_mask.test('_') || (lower_mask.test('s') && lower_mask.test('y'))) {
      struct MaskedMeta {
        std::string_view pat;
        AsciiMask2 mask;
      };
      static constexpr std::array<MaskedMeta, 6> kMeta = {{
          {"information_schema", makeMask("information_schema")},
          {"sysobjects", makeMask("sysobjects")},
          {"syscolumns", makeMask("syscolumns")},
          {"pg_catalog", makeMask("pg_catalog")},
          {"pg_shadow", makeMask("pg_shadow")},
          {"sqlite_master", makeMask("sqlite_master")},
      }};
      for (const auto& m : kMeta) {
        if (!m.mask.subsetOf(lower_mask)) continue;
        size_t pos = lower.find(m.pat);
        if (pos != std::string_view::npos) {
          pts += 50;
          saw_strong_sql = true;
          cs.addSignal(kSqliSignalSchemaMeta, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(m.pat.size()));
          break;
        }
      }
    }

    // 1g. Stacked query: "; <DML/DDL keyword>"
    if (lower_mask.test(';')) {
      SqlCommentCache cmt_cache;
      size_t pos = 0;
      while ((pos = lower.find(';', pos)) != std::string_view::npos) {
        bool inline_comment = false;
        size_t cur = skipSqlWsAndComments(lower, pos + 1, inline_comment, &cmt_cache);
        if (cur < n) {
          std::string_view matched_kw;
          switch (data[cur]) {
          case 's':
            if (matchWordAt(lower, cur, "select")) matched_kw = "select";
            break;
          case 'd':
            if (matchWordAt(lower, cur, "drop")) matched_kw = "drop";
            else if (matchWordAt(lower, cur, "delete")) matched_kw = "delete";
            else if (matchWordAt(lower, cur, "declare")) matched_kw = "declare";
            break;
          case 'i':
            if (matchWordAt(lower, cur, "insert")) matched_kw = "insert";
            break;
          case 'u':
            if (matchWordAt(lower, cur, "update")) matched_kw = "update";
            break;
          case 'a':
            if (matchWordAt(lower, cur, "alter")) matched_kw = "alter";
            break;
          case 'c':
            if (matchWordAt(lower, cur, "create")) matched_kw = "create";
            break;
          case 'e':
            if (matchWordAt(lower, cur, "exec")) matched_kw = "exec";
            else if (matchWordAt(lower, cur, "execute")) matched_kw = "execute";
            break;
          case 't':
            if (matchWordAt(lower, cur, "truncate")) matched_kw = "truncate";
            break;
          case 'w':
            if (matchWordAt(lower, cur, "waitfor")) matched_kw = "waitfor";
            break;
          default:
            break;
          }
          if (!matched_kw.empty()) {
            pts += 55;
            saw_strong_sql = true;
            cs.addSignal(kSqliSignalStackedQuery, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>((cur + matched_kw.size()) - pos));
            break;
          }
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
      } else if ((saw_strong_sql || saw_quote_breakout) && lower_mask.test('-')) {
        size_t dash_pos = lower.find("--");
        while (dash_pos != std::string_view::npos) {
          const bool trailing_or_ws =
              (dash_pos + 2 == n) || isSpace(data[dash_pos + 2]) || data[dash_pos + 2] == '-';
          // Avoid matching CLI flags like "--verbose" (followed by alpha).
          if (trailing_or_ws) {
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
                       const Syntax::detail::FastByteMask& lower_mask, uint32_t canon_flags,
                       CategoryScore& cs) {
    int pts = 0;
    const char* const data = lower.data();
    const size_t n = lower.size();
    bool has_tag_or_attr = false;
    bool has_event_or_uri = false;

    // 2a. HTML tags (<tagname followed by ws, '/', or '>') anchored on memchr('<')
    if (lower_mask.test('<') && n >= 3) {
      size_t i = 0;
      while (i + 2 < n) {
        const void* hit = std::memchr(data + i, '<', (n - 2) - i);
        if (!hit) break;
        i = static_cast<size_t>(static_cast<const char*>(hit) - data);
        size_t j = i + 1;
        if (j < n && data[j] == '/') {
          ++j;
        }
        if (j >= n || !isAsciiAlpha(data[j])) {
          ++i;
          continue;
        }
        const size_t name_start = j;
        while (j < n && (isAsciiAlpha(data[j]) || isAsciiDigit(data[j]))) {
          ++j;
        }
        if (j < n && !isSpace(data[j]) && data[j] != '/' && data[j] != '>') {
          i = j;
          continue;
        }
        const std::string_view tag = lower.substr(name_start, j - name_start);
        bool matched_exec = false;
        if (tag.size() == 5) {
          matched_exec = (tag == "embed");
        } else if (tag.size() == 6) {
          matched_exec = (tag == "script" || tag == "iframe" || tag == "object" || tag == "applet");
        }
        if (matched_exec) {
          if ((cs.signals_mask & kXssSignalExecutableTag) == 0) {
            pts += 60;
            has_tag_or_attr = true;
            cs.addSignal(kXssSignalExecutableTag, static_cast<uint32_t>(i),
                         static_cast<uint32_t>(j - i));
          }
        } else {
          bool matched_html = false;
          switch (tag.size()) {
          case 3:
            matched_html = (tag == "img" || tag == "svg");
            break;
          case 4:
            matched_html = (tag == "body" || tag == "math" || tag == "form" || tag == "link" ||
                            tag == "meta" || tag == "base");
            break;
          case 5:
            matched_html = (tag == "video" || tag == "audio" || tag == "input" || tag == "style");
            break;
          case 7:
            matched_html = (tag == "details" || tag == "marquee");
            break;
          default:
            break;
          }
          if (matched_html && (cs.signals_mask & kXssSignalHtmlTag) == 0) {
            pts += 35;
            has_tag_or_attr = true;
            cs.addSignal(kXssSignalHtmlTag, static_cast<uint32_t>(i),
                         static_cast<uint32_t>(j - i));
          }
        }
        i = j;
      }
    }

    // 2b. Inline HTML event handlers: on<event> = (single-pass memchr('=') instead of 22 scans!)
    static constexpr AsciiMask2 kOnEqMask = makeMask("on=");
    if (kOnEqMask.subsetOf(lower_mask)) {
      size_t p = 0;
      while (p < n) {
        const void* hit = std::memchr(data + p, '=', n - p);
        if (!hit) break;
        const size_t eq = static_cast<size_t>(static_cast<const char*>(hit) - data);
        size_t ev_end = eq;
        while (ev_end > 0 && isSpace(data[ev_end - 1])) {
          --ev_end;
        }
        size_t ev_start = ev_end;
        const size_t min_start = (ev_end > 18) ? (ev_end - 18) : 0;
        while (ev_start > min_start && isAsciiAlpha(data[ev_start - 1])) {
          --ev_start;
        }
        const size_t ev_len = ev_end - ev_start;
        if (ev_len >= 6 && ev_len <= 18 && data[ev_start] == 'o' && data[ev_start + 1] == 'n' &&
            (ev_start == 0 || !isIdentChar(data[ev_start - 1]))) {
          const std::string_view ev = lower.substr(ev_start, ev_len);
          bool matched = false;
          switch (ev_len) {
          case 6:
            matched = (ev == "onload" || ev == "onblur");
            break;
          case 7:
            matched = (ev == "onerror" || ev == "onclick" || ev == "onfocus" || ev == "oninput" ||
                       ev == "onkeyup" || ev == "onstart");
            break;
          case 8:
            matched =
                (ev == "ontoggle" || ev == "onsubmit" || ev == "onchange" || ev == "onfinish");
            break;
          case 9:
            matched = (ev == "onkeydown");
            break;
          case 10:
            matched = (ev == "onauxclick" || ev == "onpageshow");
            break;
          case 11:
            matched = (ev == "onmouseover");
            break;
          case 12:
            matched = (ev == "onmouseenter" || ev == "onhashchange");
            break;
          case 13:
            matched = (ev == "onpointerover");
            break;
          case 14:
            matched = (ev == "onbeforetoggle");
            break;
          case 16:
            matched = (ev == "onanimationstart");
            break;
          case 18:
            matched = (ev == "onreadystatechange");
            break;
          default:
            break;
          }
          if (matched) {
            pts += 45;
            has_event_or_uri = true;
            cs.addSignal(kXssSignalEventHandler, static_cast<uint32_t>(ev_start),
                         static_cast<uint32_t>((eq + 1) - ev_start));
            break;
          }
        }
        p = eq + 1;
      }
    }

    // 2c. Dangerous URI schemes (pre-gated by exact letter/punct bitmasks BEFORE compacting!)
    if (lower_mask.test(':')) {
      struct MaskedScheme {
        std::string_view sch;
        AsciiMask2 mask;
      };
      static constexpr std::array<MaskedScheme, 6> kSchemes = {{
          {"javascript:", makeMask("javascript:")},
          {"vbscript:", makeMask("vbscript:")},
          {"livescript:", makeMask("livescript:")},
          {"data:text/html", makeMask("data:text/html")},
          {"data:application/xhtml", makeMask("data:application/xhtml")},
          {"data:image/svg+xml", makeMask("data:image/svg+xml")},
      }};
      uint32_t cand_bits = 0;
      for (size_t idx = 0; idx < kSchemes.size(); ++idx) {
        if (kSchemes[idx].mask.subsetOf(lower_mask)) {
          cand_bits |= (1u << idx);
        }
      }
      if (cand_bits != 0) {
        constexpr uint64_t kCtrlOrSpaceMask = 0x00000001FFFFFFFFULL; // bytes 0x00..0x20
        char compact_stack[512];
        std::string compact_heap;
        std::string_view compact_sv;
        if ((lower_mask.bits[0] & kCtrlOrSpaceMask) == 0) {
          compact_sv = lower;
        } else if (n <= sizeof(compact_stack)) {
          size_t out_len = 0;
          for (size_t i = 0; i < n; ++i) {
            if (static_cast<unsigned char>(data[i]) > 0x20) {
              compact_stack[out_len++] = data[i];
            }
          }
          compact_sv = std::string_view(compact_stack, out_len);
        } else {
          compact_heap.reserve(n);
          for (size_t i = 0; i < n; ++i) {
            if (static_cast<unsigned char>(data[i]) > 0x20) {
              compact_heap.push_back(data[i]);
            }
          }
          compact_sv = compact_heap;
        }
        for (size_t idx = 0; idx < kSchemes.size(); ++idx) {
          if ((cand_bits & (1u << idx)) == 0) continue;
          const std::string_view sch = kSchemes[idx].sch;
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
    }

    // 2d. JS execution sinks & DOM exfiltration targets
    {
      int sink_hits = 0;
      if (lower_mask.test('(')) {
        // Single-pass memchr('(') instead of 10 separate substring scans; deduplicates per sink.
        uint16_t seen_sinks = 0;
        size_t p = 0;
        while (p < n && sink_hits < 2) {
          const void* hit = std::memchr(data + p, '(', n - p);
          if (!hit) break;
          const size_t paren = static_cast<size_t>(static_cast<const char*>(hit) - data);
          size_t start = paren;
          const size_t min_start = (paren > 12) ? (paren - 12) : 0;
          while (start > min_start && isAsciiAlpha(data[start - 1])) {
            --start;
          }
          if (start == 0 || !isIdentChar(data[start - 1])) {
            const std::string_view fn = lower.substr(start, paren - start);
            int sid = -1;
            switch (fn.size()) {
            case 4:
              if (fn == "eval") sid = 3;
              else if (fn == "atob") sid = 7;
              break;
            case 5:
              if (fn == "alert") sid = 0;
              break;
            case 6:
              if (fn == "prompt") sid = 2;
              break;
            case 7:
              if (fn == "confirm") sid = 1;
              break;
            case 8:
              if (fn == "function") sid = 8;
              break;
            case 10:
              if (fn == "settimeout") sid = 4;
              break;
            case 11:
              if (fn == "setinterval") sid = 5;
              else if (fn == "constructor") sid = 9;
              break;
            case 12:
              if (fn == "fromcharcode") sid = 6;
              break;
            default:
              break;
            }
            if (sid >= 0 && (seen_sinks & (1u << sid)) == 0) {
              seen_sinks |= static_cast<uint16_t>(1u << sid);
              ++sink_hits;
              cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(start),
                           static_cast<uint32_t>((paren + 1) - start));
            }
          }
          p = paren + 1;
        }
      }
      if (sink_hits < 2 && lower_mask.test('`')) {
        static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 2> kTickSinks = {{
            {"alert`", makeMask("alert`")},
            {"eval`", makeMask("eval`")},
        }};
        for (const auto& [sk, mask] : kTickSinks) {
          if (!mask.subsetOf(lower_mask)) continue;
          size_t pos = lower.find(sk);
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
            ++sink_hits;
            cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(sk.size()));
            if (sink_hits >= 2) break;
          }
        }
      }
      if (sink_hits < 2 && lower_mask.test('.')) {
        static constexpr AsciiMask2 kDocDotMask = makeMask("document.");
        if (kDocDotMask.subsetOf(lower_mask)) {
          static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 4> kDocSinks = {{
              {"document.cookie", makeMask("document.cookie")},
              {"document.domain", makeMask("document.domain")},
              {"document.write", makeMask("document.write")},
              {"document.location", makeMask("document.location")},
          }};
          for (const auto& [sk, mask] : kDocSinks) {
            if (!mask.subsetOf(lower_mask)) continue;
            size_t pos = lower.find(sk);
            if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
              ++sink_hits;
              cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(pos),
                           static_cast<uint32_t>(sk.size()));
              if (sink_hits >= 2) break;
            }
          }
        }
        static constexpr AsciiMask2 kWinLocMask = makeMask("window.location");
        if (sink_hits < 2 && kWinLocMask.subsetOf(lower_mask)) {
          size_t pos = lower.find("window.location");
          if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
            ++sink_hits;
            cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(pos), 15);
          }
        }
      }
      static constexpr AsciiMask2 kInnerHtmlMask = makeMask("innerhtml");
      if (sink_hits < 2 && kInnerHtmlMask.subsetOf(lower_mask)) {
        size_t pos = lower.find("innerhtml");
        if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
          ++sink_hits;
          cs.addSignal(kXssSignalJsSink, static_cast<uint32_t>(pos), 9);
        }
      }
      if (sink_hits > 0) {
        if (has_tag_or_attr || has_event_or_uri) {
          pts += 25 + (sink_hits >= 2 ? 15 : 0);
        } else {
          pts += (sink_hits >= 2 ? 35 : 20);
        }
      }
    }

    // 2e. Attribute breakout sequences: "><", "'><"
    if (lower_mask.test('<') && lower_mask.test('>') &&
        (lower_mask.test('"') || lower_mask.test('\''))) {
      size_t pos = lower_mask.test('"') ? lower.find("\"><") : std::string_view::npos;
      if (pos == std::string_view::npos && lower_mask.test('\'')) {
        pos = lower.find("'><");
      }
      if (pos != std::string_view::npos) {
        pts += 35;
        cs.addSignal(kXssSignalAttrBreakout, static_cast<uint32_t>(pos), 3);
      }
    }

    // 2f. Legacy CSS expression / binding
    static constexpr AsciiMask2 kExprMask = makeMask("expression(");
    if (kExprMask.subsetOf(lower_mask)) {
      size_t pos = lower.find("expression(");
      if (pos != std::string_view::npos && (pos == 0 || !isIdentChar(data[pos - 1]))) {
        pts += 40;
        cs.addSignal(kXssSignalCssExpression, static_cast<uint32_t>(pos), 11);
      }
    }

    const bool xss_evasion =
        (canon_flags & (kCanonicalizeFlagMultiLayer | kCanonicalizeFlagHtmlEntityDecoded |
                        kCanonicalizeFlagUnicodeUrlDecoded | kCanonicalizeFlagNullStripped |
                        kCanonicalizeFlagOverlongUtf8)) != 0;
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
    switch (w.size()) {
    case 2:
      return w == "sh" || w == "nl" || w == "id" || w == "ls" || w == "nc" || w == "rm" ||
             w == "dd" || w == "od" || w == "ps";
    case 3:
      return w == "zsh" || w == "ksh" || w == "ash" || w == "cmd" || w == "cat" || w == "tac" ||
             w == "env" || w == "pwd" || w == "dir" || w == "awk" || w == "sed" || w == "cut" ||
             w == "ssh" || w == "scp" || w == "php" || w == "tar" || w == "dig" || w == "xxd" ||
             w == "reg" || w == "gdb";
    case 4:
      return w == "bash" || w == "dash" || w == "pwsh" || w == "head" || w == "tail" ||
             w == "less" || w == "more" || w == "find" || w == "grep" || w == "curl" ||
             w == "wget" || w == "ncat" || w == "perl" || w == "ruby" || w == "node" ||
             w == "ping" || w == "wmic" || w == "host";
    case 5:
      return w == "uname" || w == "xargs" || w == "socat" || w == "chmod" || w == "chown" ||
             w == "which" || w == "nohup" || w == "netsh" || w == "sleep";
    case 6:
      return w == "whoami" || w == "netcat" || w == "telnet" || w == "python" || w == "base64" ||
             w == "strace" || w == "ltrace";
    case 7:
      return w == "cmd.exe" || w == "python3" || w == "netstat" || w == "strings" ||
             w == "tracert" || w == "findstr";
    case 8:
      return w == "hostname" || w == "printenv" || w == "nslookup" || w == "ifconfig" ||
             w == "ipconfig" || w == "tasklist" || w == "schtasks" || w == "certutil";
    case 10:
      return w == "powershell" || w == "systeminfo" || w == "traceroute";
    default:
      return false;
    }
  }

  static void scoreCmd(std::string_view /*text*/, std::string_view lower,
                       const Syntax::detail::FastByteMask& lower_mask, bool has_evasion,
                       CategoryScore& cs) {
    int pts = 0;
    const char* const data = lower.data();
    const size_t n = lower.size();

    // 3a. Shell chaining operator (; | && || \n) followed by a known command token
    const bool has_semi = lower_mask.test(';');
    const bool has_other_sep = lower_mask.test('|') || lower_mask.test('&') ||
                               lower_mask.test('\n') || lower_mask.test('\r');
    if (has_semi || has_other_sep) {
      int chain_hits = 0;
      auto inspectAfterSep = [&](size_t i, size_t sep_len) {
        size_t cur = i + sep_len;
        while (cur < n && (data[cur] == ' ' || data[cur] == '\t')) {
          ++cur;
        }
        // Support absolute binary path like "; /bin/sh" or "| /usr/bin/nc"
        size_t tok_start = cur;
        while (cur < n && (isIdentChar(data[cur]) || data[cur] == '.' || data[cur] == '/' ||
                           data[cur] == '-')) {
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
            bool valid_cmd = true;
            if (base == "sleep") {
              const size_t ap = skipSpaces(lower, cur);
              valid_cmd = (ap < n && (isAsciiDigit(data[ap]) || data[ap] == '$' || data[ap] == '\'' ||
                                      data[ap] == '"'));
            }
            if (valid_cmd) {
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
        }
      };

      if (has_semi && !has_other_sep) {
        size_t pos = 0;
        while (pos < n) {
          const void* hit = std::memchr(data + pos, ';', n - pos);
          if (!hit) break;
          const size_t i = static_cast<size_t>(static_cast<const char*>(hit) - data);
          inspectAfterSep(i, 1);
          pos = i + 1;
        }
      } else {
        for (size_t i = 0; i < n; ++i) {
          const char c = data[i];
          size_t sep_len = 0;
          if (c == ';' || c == '\n' || c == '\r') {
            sep_len = 1;
          } else if (c == '|') {
            sep_len = (i + 1 < n && data[i + 1] == '|') ? 2 : 1;
          } else if (c == '&' && i + 1 < n && data[i + 1] == '&') {
            sep_len = 2;
          } else {
            continue;
          }
          inspectAfterSep(i, sep_len);
          i += (sep_len > 0 ? sep_len - 1 : 0);
        }
      }
    }

    // 3b. Subshell substitution: $(cmd...) or `cmd...`
    if (lower_mask.test('$') && lower_mask.test('(') && lower_mask.test(')')) {
      size_t pos = 0;
      size_t cached_close = 0;
      bool has_cached_close = false;
      while ((pos = lower.find("$(", pos)) != std::string_view::npos) {
        size_t close = std::string_view::npos;
        if (has_cached_close && (cached_close == std::string_view::npos || pos + 2 <= cached_close)) {
          close = cached_close;
        } else {
          close = lower.find(')', pos + 2);
          cached_close = close;
          has_cached_close = true;
        }
        if (close == std::string_view::npos) {
          break;
        }
        if (close > pos + 2) {
          size_t cur = skipSpaces(lower, pos + 2);
          size_t end_tok = cur;
          while (end_tok < close &&
                 (isIdentChar(data[end_tok]) || data[end_tok] == '.' || data[end_tok] == '/')) {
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
                 (isIdentChar(data[end_tok]) || data[end_tok] == '.' || data[end_tok] == '/')) {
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

    // 3c. Sensitive system paths / binaries (split by separator + exact per-pattern bitmask)
    {
      bool found_sys = false;
      if (lower_mask.test('/')) {
        static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 8> kSlashSys = {{
            {"/etc/passwd", makeMask("/etc/passwd")},
            {"/etc/shadow", makeMask("/etc/shadow")},
            {"/etc/hosts", makeMask("/etc/hosts")},
            {"/proc/self/", makeMask("/proc/self/")},
            {"/bin/sh", makeMask("/bin/sh")},
            {"/bin/bash", makeMask("/bin/bash")},
            {"/dev/tcp/", makeMask("/dev/tcp/")},
            {"/dev/udp/", makeMask("/dev/udp/")},
        }};
        for (const auto& [p, mask] : kSlashSys) {
          if (!mask.subsetOf(lower_mask)) continue;
          size_t pos = lower.find(p);
          if (pos != std::string_view::npos) {
            pts += 35;
            cs.addSignal(kCmdSignalSensitivePath, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(p.size()));
            found_sys = true;
            break;
          }
        }
      }
      if (!found_sys && lower_mask.test('.')) {
        static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 2> kExeSys = {{
            {"cmd.exe", makeMask("cmd.exe")},
            {"powershell.exe", makeMask("powershell.exe")},
        }};
        for (const auto& [p, mask] : kExeSys) {
          if (!mask.subsetOf(lower_mask)) continue;
          size_t pos = lower.find(p);
          if (pos != std::string_view::npos) {
            pts += 35;
            cs.addSignal(kCmdSignalSensitivePath, static_cast<uint32_t>(pos),
                         static_cast<uint32_t>(p.size()));
            found_sys = true;
            break;
          }
        }
      }
      static constexpr AsciiMask2 kWinCmdMask = makeMask("system32\\cmd");
      if (!found_sys && kWinCmdMask.subsetOf(lower_mask)) {
        size_t pos = lower.find("system32\\cmd");
        if (pos != std::string_view::npos) {
          pts += 35;
          cs.addSignal(kCmdSignalSensitivePath, static_cast<uint32_t>(pos), 12);
        }
      }
    }

    // 3d. Shell redirections & $IFS obfuscation
    if (lower_mask.test('$') || lower_mask.test('>') || lower_mask.test('<')) {
      static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 6> kRedir = {{
          {"${ifs}", makeMask("${ifs}")},
          {"$ifs", makeMask("$ifs")},
          {"2>&1", makeMask("2>&1")},
          {">/dev/null", makeMask(">/dev/null")},
          {">&", makeMask(">&")},
          {"<<<", makeMask("<<<")},
      }};
      for (const auto& [r, mask] : kRedir) {
        if (!mask.subsetOf(lower_mask)) continue;
        size_t pos = lower.find(r);
        if (pos != std::string_view::npos) {
          pts += 30;
          cs.addSignal(kCmdSignalRedirectionOrIfs, static_cast<uint32_t>(pos),
                       static_cast<uint32_t>(r.size()));
          break;
        }
      }
    }

    // 3e. Reverse shell / download-and-execute signatures (exact per-pattern bitmask pre-gating)
    if (lower_mask.test('-') || (lower_mask.test('k') && lower_mask.test('f'))) {
      static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 8> kRev = {{
          {"bash -i", makeMask("bash -i")},
          {"sh -i", makeMask("sh -i")},
          {"nc -e", makeMask("nc -e")},
          {"ncat -e", makeMask("ncat -e")},
          {"mkfifo", makeMask("mkfifo")},
          {"powershell -e", makeMask("powershell -e")},
          {"invoke-expression", makeMask("invoke-expression")},
          {"base64 -d", makeMask("base64 -d")},
      }};
      for (const auto& [r, mask] : kRev) {
        if (!mask.subsetOf(lower_mask)) continue;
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
  static bool isStaticAssetPathExt(std::string_view lower_path) noexcept {
    // Strip optional query/fragment suffix before checking benign static web asset extensions.
    const size_t q = lower_path.find_first_of("?#");
    const std::string_view clean = (q == std::string_view::npos) ? lower_path : lower_path.substr(0, q);
    const size_t dot = clean.rfind('.');
    if (dot == std::string_view::npos) {
      return false;
    }
    const std::string_view ext = clean.substr(dot + 1);
    return ext == "png" || ext == "jpg" || ext == "jpeg" || ext == "gif" || ext == "svg" ||
           ext == "webp" || ext == "ico" || ext == "css" || ext == "woff" || ext == "woff2" ||
           ext == "ttf" || ext == "eot";
  }

  static bool isStandalonePathLike(std::string_view raw_slice, std::string_view lower) noexcept {
    if (raw_slice.empty() || raw_slice.size() > 1024) {
      return false;
    }
    if (lower.starts_with("http://") || lower.starts_with("https://") ||
        lower.starts_with("mailto:") || lower.starts_with("ftp://")) {
      return false;
    }
    bool saw_space = false;
    for (char c : raw_slice) {
      if (c == '\n' || c == '\r' || c == '\t' || c == '<' || c == '>' || c == '`' || c == '"') {
        return false;
      }
      if (c == ' ') {
        saw_space = true;
      }
    }
    if (!saw_space) {
      return true;
    }
    // Allow Windows standard directory names containing spaces (e.g. `C:\Program Files\...`).
    return lower.find("program files") != std::string_view::npos ||
           lower.find("documents and settings") != std::string_view::npos;
  }

  static void scorePath(std::string_view raw_slice, std::string_view lower_in,
                        const Syntax::detail::FastByteMask& lower_mask_in, uint32_t canon_layers,
                        uint32_t canon_flags, CategoryScore& cs) {
    int pts = 0;
    const size_t orig_n = lower_in.size();
    char bs_restored[1024];
    std::string_view lower = lower_in;
    Syntax::detail::FastByteMask lower_mask = lower_mask_in;
    // Restore Windows path segments where `AutoCanonicalize` decoded `\b` (`\boot.ini`),
    // `\f` (`\fstab`), or `\v` (`\var`) into ASCII control bytes 0x08 / 0x0c / 0x0b.
    if ((canon_flags & kCanonicalizeFlagBackslashDecoded) != 0 && orig_n > 0 && orig_n <= 512 &&
        (lower_mask_in.test('\b') || lower_mask_in.test('\f') || lower_mask_in.test('\v'))) {
      size_t out_len = 0;
      for (size_t i = 0; i < orig_n && out_len + 2 <= sizeof(bs_restored); ++i) {
        const char ch = lower_in[i];
        if (ch == '\b' || ch == '\f' || ch == '\v') {
          bs_restored[out_len++] = '/';
          bs_restored[out_len++] = (ch == '\b') ? 'b' : (ch == '\f' ? 'f' : 'v');
          lower_mask.set('/');
          lower_mask.set(static_cast<uint8_t>(bs_restored[out_len - 1]));
        } else {
          bs_restored[out_len++] = ch;
        }
      }
      lower = std::string_view(bs_restored, out_len);
    }

    auto clampOff = [orig_n](size_t p) noexcept -> uint32_t {
      return static_cast<uint32_t>(orig_n == 0 ? 0 : std::min(p, orig_n - 1));
    };
    auto clampLen = [orig_n](size_t p, size_t l) noexcept -> uint32_t {
      if (orig_n == 0) return 0;
      const size_t sp = std::min(p, orig_n - 1);
      return static_cast<uint32_t>(std::min(l, orig_n - sp));
    };

    const char* const data = lower.data();
    const size_t n = lower.size();
    const bool has_slash = lower_mask.test('/');
    const bool has_bs = lower_mask.test('\\');
    const bool has_slash_or_bs = has_slash || has_bs;
    const bool is_path_like = isStandalonePathLike(raw_slice, lower);

    // 4a. Count "../", "..\", "..;/" (reverse-proxy/Tomcat path parameter traversal), and
    //     ".../", "...\" (3-dot filter-strip traversal, OWASP CRS 930110) in canonicalized text.
    int trav_count = 0;
    bool saw_proxy_or_triple_dot = false;
    size_t first_trav_pos = std::string_view::npos;
    if (lower_mask.test('.') && has_slash_or_bs && n >= 3) {
      size_t pos = 0;
      while ((pos = lower.find("..", pos)) != std::string_view::npos) {
        if (pos + 2 < n && (data[pos + 2] == '/' || data[pos + 2] == '\\')) {
          if (first_trav_pos == std::string_view::npos) {
            first_trav_pos = pos;
          }
          ++trav_count;
          pos += 3;
        } else if (pos + 3 < n && data[pos + 2] == ';' &&
                   (data[pos + 3] == '/' || data[pos + 3] == '\\')) {
          if (first_trav_pos == std::string_view::npos) {
            first_trav_pos = pos;
          }
          ++trav_count;
          saw_proxy_or_triple_dot = true;
          pos += 4;
        } else if (is_path_like && pos + 3 < n && data[pos + 2] == '.' &&
                   (data[pos + 3] == '/' || data[pos + 3] == '\\') &&
                   (pos == 0 || data[pos - 1] == '/' || data[pos - 1] == '\\' ||
                    data[pos - 1] == '=')) {
          if (first_trav_pos == std::string_view::npos) {
            first_trav_pos = pos;
          }
          ++trav_count;
          saw_proxy_or_triple_dot = true;
          pos += 4;
        } else {
          pos += 1;
        }
      }
      // Also catch trailing "/..", "\..", or ";.." at end of path.
      if (data[n - 2] == '.' && data[n - 1] == '.' &&
          (data[n - 3] == '/' || data[n - 3] == '\\' || (is_path_like && data[n - 3] == ';'))) {
        if (first_trav_pos == std::string_view::npos) {
          first_trav_pos = n - 3;
        }
        ++trav_count;
      }
    }

    if (trav_count == 1) {
      pts += 35;
      cs.addSignal(kPathSignalTraversal, clampOff(first_trav_pos), clampLen(first_trav_pos, 3));
    } else if (trav_count >= 2) {
      pts += 60;
      cs.addSignal(kPathSignalTraversal | kPathSignalDeepTraversal, clampOff(first_trav_pos),
                   clampLen(first_trav_pos, 3));
    }

    // 4b. Obfuscated traversal (doubled/mixed strip "....//", "....\/", "..././", "..;/",
    //     hex "0x2e0x2e" / "..0x2f" / "..0x5c", mixed "/.\/", nibble-split "%%32%65",
    //     overlong UTF-8, or percent/unicode-encoded "../")
    bool obf = false;
    {
      size_t obf_pos = std::string_view::npos;
      size_t obf_len = 6;
      if (trav_count > 0) {
        if (has_slash) {
          obf_pos = lower.find("....//");
          if (obf_pos == std::string_view::npos) {
            obf_pos = lower.find("..././");
          }
        }
        if (obf_pos == std::string_view::npos && has_bs) {
          obf_pos = lower.find("....\\\\");
          if (obf_pos == std::string_view::npos) {
            obf_pos = lower.find("...\\.\\");
          }
        }
        if (obf_pos == std::string_view::npos && has_slash && has_bs) {
          obf_pos = lower.find("....\\/");
          if (obf_pos == std::string_view::npos) {
            obf_pos = lower.find("..../\\");
          }
        }
        if (obf_pos == std::string_view::npos && saw_proxy_or_triple_dot) {
          obf_pos = first_trav_pos;
          obf_len = 4;
        }
      }
      // Literal hex-byte traversal `0x2e0x2e` (in lower or raw_slice when `\0` ate `\0x2e`) or
      // `..0x2f` / `..0x5c` (CRS 930100)
      static constexpr AsciiMask2 kHexDotMask = makeMask("0x2e");
      if (obf_pos == std::string_view::npos &&
          (kHexDotMask.subsetOf(lower_mask) || Syntax::detail::icontains(raw_slice, "0x2e0x2e"))) {
        size_t hp = lower.find("0x2e0x2e");
        if (hp != std::string_view::npos &&
            (has_slash_or_bs || lower.find("0x2f", hp) != std::string_view::npos ||
             lower.find("0x5c", hp) != std::string_view::npos)) {
          obf_pos = hp;
          obf_len = 8;
        } else if (Syntax::detail::icontains(raw_slice, "0x2e0x2e") &&
                   (raw_slice.find('/') != std::string_view::npos ||
                    raw_slice.find('\\') != std::string_view::npos ||
                    Syntax::detail::icontains(raw_slice, "0x2f") ||
                    Syntax::detail::icontains(raw_slice, "0x5c"))) {
          obf_pos = 0;
          obf_len = std::min<size_t>(8, orig_n);
        }
        if (obf_pos != std::string_view::npos && trav_count == 0) {
          pts += 35;
          trav_count = 1;
          cs.addSignal(kPathSignalTraversal, clampOff(obf_pos), clampLen(obf_pos, 8));
        }
      }
      if (obf_pos == std::string_view::npos && lower_mask.test('.') && lower_mask.test('0') &&
          lower_mask.test('x')) {
        size_t hsp = lower.find("..0x2f");
        if (hsp == std::string_view::npos) {
          hsp = lower.find("..0x5c");
        }
        if (hsp != std::string_view::npos) {
          obf_pos = hsp;
          obf_len = 6;
          if (trav_count == 0) {
            pts += 35;
            trav_count = 1;
            cs.addSignal(kPathSignalTraversal, clampOff(hsp), clampLen(hsp, 6));
          }
        }
      }
      // Mixed escaped dot-slash traversal (`/.\/\.\` or `.\/\.\/`) in standalone path inputs
      if (obf_pos == std::string_view::npos && is_path_like &&
          (raw_slice.find("/.\\/\\.") != std::string_view::npos ||
           raw_slice.find(".\\/\\.") != std::string_view::npos)) {
        obf_pos = 0;
        obf_len = std::min<size_t>(6, orig_n);
        if (trav_count == 0) {
          pts += 35;
          trav_count = 1;
          cs.addSignal(kPathSignalTraversal, 0, clampLen(0, 6));
        }
      }
      // Base64-encoded `../../` (`Li4vLi4v`) or `..\..\` (`Li4cLi4c`) in path-like inputs
      if (obf_pos == std::string_view::npos && is_path_like && lower_mask.test('l') &&
          lower_mask.test('i') && lower_mask.test('4')) {
        size_t bp = lower.find("li4vli4v");
        if (bp == std::string_view::npos) {
          bp = lower.find("li4cli4c");
        }
        if (bp != std::string_view::npos) {
          obf_pos = bp;
          obf_len = 8;
          if (trav_count == 0) {
            pts += 35;
            trav_count = 1;
            cs.addSignal(kPathSignalTraversal, clampOff(bp), clampLen(bp, 8));
          }
        }
      }
      // Malformed / WAF-evasion nibble-split percent traversal (`%%32%65`, `..%uF025`, `..2f..`)
      if (obf_pos == std::string_view::npos && is_path_like) {
        if (lower_mask.test('%') || raw_slice.find("..%u") != std::string_view::npos ||
            raw_slice.find("..%U") != std::string_view::npos) {
          const size_t pp = raw_slice.find("%%");
          if (pp != std::string_view::npos && pp + 7 <= raw_slice.size() &&
              Syntax::detail::isAsciiHex(raw_slice[pp + 2]) &&
              Syntax::detail::isAsciiHex(raw_slice[pp + 3]) && raw_slice[pp + 4] == '%' &&
              Syntax::detail::isAsciiHex(raw_slice[pp + 5]) &&
              Syntax::detail::isAsciiHex(raw_slice[pp + 6])) {
            obf_pos = std::min(pp, orig_n);
            obf_len = 7;
            if (trav_count == 0) {
              pts += 35;
              trav_count = 1;
            }
          } else if (Syntax::detail::icontains(raw_slice, "..%uf0")) {
            obf_pos = 0;
            obf_len = std::min<size_t>(6, orig_n);
            if (trav_count == 0) {
              pts += 35;
              trav_count = 1;
            }
          } else {
            const size_t dp = lower.find("..%");
            if (dp != std::string_view::npos && dp + 4 <= n &&
                (data[dp + 3] == '%' || Syntax::detail::isAsciiHex(data[dp + 3]) ||
                 data[dp + 3] == 'u')) {
              obf_pos = dp;
              obf_len = 4;
              if (trav_count == 0) {
                pts += 35;
                trav_count = 1;
              }
            }
          }
        } else if (lower.find("..2f..") != std::string_view::npos ||
                   lower.find("..5c..") != std::string_view::npos) {
          obf_pos = lower.find("..");
          obf_len = 6;
          if (trav_count == 0) {
            pts += 35;
            trav_count = 1;
          }
        }
      }

      if (obf_pos != std::string_view::npos) {
        pts += 50;
        obf = true;
        cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(obf_pos),
                     clampLen(obf_pos, obf_len));
      } else if ((canon_flags & kCanonicalizeFlagOverlongUtf8) != 0 && trav_count > 0) {
        // Canonicalizer unwrapped single/multi-layer overlong UTF-8 (%c0%af, %25c0%25af, %e0%80%af)
        // into path traversal segments.
        pts += 55;
        obf = true;
        const size_t tpos = (first_trav_pos != std::string_view::npos) ? first_trav_pos : 0;
        cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(tpos), clampLen(tpos, 3));
      } else if (canon_layers > 0 || lower_mask.test('%')) {
        // Fallback for raw overlong UTF-8 sequences when canonicalization is disabled or depth-capped.
        size_t pos = 0;
        while ((pos = raw_slice.find('%', pos)) != std::string_view::npos) {
          if (pos + 6 <= raw_slice.size()) {
            const std::string_view seg6 = raw_slice.substr(pos, 6);
            if (Syntax::detail::iequals(seg6, "%c0%af") ||
                Syntax::detail::iequals(seg6, "%c1%9c") ||
                Syntax::detail::iequals(seg6, "%c0%ae") ||
                Syntax::detail::iequals(seg6, "%c0%2e") ||
                Syntax::detail::iequals(seg6, "%c0%2f") ||
                Syntax::detail::iequals(seg6, "%c0%5c")) {
              pts += 55;
              obf = true;
              cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(pos), clampLen(pos, 6));
              break;
            }
          }
          if (pos + 9 <= raw_slice.size()) {
            const std::string_view seg9 = raw_slice.substr(pos, 9);
            if (Syntax::detail::iequals(seg9, "%e0%80%af") ||
                Syntax::detail::iequals(seg9, "%e0%81%9c") ||
                Syntax::detail::iequals(seg9, "%e0%80%ae")) {
              pts += 55;
              obf = true;
              cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(pos), clampLen(pos, 9));
              break;
            }
          }
          if (pos + 12 <= raw_slice.size()) {
            const std::string_view seg12 = raw_slice.substr(pos, 12);
            if (Syntax::detail::iequals(seg12, "%f0%80%80%af") ||
                Syntax::detail::iequals(seg12, "%f0%80%81%9c") ||
                Syntax::detail::iequals(seg12, "%f0%80%80%ae")) {
              pts += 55;
              obf = true;
              cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(pos), clampLen(pos, 12));
              break;
            }
          }
          ++pos;
        }
      }

      // Encoded traversal: canonicalizer decoded URL/unicode/backslash and revealed "../" or "..\"
      if (!obf && trav_count > 0 &&
          (canon_flags & (kCanonicalizeFlagUrlDecoded | kCanonicalizeFlagUnicodeUrlDecoded |
                          kCanonicalizeFlagBackslashDecoded)) != 0) {
        const bool real_enc_in_raw =
            (raw_slice.find('%') != std::string_view::npos) ||
            ((canon_flags & (kCanonicalizeFlagUnicodeUrlDecoded |
                             kCanonicalizeFlagBackslashDecoded)) != 0);
        pts += (real_enc_in_raw && trav_count >= 2 && is_path_like) ? 25 : 15;
        cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(first_trav_pos),
                     clampLen(first_trav_pos, 3));
      }
    }

    // Deep standalone directory traversal (`../../../...` depth >= 3, or depth == 2 non-static-asset
    // path) in single-token path parameters (never prose, CLI flags, or Markdown snippets).
    if (is_path_like && pts < 82) {
      if (trav_count >= 3) {
        pts = std::max(pts, 85);
      } else if (trav_count == 2 && !isStaticAssetPathExt(lower)) {
        pts = std::max(pts, 82);
      }
    }

    // 4c. Sensitive LFI target files & OS directories (stack-buffered '\' -> '/' + bitmask pre-gate)
    if (has_slash_or_bs || lower_mask.test('.') || lower_mask.test('_')) {
      char norm_stack[512];
      std::string norm_heap;
      std::string_view norm_sv = lower;
      Syntax::detail::FastByteMask norm_mask = lower_mask;
      if (has_bs) {
        norm_mask.set('/');
        if (n <= sizeof(norm_stack)) {
          for (size_t i = 0; i < n; ++i) {
            norm_stack[i] = (data[i] == '\\') ? '/' : data[i];
          }
          norm_sv = std::string_view(norm_stack, n);
        } else {
          norm_heap.assign(lower);
          std::replace(norm_heap.begin(), norm_heap.end(), '\\', '/');
          norm_sv = norm_heap;
        }
      }
      bool matched_target = false;
      size_t target_pos = 0;
      size_t target_len = 0;
      if (has_slash_or_bs) {
        static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 46> kSlashTargets = {{
            {"etc/passwd", makeMask("etc/passwd")},
            {"etc/shadow", makeMask("etc/shadow")},
            {"etc/group", makeMask("etc/group")},
            {"etc/gshadow", makeMask("etc/gshadow")},
            {"etc/hosts", makeMask("etc/hosts")},
            {"etc/hostname", makeMask("etc/hostname")},
            {"etc/issue", makeMask("etc/issue")},
            {"etc/fstab", makeMask("etc/fstab")},
            {"etc/crontab", makeMask("etc/crontab")},
            {"etc/resolv.conf", makeMask("etc/resolv.conf")},
            {"etc/my.cnf", makeMask("etc/my.cnf")},
            {"etc/ssh/", makeMask("etc/ssh/")},
            {"etc/ssl/", makeMask("etc/ssl/")},
            {"etc/pam", makeMask("etc/pam")},
            {"etc/apache", makeMask("etc/apache")},
            {"etc/httpd", makeMask("etc/httpd")},
            {"etc/nginx", makeMask("etc/nginx")},
            {"etc/mysql", makeMask("etc/mysql")},
            {"etc/security/", makeMask("etc/security/")},
            {"proc/self/", makeMask("proc/self/")},
            {"proc/version", makeMask("proc/version")},
            {"proc/mounts", makeMask("proc/mounts")},
            {"proc/net/", makeMask("proc/net/")},
            {"proc/cmdline", makeMask("proc/cmdline")},
            {"proc/sched_debug", makeMask("proc/sched_debug")},
            {"proc/meminfo", makeMask("proc/meminfo")},
            {"proc/cpuinfo", makeMask("proc/cpuinfo")},
            {"var/log/", makeMask("var/log/")},
            {"var/mail/", makeMask("var/mail/")},
            {"var/spool/", makeMask("var/spool/")},
            {"var/www/", makeMask("var/www/")},
            {"windows/win.ini", makeMask("windows/win.ini")},
            {"winnt/win.ini", makeMask("winnt/win.ini")},
            {"windows/system.ini", makeMask("windows/system.ini")},
            {"windows/php.ini", makeMask("windows/php.ini")},
            {"windows/repair/", makeMask("windows/repair/")},
            {"windows/panther/", makeMask("windows/panther/")},
            {"windows/debug/", makeMask("windows/debug/")},
            {"system32/drivers/etc/", makeMask("system32/drivers/etc/")},
            {"system32/config/", makeMask("system32/config/")},
            {"system32/inetsrv/", makeMask("system32/inetsrv/")},
            {"inetpub/", makeMask("inetpub/")},
            {"web-inf/", makeMask("web-inf/")},
            {"meta-inf/", makeMask("meta-inf/")},
            {".git/", makeMask(".git/")},
            {".svn/", makeMask(".svn/")},
        }};
        for (const auto& [t, mask] : kSlashTargets) {
          if (!mask.subsetOf(norm_mask)) continue;
          size_t pos = norm_sv.find(t);
          if (pos != std::string_view::npos) {
            target_pos = pos;
            target_len = t.size();
            matched_target = true;
            break;
          }
        }
        if (!matched_target) {
          static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 12> kDotSlashTargets = {{
              {".ssh/", makeMask(".ssh/")},
              {"aws/credentials", makeMask("aws/credentials")},
              {".aws/", makeMask(".aws/")},
              {".kube/", makeMask(".kube/")},
              {".gnupg/", makeMask(".gnupg/")},
              {"/.env", makeMask("/.env")},
              {"/.bash", makeMask("/.bash")},
              {"/.profile", makeMask("/.profile")},
              {"/.mysql_history", makeMask("/.mysql_history")},
              {"/.my.cnf", makeMask("/.my.cnf")},
              {"/.docker", makeMask("/.docker")},
              {"/root/", makeMask("/root/")},
          }};
          for (const auto& [t, mask] : kDotSlashTargets) {
            if (!mask.subsetOf(norm_mask)) continue;
            size_t pos = norm_sv.find(t);
            if (pos != std::string_view::npos) {
              target_pos = pos;
              target_len = t.size();
              matched_target = true;
              break;
            }
          }
        }
        // Rooted OS sensitive directory probes (`/etc/...`, `/proc/...`, `/var/log/...`,
        // `/usr/local/etc/...`, `c:/windows/...`) AND exposed VCS / swap-backup / webshell paths
        // (`/.git`, `/wp-settings.php.swp`, `/wso.php`, `/%2e/dmp.sql`) in standalone path parameters.
        if (!matched_target && is_path_like) {
          std::string_view path_val = norm_sv;
          size_t base_off = 0;
          const size_t eq = path_val.find('=');
          if (eq != std::string_view::npos && eq < 32 &&
              path_val.substr(0, eq).find('/') == std::string_view::npos) {
            base_off = eq + 1;
            path_val = path_val.substr(base_off);
          }
          while (path_val.size() >= 2 && path_val[0] == '/' && path_val[1] == '/') {
            path_val.remove_prefix(1);
            ++base_off;
          }
          const size_t qm = path_val.find_first_of("?#");
          const std::string_view clean_path =
              (qm == std::string_view::npos) ? path_val : path_val.substr(0, qm);
          const bool has_vcs_dotdir =
              clean_path == "/.git" || clean_path == "/.svn" || clean_path == "/.hg" ||
              clean_path == "/.bzr" || clean_path == "/.ds_store" ||
              clean_path == "/.suspected" || clean_path.ends_with("/.git") ||
              clean_path.ends_with("/.svn") || clean_path.ends_with("/.hg") ||
              clean_path.ends_with("/.ds_store") || clean_path.ends_with("/.suspected");
          const bool has_script_swap_or_bak =
              clean_path.ends_with(".php.swp") || clean_path.ends_with(".php.swo") ||
              clean_path.ends_with(".php.bak") || clean_path.ends_with(".php~") ||
              clean_path.ends_with(".php.save") || clean_path.ends_with(".php.old") ||
              clean_path.ends_with(".jsp.bak") || clean_path.ends_with(".asp.bak");
          const bool has_webshell_path =
              clean_path.ends_with("/wso.php") || clean_path.ends_with("/c99.php") ||
              clean_path.ends_with("/r57.php") || clean_path.ends_with("/b374k.php") ||
              clean_path.ends_with("/alfa.php");
          const bool has_encoded_dot_backup =
              (canon_flags & kCanonicalizeFlagUrlDecoded) != 0 &&
              clean_path.find("/./") != std::string_view::npos &&
              (clean_path.ends_with(".sql") || clean_path.ends_with(".zip") ||
               clean_path.ends_with(".tar.gz") || clean_path.ends_with(".bak") ||
               clean_path.ends_with(".dump"));
          if (path_val.starts_with("/etc/") || path_val.starts_with("/proc/") ||
              path_val.starts_with("/private/etc/") || path_val.starts_with("/usr/local/etc/") ||
              path_val.starts_with("/usr/local/apache") || path_val.starts_with("/opt/lampp/") ||
              has_vcs_dotdir || has_script_swap_or_bak || has_webshell_path ||
              has_encoded_dot_backup ||
              (path_val.size() > 11 && path_val[1] == ':' &&
               (path_val.substr(2).starts_with("/windows/") ||
                path_val.substr(2).starts_with("/winnt/") ||
                path_val.substr(2).starts_with("/system32/")))) {
            target_pos = base_off;
            target_len = std::min<size_t>(path_val.size(), 16);
            matched_target = true;
          }
        }
      }
      if (!matched_target && lower_mask.test('.')) {
        static constexpr std::array<std::pair<std::string_view, AsciiMask2>, 9> kDotTargets = {{
            {"boot.ini", makeMask("boot.ini")},
            {"web.config", makeMask("web.config")},
            {"global.asa", makeMask("global.asa")},
            {"wp-config.php", makeMask("wp-config.php")},
            {"localsettings.php", makeMask("localsettings.php")},
            {"ntds.dit", makeMask("ntds.dit")},
            {".htaccess", makeMask(".htaccess")},
            {".htpasswd", makeMask(".htpasswd")},
            {".bash_history", makeMask(".bash_history")},
        }};
        for (const auto& [t, mask] : kDotTargets) {
          if (!mask.subsetOf(norm_mask)) continue;
          size_t pos = norm_sv.find(t);
          if (pos != std::string_view::npos) {
            target_pos = pos;
            target_len = t.size();
            matched_target = true;
            break;
          }
        }
      }
      static constexpr AsciiMask2 kAuthKeysMask = makeMask("authorized_keys");
      if (!matched_target && kAuthKeysMask.subsetOf(norm_mask)) {
        size_t pos = norm_sv.find("authorized_keys");
        if (pos != std::string_view::npos) {
          target_pos = pos;
          target_len = 15;
          matched_target = true;
        }
      }
      if (matched_target) {
        pts += (trav_count >= 1 || obf || is_path_like) ? 85 : 45;
        cs.addSignal(kPathSignalSensitiveTarget, clampOff(target_pos),
                     clampLen(target_pos, target_len));
      }
      if (!obf && matched_target && (canon_flags & kCanonicalizeFlagOverlongUtf8) != 0) {
        pts += 55;
        obf = true;
        cs.addSignal(kPathSignalObfuscatedTraversal, clampOff(target_pos),
                     clampLen(target_pos, 3));
      }
    }

    // 4d. LFI / PHP / Java stream & wrapper schemes (single-pass anchored on "://" and "data:"/"jar:")
    if (lower_mask.test(':')) {
      bool matched_scheme = false;
      if (has_slash) {
        size_t sep = 0;
        while ((sep = lower.find("://", sep)) != std::string_view::npos) {
          size_t match_start = std::string_view::npos;
          size_t match_len = 0;
          if (sep >= 3 && std::memcmp(data + sep - 3, "php", 3) == 0) {
            const std::string_view rest = lower.substr(sep + 3);
            if (rest.starts_with("filter") || rest.starts_with("input") ||
                rest.starts_with("output") || rest.starts_with("stdin") ||
                rest.starts_with("stdout") || rest.starts_with("stderr") ||
                rest.starts_with("memory") || rest.starts_with("temp") ||
                rest.starts_with("fd")) {
              match_start = sep - 3;
              match_len = std::min<size_t>(12, n - match_start);
            }
          } else if (sep >= 3 && (std::memcmp(data + sep - 3, "zip", 3) == 0 ||
                                  std::memcmp(data + sep - 3, "rar", 3) == 0)) {
            match_start = sep - 3;
            match_len = 6;
          } else if (sep >= 4 && std::memcmp(data + sep - 4, "file", 4) == 0) {
            match_start = sep - 4;
            match_len = 7;
          } else if (sep >= 4 && (std::memcmp(data + sep - 4, "phar", 4) == 0 ||
                                  std::memcmp(data + sep - 4, "glob", 4) == 0 ||
                                  std::memcmp(data + sep - 4, "zlib", 4) == 0)) {
            match_start = sep - 4;
            match_len = 7;
          } else if (sep >= 4 && std::memcmp(data + sep - 4, "data", 4) == 0 &&
                     lower.substr(sep + 3).starts_with("text/")) {
            match_start = sep - 4;
            match_len = 12;
          } else if (sep >= 5 && std::memcmp(data + sep - 5, "bzip2", 5) == 0) {
            match_start = sep - 5;
            match_len = 8;
          } else if (sep >= 6 && (std::memcmp(data + sep - 6, "expect", 6) == 0 ||
                                  std::memcmp(data + sep - 6, "gopher", 6) == 0)) {
            match_start = sep - 6;
            match_len = 9;
          } else if (sep >= 4) {
            const size_t s0 = (sep > 16) ? (sep - 16) : 0;
            const std::string_view pre = lower.substr(s0, sep - s0);
            if (pre.ends_with("ssh2") || pre.find("ssh2.") != std::string_view::npos) {
              const size_t sp = lower.rfind("ssh2", sep);
              match_start = sp;
              match_len = (sep + 3) - sp;
            }
          }
          if (match_start != std::string_view::npos) {
            pts += 88;
            matched_scheme = true;
            cs.addSignal(kPathSignalWrapperScheme, clampOff(match_start),
                         clampLen(match_start, match_len));
            break;
          }
          sep += 3;
        }
      }
      if (!matched_scheme) {
        static constexpr AsciiMask2 kDataTextMask = makeMask("data:text/");
        static constexpr AsciiMask2 kJarFileMask = makeMask("jar:file:");
        if (kDataTextMask.subsetOf(lower_mask)) {
          const size_t dp = lower.find("data:text/");
          if (dp != std::string_view::npos &&
              (lower.find("base64", dp) != std::string_view::npos ||
               lower.find("<?", dp) != std::string_view::npos)) {
            pts += 88;
            cs.addSignal(kPathSignalWrapperScheme, clampOff(dp), clampLen(dp, 10));
          }
        } else if (kJarFileMask.subsetOf(lower_mask)) {
          const size_t jp = lower.find("jar:file:");
          if (jp != std::string_view::npos) {
            pts += 88;
            cs.addSignal(kPathSignalWrapperScheme, clampOff(jp), clampLen(jp, 9));
          }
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
