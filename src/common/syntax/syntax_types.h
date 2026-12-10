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
#include <string_view>
#if defined(__SSE2__)
#include <emmintrin.h>
#endif

namespace Wge {
namespace Common {
namespace Syntax {

enum class SyntaxLang : uint8_t {
  Any = 0,
  Sql = 1,        // Web SQL injection (multi-context breakout AST)
  DbSql = 2,      // DB Proxy full-SQL structural audit (exfil/priv-esc/schema dump)
  HtmlJs = 3,     // XSS (HTML5 tokenizer state machine + lightweight JS lexer)
  ShellCmd = 4,   // POSIX Shell / PowerShell command injection AST
  Template = 5,   // SSTI (Jinja2 / Twig / SpEL / OGNL / EL / Freemarker / ERB)
  McpJsonRpc = 6,    // AI-MCP JSON-RPC 2.0 + Prompt/Tool poisoning structural analyzer
  SsrfUrl = 7,       // RFC 3986 URL + obfuscated IPv4/IPv6 + cloud IMDS SSRF analyzer
  NoSql = 8,         // MongoDB / Elasticsearch NoSQL operator & script injection
  Xxe = 9,           // XML External Entity (DTD/Entity/XInclude) & XPath injection
  DeserProto = 10,   // JS Prototype Pollution + Java/PHP/Python Deserialization
  ProtocolAbuse = 11 // CRLF Response Splitting + GraphQL DoS + JWT Abuse
};

enum class ExecutionContext : uint8_t {
  PureData = 0,          // Benign literal/prose; no syntax breakout
  SuspiciousExpr = 1,    // Suspicious primitives without complete breakout (gray zone)
  ConfirmedBreakout = 2, // Verified context escape + executable AST subtree (high confidence)
  BulkDataExfil = 3,     // Valid SQL/MCP syntax with high-risk bulk exfil/destructive semantics
};

enum DialectFlag : uint32_t {
  kDialectNone = 0,
  kDialectAnsiSql = 1u << 0,
  kDialectMySql = 1u << 1,
  kDialectPostgres = 1u << 2,
  kDialectMsSql = 1u << 3,
  kDialectOracle = 1u << 4,
  kDialectHtml5 = 1u << 5,
  kDialectJs = 1u << 6,
  kDialectPosixShell = 1u << 7,
  kDialectJinja2 = 1u << 8,
  kDialectSpelOgnl = 1u << 9,
  kDialectMcpJsonRpc = 1u << 10,
  kDialectRfc3986Url = 1u << 11,
  kDialectMongoNoSql = 1u << 12,
  kDialectXmlDtd = 1u << 13,
  kDialectDeser = 1u << 14,
  kDialectHttpProto = 1u << 15,
  kDialectGraphQl = 1u << 16,
  kDialectJwt = 1u << 17,
};

// SQL AST structural flags
enum SqlAstFlag : uint32_t {
  kSqlAstNone = 0,
  kSqlAstQuoteBreakout = 1u << 0,
  kSqlAstTautology = 1u << 1,
  kSqlAstUnionSelect = 1u << 2,
  kSqlAstStackedQuery = 1u << 3,
  kSqlAstSubquery = 1u << 4,
  kSqlAstTimeBlind = 1u << 5,
  kSqlAstErrorBased = 1u << 6,
  kSqlAstSchemaProbe = 1u << 7,
  kSqlAstFileIo = 1u << 8,
  kSqlAstOrderGroupHaving = 1u << 9,
  kSqlAstCommentEvasion = 1u << 10,
  kSqlAstVersionedComment = 1u << 11,
  kSqlAstDollarQuote = 1u << 12,
  kSqlAstHexOrCharObfuscation = 1u << 13,
  kSqlAstBulkExfil = 1u << 14,
  kSqlAstDestructiveDdl = 1u << 15,
};

// XSS / HTML5 / JS AST structural flags
enum XssAstFlag : uint32_t {
  kXssAstNone = 0,
  kXssAstExecutableTag = 1u << 0,
  kXssAstEventHandler = 1u << 1,
  kXssAstAttrBreakout = 1u << 2,
  kXssAstDangerousUri = 1u << 3,
  kXssAstJsBreakout = 1u << 4,
  kXssAstJsSink = 1u << 5,
  kXssAstSvgMathVector = 1u << 6,
  kXssAstMetaStyleVector = 1u << 7,
  kXssAstSchemeObfuscation = 1u << 8,
  kXssAstTemplateLiteralExec = 1u << 9,
};

// Shell / SSTI AST structural flags
enum CmdSstiAstFlag : uint32_t {
  kCmdAstNone = 0,
  kCmdAstChainedExec = 1u << 0,
  kCmdAstSubshell = 1u << 1,
  kCmdAstIfsObfuscation = 1u << 2,
  kCmdAstReverseShell = 1u << 3,
  kCmdAstSensitiveTarget = 1u << 4,
  kCmdAstEncodedPipeExec = 1u << 5,
  kSstiAstReflectionChain = 1u << 6,
  kSstiAstCodeExec = 1u << 7,
  kSstiAstArithmeticProbe = 1u << 8,
  kSstiAstJavaRuntime = 1u << 9,
};

// AI-MCP / JSON-RPC structural flags
enum McpAstFlag : uint32_t {
  kMcpAstNone = 0,
  kMcpAstZeroWidthStego = 1u << 0,
  kMcpAstRoleDelimiterInject = 1u << 1,
  kMcpAstInstructionOverride = 1u << 2,
  kMcpAstToolPoisoning = 1u << 3,
  kMcpAstToolArgSsrf = 1u << 4,
  kMcpAstToolArgTraversal = 1u << 5,
  kMcpAstCredentialExfil = 1u << 6,
  kMcpAstJsonRpcMethodAbuse = 1u << 7,
};

// SSRF / URL structural flags
enum SsrfAstFlag : uint32_t {
  kSsrfAstNone = 0,
  kSsrfAstDangerousScheme = 1u << 0,
  kSsrfAstCloudMetadata = 1u << 1,
  kSsrfAstPrivateOrLoopbackIp = 1u << 2,
  kSsrfAstObfuscatedIp = 1u << 3,
  kSsrfAstIpv6Internal = 1u << 4,
  kSsrfAstUserinfoConfusion = 1u << 5,
  kSsrfAstInternalHost = 1u << 6,
};

// NoSQL AST structural flags
enum NoSqlAstFlag : uint32_t {
  kNoSqlAstNone = 0,
  kNoSqlAstJsonOperator = 1u << 0,
  kNoSqlAstBracketOperator = 1u << 1,
  kNoSqlAstJsExec = 1u << 2,
  kNoSqlAstElasticScript = 1u << 3,
};

// XXE / XPath AST structural flags
enum XxeAstFlag : uint32_t {
  kXxeAstNone = 0,
  kXxeAstExternalEntity = 1u << 0,
  kXxeAstParamEntity = 1u << 1,
  kXxeAstExternalDtd = 1u << 2,
  kXxeAstEntityExpansion = 1u << 3,
  kXxeAstXinclude = 1u << 4,
  kXxeAstXpathBreakout = 1u << 5,
};

// Prototype Pollution & Deserialization AST structural flags
enum DeserProtoAstFlag : uint32_t {
  kDeserAstNone = 0,
  kDeserAstProtoPollution = 1u << 0,
  kDeserAstJavaGadget = 1u << 1,
  kDeserAstPhpObject = 1u << 2,
  kDeserAstYamlPickle = 1u << 3,
};

// Protocol Abuse (CRLF / GraphQL / JWT / LDAP) AST structural flags
enum ProtocolAbuseAstFlag : uint32_t {
  kProtoAstNone = 0,
  kProtoAstCrlfSplitting = 1u << 0,
  kProtoAstGraphqlIntrospection = 1u << 1,
  kProtoAstGraphqlDeepNest = 1u << 2,
  kProtoAstGraphqlAliasBatch = 1u << 3,
  kProtoAstJwtAlgNone = 1u << 4,
  kProtoAstJwtHeaderAbuse = 1u << 5,
  kProtoAstLdapFilterBreakout = 1u << 6,
};

struct SyntaxEvidence {
  uint32_t offset{0};
  uint32_t length{0};
  uint32_t flag{0};
};

struct SyntaxConfig {
  size_t max_input_bytes{8192};
  uint16_t max_tokens{256};
  uint8_t max_recursion_depth{16};
  bool enable_auto_canonicalize{true};
};

/**
 * Stack-allocated, zero-heap-allocation verdict returned by all WGE Syntax AST analyzers.
 */
struct SyntaxVerdict {
  SyntaxLang lang{SyntaxLang::Sql};
  ExecutionContext context{ExecutionContext::PureData};
  uint8_t confidence{0}; // 0..100
  uint32_t dialect_mask{kDialectNone};
  uint32_t ast_flags{0};
  uint8_t evasion_depth{0};
  uint16_t tokens_consumed{0};
  bool budget_exhausted{false};
  uint8_t evidence_count{0};
  std::array<SyntaxEvidence, 8> evidence{};

  void addFlag(uint32_t flag, uint32_t offset = 0, uint32_t length = 0) noexcept {
    ast_flags |= flag;
    if (evidence_count < evidence.size()) {
      evidence[evidence_count++] = SyntaxEvidence{offset, length, flag};
    }
  }

  [[nodiscard]] constexpr bool isBreakout() const noexcept {
    return context == ExecutionContext::ConfirmedBreakout ||
           context == ExecutionContext::BulkDataExfil;
  }

  [[nodiscard]] constexpr bool isSuspiciousOrWorse() const noexcept {
    return context != ExecutionContext::PureData;
  }
};

constexpr std::string_view langName(SyntaxLang lang) noexcept {
  switch (lang) {
  case SyntaxLang::Sql:
    return "sql";
  case SyntaxLang::DbSql:
    return "db_sql";
  case SyntaxLang::HtmlJs:
    return "xss";
  case SyntaxLang::ShellCmd:
    return "cmd";
  case SyntaxLang::Template:
    return "ssti";
  case SyntaxLang::McpJsonRpc:
    return "mcp";
  case SyntaxLang::SsrfUrl:
    return "ssrf";
  case SyntaxLang::NoSql:
    return "nosql";
  case SyntaxLang::Xxe:
    return "xxe";
  case SyntaxLang::DeserProto:
    return "deser";
  case SyntaxLang::ProtocolAbuse:
    return "proto";
  case SyntaxLang::Any:
  default:
    return "any";
  }
}

constexpr std::string_view contextName(ExecutionContext ctx) noexcept {
  switch (ctx) {
  case ExecutionContext::ConfirmedBreakout:
    return "breakout";
  case ExecutionContext::BulkDataExfil:
    return "exfil";
  case ExecutionContext::SuspiciousExpr:
    return "suspicious";
  case ExecutionContext::PureData:
  default:
    return "data";
  }
}

namespace detail {

[[nodiscard]] constexpr char toLowerAscii(char c) noexcept {
  return (c >= 'A' && c <= 'Z') ? static_cast<char>(c + ('a' - 'A')) : c;
}

[[nodiscard]] constexpr bool isAsciiAlpha(char c) noexcept {
  return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z');
}

[[nodiscard]] constexpr bool isAsciiDigit(char c) noexcept { return c >= '0' && c <= '9'; }

[[nodiscard]] constexpr bool isAsciiHex(char c) noexcept {
  return isAsciiDigit(c) || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F');
}

[[nodiscard]] constexpr bool isAsciiAlnum(char c) noexcept {
  return isAsciiAlpha(c) || isAsciiDigit(c);
}

[[nodiscard]] constexpr bool isAsciiSpace(char c) noexcept {
  return c == ' ' || c == '\t' || c == '\n' || c == '\r' || c == '\f' || c == '\v';
}

[[nodiscard]] constexpr bool iequals(std::string_view a, std::string_view b) noexcept {
  if (a.size() != b.size()) {
    return false;
  }
  for (size_t i = 0; i < a.size(); ++i) {
    if (toLowerAscii(a[i]) != toLowerAscii(b[i])) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] constexpr bool istartsWith(std::string_view haystack,
                                         std::string_view prefix) noexcept {
  if (haystack.size() < prefix.size()) {
    return false;
  }
  for (size_t i = 0; i < prefix.size(); ++i) {
    if (toLowerAscii(haystack[i]) != toLowerAscii(prefix[i])) {
      return false;
    }
  }
  return true;
}

[[nodiscard]] inline bool icontains(std::string_view haystack, std::string_view needle) noexcept {
  const size_t nlen = needle.size();
  const size_t hlen = haystack.size();
  if (nlen == 0 || hlen < nlen) {
    return false;
  }
  const unsigned char first = static_cast<unsigned char>(toLowerAscii(needle[0]));
  const char* const h = haystack.data();
  const char* const p = needle.data();
  const size_t limit = hlen - nlen;

  if (nlen == 1) {
    if (first < 'a' || first > 'z') {
      return ::memchr(h, first, hlen) != nullptr;
    }
    size_t i = 0;
#if defined(__SSE2__)
    const __m128i v_first = _mm_set1_epi8(static_cast<char>(first));
    const __m128i v_case = _mm_set1_epi8(0x20);
    for (; i + 16 <= hlen; i += 16) {
      const __m128i chunk = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h + i));
      if (_mm_movemask_epi8(_mm_cmpeq_epi8(_mm_or_si128(chunk, v_case), v_first)) != 0) {
        return true;
      }
    }
#endif
    for (; i < hlen; ++i) {
      if ((static_cast<unsigned char>(h[i]) | 0x20U) == first) {
        return true;
      }
    }
    return false;
  }

  size_t i = 0;
#if defined(__SSE2__)
  if (limit >= 15) {
    const unsigned char last = static_cast<unsigned char>(toLowerAscii(p[nlen - 1]));
    const bool first_alpha = (first >= 'a' && first <= 'z');
    const bool last_alpha = (last >= 'a' && last <= 'z');
    const __m128i v_first = _mm_set1_epi8(static_cast<char>(first));
    const __m128i v_last = _mm_set1_epi8(static_cast<char>(last));
    const __m128i v_case = _mm_set1_epi8(0x20);
    for (; i + 15 <= limit; i += 16) {
      const __m128i c0 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h + i));
      const __m128i c1 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(h + i + nlen - 1));
      const __m128i eq0 = _mm_cmpeq_epi8(first_alpha ? _mm_or_si128(c0, v_case) : c0, v_first);
      const __m128i eq1 = _mm_cmpeq_epi8(last_alpha ? _mm_or_si128(c1, v_case) : c1, v_last);
      uint32_t mask = static_cast<uint32_t>(_mm_movemask_epi8(_mm_and_si128(eq0, eq1)));
      while (mask != 0) {
        const size_t pos = i + static_cast<size_t>(__builtin_ctz(mask));
        size_t j = 1;
        for (; j + 1 < nlen; ++j) {
          if (toLowerAscii(h[pos + j]) != toLowerAscii(p[j])) {
            break;
          }
        }
        if (j + 1 >= nlen) {
          return true;
        }
        mask &= (mask - 1u);
      }
    }
  }
#endif

  if (first < 'a' || first > 'z') {
    size_t pos = i;
    while (pos <= limit) {
      const void* hit = ::memchr(h + pos, first, limit - pos + 1);
      if (!hit) {
        return false;
      }
      pos = static_cast<size_t>(static_cast<const char*>(hit) - h);
      size_t j = 1;
      for (; j < nlen; ++j) {
        if (toLowerAscii(h[pos + j]) != toLowerAscii(p[j])) {
          break;
        }
      }
      if (j == nlen) {
        return true;
      }
      ++pos;
    }
    return false;
  }

  for (; i <= limit; ++i) {
    if ((static_cast<unsigned char>(h[i]) | 0x20U) == first) {
      size_t j = 1;
      for (; j < nlen; ++j) {
        if (toLowerAscii(h[i + j]) != toLowerAscii(p[j])) {
          break;
        }
      }
      if (j == nlen) {
        return true;
      }
    }
  }
  return false;
}

/**
 * Compile-time indexed lowercase phrase descriptor with 4 representative 10-bit alphabetic trigram
 * Bloom indices (`0..1022`, with `1023` reserved as always-true sentinel). Eliminates ~99% of
 * multi-phrase substring checks on 2KB-8KB natural-language inputs where 26-bit letter masks saturate.
 */
struct FastPhrase {
  std::string_view phrase;
  uint16_t b0{1023};
  uint16_t b1{1023};
  uint16_t b2{1023};
  uint16_t b3{1023};
};

[[nodiscard]] constexpr uint16_t trigramHash1023(char c0, char c1, char c2) noexcept {
  const uint32_t code = static_cast<uint32_t>(c0 - 'a') * 676u +
                        static_cast<uint32_t>(c1 - 'a') * 26u + static_cast<uint32_t>(c2 - 'a');
  const uint32_t h = ((code * 2654435761u) >> 22) & 1023u;
  return static_cast<uint16_t>(h == 1023u ? 1022u : h);
}

[[nodiscard]] constexpr FastPhrase makeFastPhrase(std::string_view lower_phrase) noexcept {
  std::array<uint16_t, 64> hashes{};
  size_t cnt = 0;
  uint8_t run = 0;
  char p2 = 0;
  char p1 = 0;
  for (char raw_c : lower_phrase) {
    const char c = toLowerAscii(raw_c);
    if (c >= 'a' && c <= 'z') {
      if (run >= 2) {
        if (cnt < hashes.size()) {
          hashes[cnt++] = trigramHash1023(p2, p1, c);
        }
      } else {
        ++run;
      }
      p2 = p1;
      p1 = c;
    } else {
      run = 0;
    }
  }
  if (cnt == 0) {
    return FastPhrase{lower_phrase, 1023, 1023, 1023, 1023};
  }
  return FastPhrase{lower_phrase, hashes[0], hashes[cnt / 3], hashes[(cnt * 2) / 3],
                    hashes[cnt - 1]};
}

struct TrigramBloom1024 {
  uint64_t w[16]{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, (1ULL << 63)}; // bit 1023 = sentinel

  constexpr void set(uint16_t bit) noexcept { w[bit >> 6] |= (1ULL << (bit & 63u)); }
  [[nodiscard]] constexpr bool test(uint16_t bit) const noexcept {
    return (w[bit >> 6] & (1ULL << (bit & 63u))) != 0;
  }
  constexpr void feedLowerByte(char lc, uint8_t& run, char& prev2, char& prev1) noexcept {
    if (lc >= 'a' && lc <= 'z') {
      if (run >= 2) {
        set(trigramHash1023(prev2, prev1, lc));
      } else {
        ++run;
      }
      prev2 = prev1;
      prev1 = lc;
    } else {
      run = 0;
    }
  }
  [[nodiscard]] constexpr bool mayContain(const FastPhrase& p) const noexcept {
    return test(p.b0) && test(p.b1) && test(p.b2) && test(p.b3);
  }
  [[nodiscard]] bool containsInLower(std::string_view lower_hay,
                                     const FastPhrase& p) const noexcept {
    return mayContain(p) && lower_hay.find(p.phrase) != std::string_view::npos;
  }
};

/**
 * Lightweight, zero-dependency 256-bit byte presence mask for O(1) sound pre-gating across
 * SyntaxEngine, SemanticScorer, and TriEngineDecisionMatrix.
 */
struct FastByteMask {
  uint64_t bits[4]{0, 0, 0, 0};

  constexpr void set(uint8_t b) noexcept { bits[b >> 6] |= (1ULL << (b & 63)); }
  [[nodiscard]] constexpr bool test(uint8_t b) const noexcept {
    return (bits[b >> 6] & (1ULL << (b & 63))) != 0;
  }
  [[nodiscard]] constexpr bool intersects(const FastByteMask& o) const noexcept {
    return ((bits[0] & o.bits[0]) | (bits[1] & o.bits[1]) | (bits[2] & o.bits[2]) |
            (bits[3] & o.bits[3])) != 0;
  }
  [[nodiscard]] constexpr bool isPureAscii() const noexcept { return (bits[2] | bits[3]) == 0; }

  // Exact bitset image under ASCII uppercase -> lowercase ('A'..'Z' -> 'a'..'z').
  [[nodiscard]] constexpr FastByteMask foldAsciiUpperToLower() const noexcept {
    constexpr uint64_t kUpperMask = 0x0000000007FFFFFEULL; // ASCII 65..90 -> bits 1..26 of bits[1]
    FastByteMask out = *this;
    out.bits[1] = (bits[1] & ~kUpperMask) | ((bits[1] & kUpperMask) << 32);
    return out;
  }

  [[nodiscard]] static inline FastByteMask compute(std::string_view s) noexcept {
    uint64_t w0 = 0, w1 = 0, w2 = 0, w3 = 0;
    const auto* p = reinterpret_cast<const uint8_t*>(s.data());
    const size_t n = s.size();
    size_t i = 0;
    for (; i + 8 <= n; i += 8) {
      uint64_t chunk = 0;
      ::memcpy(&chunk, p + i, sizeof(chunk));
      if ((chunk & 0x8080808080808080ULL) == 0) [[likely]] {
        for (int k = 0; k < 8; ++k) {
          const uint8_t b = static_cast<uint8_t>(chunk >> (k * 8));
          const uint64_t bit = 1ULL << (b & 63);
          const uint64_t hi = -static_cast<uint64_t>(b >> 6);
          w1 |= bit & hi;
          w0 |= bit & ~hi;
        }
        continue;
      }
      for (int k = 0; k < 8; ++k) {
        const uint8_t b = p[i + k];
        const uint64_t bit = 1ULL << (b & 63);
        const uint8_t q = b >> 6;
        if (q == 0) w0 |= bit;
        else if (q == 1) w1 |= bit;
        else if (q == 2) w2 |= bit;
        else w3 |= bit;
      }
    }
    for (; i < n; ++i) {
      const uint8_t b = p[i];
      const uint64_t bit = 1ULL << (b & 63);
      const uint8_t q = b >> 6;
      if (q == 0) w0 |= bit;
      else if (q == 1) w1 |= bit;
      else if (q == 2) w2 |= bit;
      else w3 |= bit;
    }
    return FastByteMask{{w0, w1, w2, w3}};
  }
};

} // namespace detail
} // namespace Syntax
} // namespace Common
} // namespace Wge
