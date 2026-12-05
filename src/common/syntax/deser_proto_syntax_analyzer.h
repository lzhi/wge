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
#include <string_view>

#include "syntax_types.h"

namespace Wge {
namespace Common {
namespace Syntax {

/**
 * Zero-heap-allocation Prototype Pollution & Insecure Deserialization Structural Analyzer.
 *
 * Detects:
 * - JS Prototype Pollution (`"__proto__"`, `constructor.prototype`, `constructor["prototype"]`,
 *   `__proto__[isAdmin]=true`, `Object.prototype`)
 * - Java Serialized Stream magic (`rO0AB` Base64, `aced0005` hex) & gadget chains
 *   (`org.apache.commons.collections`, `com.sun.rowset.JdbcRowSetImpl`, `Fastjson @type`)
 * - PHP Object Injection (`O:N:"ClassName":M:{...}`, `C:N:"ClassName":M:{...}`)
 * - Python Pickle / PyYAML unsafe object instantiation (`!!python/object/apply`,
 *   `!!python/object/new`, `cos\nsystem`, `cposix\nsystem`)
 */
class DeserProtoSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::DeserProto;
    if (raw.empty()) {
      return verdict;
    }

    const std::string_view input =
        raw.size() > cfg.max_input_bytes ? raw.substr(0, cfg.max_input_bytes) : raw;

    uint8_t score = 0;
    bool confirmed = false;

    // 1. JS Prototype Pollution (`__proto__`, `constructor.prototype`, `["prototype"]`)
    if (detail::icontains(input, "__proto__")) {
      // Confirm structural property/key usage (JSON key, dot path, or bracket key) to avoid
      // flagging plain prose mentioning "__proto__" without syntax context.
      if (input.find('"') != std::string_view::npos ||
          input.find('\'') != std::string_view::npos ||
          input.find('[') != std::string_view::npos ||
          input.find('.') != std::string_view::npos ||
          input.find(':') != std::string_view::npos ||
          input.find('=') != std::string_view::npos) {
        verdict.dialect_mask |= kDialectJs;
        verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
    }
    if (detail::icontains(input, "constructor.prototype") ||
        detail::icontains(input, "constructor[\"prototype\"]") ||
        detail::icontains(input, "constructor['prototype']") ||
        detail::icontains(input, "constructor[prototype]") ||
        (detail::icontains(input, "\"constructor\"") && detail::icontains(input, "\"prototype\""))) {
      verdict.dialect_mask |= kDialectJs;
      verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 93);
      confirmed = true;
    }

    // 2. Java Serialization magic & Fastjson/Jackson polymorphic @type gadget chains
    if (input.find("rO0AB") != std::string_view::npos ||
        detail::icontains(input, "aced0005") ||
        detail::icontains(input, "org.apache.commons.collections") ||
        detail::icontains(input, "com.sun.rowset.jdbcrowsetimpl") ||
        detail::icontains(input, "javax.naming.initialcontext") ||
        (detail::icontains(input, "\"@type\"") &&
         (detail::icontains(input, "java.") || detail::icontains(input, "javax.") ||
          detail::icontains(input, "com.sun.") || detail::icontains(input, "org.apache.")))) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstJavaGadget, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 3. PHP Object Serialization grammar: `O:<digits>:"<class>":<digits>:{` or `C:<digits>:"`
    if (matchesPhpSerializedObject(input)) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstPhpObject, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 4. PyYAML / Python Pickle unsafe instantiation
    if (detail::icontains(input, "!!python/object/apply") ||
        detail::icontains(input, "!!python/object/new") ||
        detail::icontains(input, "!!python/name:") ||
        detail::icontains(input, "cos\nsystem") ||
        detail::icontains(input, "cposix\nsystem") ||
        detail::icontains(input, "csubprocess\npopen")) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstYamlPickle, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
    }

    verdict.tokens_consumed = static_cast<uint16_t>(std::min<size_t>(input.size() / 4 + 1, 65535u));
    verdict.confidence = score;
    if (confirmed && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

private:
  /**
   * Strictly checks PHP serialize() object header syntax:
   *   `O:<len>:"<classname>":<propcount>:{`  or  `C:<len>:"<classname>":<len>:{`
   */
  [[nodiscard]] static bool matchesPhpSerializedObject(std::string_view s) noexcept {
    for (size_t i = 0; i + 8 < s.size(); ++i) {
      if ((s[i] == 'O' || s[i] == 'C') && s[i + 1] == ':' && detail::isAsciiDigit(s[i + 2])) {
        size_t p = i + 2;
        while (p < s.size() && detail::isAsciiDigit(s[p])) ++p;
        if (p + 2 < s.size() && s[p] == ':' && s[p + 1] == '"') {
          p += 2;
          const size_t cls_start = p;
          while (p < s.size() && s[p] != '"' && (p - cls_start) < 128) ++p;
          if (p + 3 < s.size() && s[p] == '"' && s[p + 1] == ':' && detail::isAsciiDigit(s[p + 2])) {
            p += 2;
            while (p < s.size() && detail::isAsciiDigit(s[p])) ++p;
            if (p + 1 < s.size() && s[p] == ':' && s[p + 1] == '{') {
              return true;
            }
          }
        }
      }
    }
    return false;
  }
};

/**
 * Zero-heap-allocation Protocol Abuse Analyzer:
 *   1. CRLF / HTTP Response Splitting (`\r\nSet-Cookie:`, `\r\nLocation:`, `\r\nHTTP/1.1`)
 *   2. GraphQL Abuse (deep query nesting > 8, alias batching >= 8, `__schema` introspection dump)
 *   3. JWT Security Abuse (`alg: none` raw or Base64URL `eyJhbGciOiJub25lIg`, `jku`/`x5u` remote
 *      key SSRF, `kid` path traversal/SQLi)
 */
class ProtocolAbuseSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::ProtocolAbuse;
    if (raw.empty()) {
      return verdict;
    }

    const std::string_view input =
        raw.size() > cfg.max_input_bytes ? raw.substr(0, cfg.max_input_bytes) : raw;

    uint8_t score = 0;
    bool confirmed = false;

    // 1. CRLF / HTTP Header Injection & Response Splitting
    if (const size_t crlf = findCrlfHeaderInjection(input); crlf != std::string_view::npos) {
      verdict.dialect_mask |= kDialectHttpProto;
      verdict.addFlag(kProtoAstCrlfSplitting, static_cast<uint32_t>(crlf),
                      static_cast<uint32_t>(std::min<size_t>(32, input.size() - crlf)));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 2. GraphQL Introspection / Deep Nesting / Alias Batching DoS
    if (looksLikeGraphQl(input)) {
      if (detail::icontains(input, "__schema") || detail::icontains(input, "__type(")) {
        verdict.dialect_mask |= kDialectGraphQl;
        verdict.addFlag(kProtoAstGraphqlIntrospection, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 84);
        confirmed = true;
      }
      const uint32_t max_depth = measureBraceDepth(input);
      if (max_depth >= 9) {
        verdict.dialect_mask |= kDialectGraphQl;
        verdict.addFlag(kProtoAstGraphqlDeepNest, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
      const uint32_t alias_count = countGraphQlAliases(input);
      if (alias_count >= 8) {
        verdict.dialect_mask |= kDialectGraphQl;
        verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
      }
    }

    // 3. JWT Abuse (alg:none in Base64URL header or decoded JSON; jku/x5u/kid attacks)
    // Base64URL prefixes for `{"alg":"none"` / `{"alg": "none"` / `{"typ":"JWT","alg":"none"`
    if (input.find("eyJhbGciOiJub25l") != std::string_view::npos ||
        input.find("eyJhbGciOiAiTm9uZSI") != std::string_view::npos ||
        input.find("eyJhbGciOiJOb25l") != std::string_view::npos ||
        input.find("eyJhbGciOiAiTk9ORS") != std::string_view::npos ||
        (detail::icontains(input, "\"alg\"") &&
         (detail::icontains(input, "\"none\"") || detail::icontains(input, "'none'")))) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtAlgNone, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }
    if ((detail::icontains(input, "\"jku\"") || detail::icontains(input, "\"x5u\"")) &&
        detail::icontains(input, "http")) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }
    if (detail::icontains(input, "\"kid\"") &&
        (detail::icontains(input, "../") || detail::icontains(input, "' union ") ||
         detail::icontains(input, "/dev/null"))) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    verdict.tokens_consumed = static_cast<uint16_t>(std::min<size_t>(input.size() / 4 + 1, 65535u));
    verdict.confidence = score;
    if (confirmed && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

private:
  [[nodiscard]] static size_t findCrlfHeaderInjection(std::string_view s) noexcept {
    static constexpr std::array<std::string_view, 9> kInjectedHeaders = {
        "set-cookie:",        "location:",       "content-length:",
        "transfer-encoding:", "content-type:",   "x-forwarded-",
        "access-control-",    "http/1.",         "http/2",
    };
    for (size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '\r' || s[i] == '\n') {
        size_t p = i + 1;
        while (p < s.size() && (s[p] == '\r' || s[p] == '\n')) ++p;
        if (p < s.size()) {
          const std::string_view tail = s.substr(p);
          for (std::string_view hdr : kInjectedHeaders) {
            if (detail::istartsWith(tail, hdr)) {
              return i;
            }
          }
        }
      }
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static bool looksLikeGraphQl(std::string_view s) noexcept {
    return (s.find('{') != std::string_view::npos && s.find('}') != std::string_view::npos) &&
           (detail::icontains(s, "query") || detail::icontains(s, "mutation") ||
            detail::icontains(s, "__schema") || detail::icontains(s, "__type") ||
            detail::icontains(s, "fragment "));
  }

  [[nodiscard]] static uint32_t measureBraceDepth(std::string_view s) noexcept {
    uint32_t cur = 0;
    uint32_t max_d = 0;
    bool in_str = false;
    for (size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '\\' && in_str && i + 1 < s.size()) {
        ++i;
        continue;
      }
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str) {
        if (s[i] == '{') {
          ++cur;
          if (cur > max_d) max_d = cur;
        } else if (s[i] == '}' && cur > 0) {
          --cur;
        }
      }
    }
    return max_d;
  }

  [[nodiscard]] static uint32_t countGraphQlAliases(std::string_view s) noexcept {
    // Count GraphQL field aliases `aliasName: fieldName(` or `aliasName: fieldName {`
    uint32_t count = 0;
    bool in_str = false;
    for (size_t i = 1; i + 2 < s.size(); ++i) {
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str && s[i] == ':' && detail::isAsciiAlnum(s[i - 1])) {
        size_t p = i + 1;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && detail::isAsciiAlpha(s[p])) {
          // Ensure this isn't JSON `"key":` (already excluded by checking s[i-1] != '"')
          ++count;
        }
      }
    }
    return count;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
