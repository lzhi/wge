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
private:
  [[nodiscard]] static constexpr uint32_t alphaMaskOf(std::string_view s) noexcept {
    uint32_t m = 0;
    for (char c : s) {
      if (c >= 'a' && c <= 'z') m |= (1u << (c - 'a'));
      else if (c >= 'A' && c <= 'Z') m |= (1u << (c - 'A'));
    }
    return m;
  }

public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::DeserProto;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass sound byte-presence + 26-bit alpha bitmask pre-gate.
    bool has_underscore = false;
    bool has_bracket = false;
    bool has_dot = false;
    bool has_quote = false;
    bool has_squote = false;
    bool has_colon = false;
    bool has_eq = false;
    bool has_bang = false;
    bool has_nl = false;
    bool has_at = false;
    bool has_lbrace = false;
    bool has_r_or_a = false;
    uint32_t alpha_mask = 0;
    for (char c : input) {
      const unsigned char u = static_cast<unsigned char>(c);
      if (u >= 'a' && u <= 'z') {
        alpha_mask |= (1u << (u - 'a'));
        if (c == 'r' || c == 'a') has_r_or_a = true;
        continue;
      }
      if (u >= 'A' && u <= 'Z') {
        alpha_mask |= (1u << (u - 'A'));
        if (c == 'A') has_r_or_a = true;
        continue;
      }
      switch (c) {
      case '_': has_underscore = true; break;
      case '[': has_bracket = true; break;
      case '.': has_dot = true; break;
      case '"': has_quote = true; break;
      case '\'': has_squote = true; break;
      case ':': has_colon = true; break;
      case '=': has_eq = true; break;
      case '!': has_bang = true; break;
      case '\n': has_nl = true; break;
      case '@': has_at = true; break;
      case '{': has_lbrace = true; break;
      default: break;
      }
    }
    if (!has_underscore && !has_bracket && !has_dot && !has_quote && !has_colon && !has_bang &&
        !has_nl && !has_r_or_a) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    static constexpr uint32_t kMaskProto = alphaMaskOf("proto");
    static constexpr uint32_t kMaskPrototype = alphaMaskOf("prototype");
    static constexpr uint32_t kMaskCtorProto = alphaMaskOf("constructorprototype");
    static constexpr uint32_t kMaskObjProto = alphaMaskOf("objectprototype");

    // 1. JS Prototype Pollution (`__proto__`, `constructor.prototype`, `[constructor][prototype]`)
    if (has_underscore && (alpha_mask & kMaskProto) == kMaskProto &&
        (has_quote || has_squote || has_bracket || has_dot || has_colon || has_eq) &&
        detail::icontains(input, "__proto__")) {
      verdict.dialect_mask |= kDialectJs;
      verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }
    if ((has_dot || has_bracket || has_quote) && (alpha_mask & kMaskPrototype) == kMaskPrototype) {
      const bool ctor_hit =
          (alpha_mask & kMaskCtorProto) == kMaskCtorProto &&
          (detail::icontains(input, "constructor.prototype") ||
           detail::icontains(input, "constructor[\"prototype\"]") ||
           detail::icontains(input, "constructor['prototype']") ||
           detail::icontains(input, "constructor[prototype]") ||
           detail::icontains(input, "[constructor][prototype]") ||
           detail::icontains(input, "[\"constructor\"][\"prototype\"]") ||
           detail::icontains(input, "['constructor']['prototype']") ||
           (has_quote && detail::icontains(input, "\"constructor\"") &&
            detail::icontains(input, "\"prototype\"")));
      const bool obj_hit =
          !ctor_hit && (alpha_mask & kMaskObjProto) == kMaskObjProto &&
          (detail::icontains(input, "object.prototype.") ||
           detail::icontains(input, "object.prototype[") ||
           detail::icontains(input, "object[\"prototype\"]") ||
           detail::icontains(input, "object['prototype']"));
      if (ctor_hit || obj_hit) {
        verdict.dialect_mask |= kDialectJs;
        verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 93);
        confirmed = true;
      }
    }

    // 2. Java Serialization magic & Fastjson/Jackson/SnakeYAML gadget chains
    static constexpr uint32_t kMaskAced = alphaMaskOf("aced");
    static constexpr uint32_t kMaskRoab = alphaMaskOf("roab");
    const bool has_java_magic =
        has_r_or_a &&
        (((alpha_mask & kMaskRoab) == kMaskRoab && input.find("rO0AB") != std::string_view::npos) ||
         ((alpha_mask & kMaskAced) == kMaskAced && detail::icontains(input, "aced0005")));

    static constexpr uint32_t kMaskApacheColl = alphaMaskOf("orgapachecommonscollections");
    static constexpr uint32_t kMaskJdbcRowSet = alphaMaskOf("comsunrowsetjdbcrowsetimpl");
    static constexpr uint32_t kMaskInitialCtx = alphaMaskOf("javaxnaminginitialcontext");
    static constexpr uint32_t kMaskXalan = alphaMaskOf("comsunorgapachexalan");
    static constexpr uint32_t kMaskBcel = alphaMaskOf("orgapachebcelinternal");
    static constexpr uint32_t kMaskC3p0 = alphaMaskOf("commchangevcp");
    static constexpr uint32_t kMaskType = alphaMaskOf("type");
    static constexpr uint32_t kMaskJava = alphaMaskOf("java");
    const bool has_java_class =
        has_dot &&
        (((alpha_mask & kMaskApacheColl) == kMaskApacheColl &&
          detail::icontains(input, "org.apache.commons.collections")) ||
         ((alpha_mask & kMaskJdbcRowSet) == kMaskJdbcRowSet &&
          detail::icontains(input, "com.sun.rowset.jdbcrowsetimpl")) ||
         ((alpha_mask & kMaskInitialCtx) == kMaskInitialCtx &&
          detail::icontains(input, "javax.naming.initialcontext")) ||
         ((alpha_mask & kMaskXalan) == kMaskXalan &&
          detail::icontains(input, "com.sun.org.apache.xalan")) ||
         ((alpha_mask & kMaskBcel) == kMaskBcel &&
          detail::icontains(input, "org.apache.bcel.internal")) ||
         ((alpha_mask & kMaskC3p0) == kMaskC3p0 &&
          detail::icontains(input, "com.mchange.v2.c3p0")) ||
         (has_bang && (alpha_mask & kMaskJava) == kMaskJava &&
          (detail::icontains(input, "!!javax.script.") ||
           detail::icontains(input, "!!java.net.urlclassloader") ||
           detail::icontains(input, "!!java.lang.processbuilder") ||
           detail::icontains(input, "!!java.lang.runtime"))) ||
         (has_at && has_quote && (alpha_mask & kMaskType) == kMaskType &&
          detail::icontains(input, "\"@type\"") &&
          (detail::icontains(input, "java.") || detail::icontains(input, "javax.") ||
           detail::icontains(input, "com.sun.") || detail::icontains(input, "org.apache.") ||
           detail::icontains(input, "org.springframework.") ||
           detail::icontains(input, "ch.qos.logback."))));
    if (has_java_magic || has_java_class) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstJavaGadget, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 3. PHP Object Serialization grammar: `O:[+]<digits>:"<class>":[+]<digits>:{` or `C:...`
    if (has_colon && has_quote && has_lbrace && matchesPhpSerializedObject(input)) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstPhpObject, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 4. PyYAML / Ruby YAML / Python Pickle unsafe instantiation
    const bool has_yaml = has_bang && (detail::icontains(input, "!!python/object/apply") ||
                                       detail::icontains(input, "!!python/object/new") ||
                                       detail::icontains(input, "!!python/object:") ||
                                       detail::icontains(input, "!!python/name:") ||
                                       detail::icontains(input, "!!python/module:") ||
                                       detail::icontains(input, "!ruby/object:gem::") ||
                                       detail::icontains(input, "!ruby/object:net::writeadapter"));
    const bool has_pickle = has_nl && (detail::icontains(input, "cos\nsystem") ||
                                       detail::icontains(input, "cos\r\nsystem") ||
                                       detail::icontains(input, "cos\npopen") ||
                                       detail::icontains(input, "cposix\nsystem") ||
                                       detail::icontains(input, "cposix\r\nsystem") ||
                                       detail::icontains(input, "cnt\nsystem") ||
                                       detail::icontains(input, "csubprocess\npopen") ||
                                       detail::icontains(input, "cbuiltins\neval") ||
                                       detail::icontains(input, "cbuiltins\nexec") ||
                                       detail::icontains(input, "c__builtin__\neval") ||
                                       detail::icontains(input, "c__builtin__\nexec"));
    if (has_yaml || has_pickle) {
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
   * Strictly checks PHP serialize() object header syntax, including CVE-2016-7124 `+` sign bypass:
   *   `O:[+]<len>:"<classname>":[+]<propcount>:{`  or  `C:[+]<len>:"<classname>":[+]<len>:{`
   */
  [[nodiscard]] static bool matchesPhpSerializedObject(std::string_view s) noexcept {
    for (size_t i = 0; i + 8 < s.size(); ++i) {
      if ((s[i] == 'O' || s[i] == 'C') && s[i + 1] == ':') {
        size_t p = i + 2;
        if (p < s.size() && (s[p] == '+' || s[p] == ' ')) ++p;
        if (p >= s.size() || !detail::isAsciiDigit(s[p])) continue;
        while (p < s.size() && detail::isAsciiDigit(s[p])) ++p;
        if (p + 2 < s.size() && s[p] == ':' && s[p + 1] == '"') {
          p += 2;
          const size_t cls_start = p;
          while (p < s.size() && s[p] != '"' && (p - cls_start) < 128) ++p;
          if (p + 3 < s.size() && s[p] == '"' && s[p + 1] == ':') {
            p += 2;
            if (p < s.size() && (s[p] == '+' || s[p] == ' ')) ++p;
            if (p >= s.size() || !detail::isAsciiDigit(s[p])) continue;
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

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass sound byte-presence pre-gate
    bool has_crlf = false;
    bool has_lbrace = false;
    bool has_rbrace = false;
    bool has_quote = false;
    bool has_dot = false;
    for (char c : input) {
      if (c == '\r' || c == '\n') has_crlf = true;
      else if (c == '{') has_lbrace = true;
      else if (c == '}') has_rbrace = true;
      else if (c == '"') has_quote = true;
      else if (c == '.') has_dot = true;
    }
    if (!has_crlf && !(has_lbrace && has_rbrace) && !has_quote && !has_dot) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // 1. CRLF / HTTP Header Injection & Response Splitting (strictly O(N))
    if (has_crlf) {
      if (const size_t crlf = findCrlfHeaderInjection(input); crlf != std::string_view::npos) {
        verdict.dialect_mask |= kDialectHttpProto;
        verdict.addFlag(kProtoAstCrlfSplitting, static_cast<uint32_t>(crlf),
                        static_cast<uint32_t>(std::min<size_t>(32, input.size() - crlf)));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
    }

    // 2. GraphQL Introspection / Deep Nesting / Alias Batching / Directive / Array Batch DoS
    //    Supports raw (`query { ... }`, `{ a1:login ... }`, `{a{b{c{...}}}}`) AND JSON-wrapped
    //    (`{"query": "{ __schema { ... } }"}`, `[{"query":"..."}, ...]`) while keeping pure
    //    nested JSON objects (`{"query":{"a":...}}`) 0-FP.
    if (has_lbrace && has_rbrace) {
      if (looksLikeGraphQl(input)) {
        inspectGraphQlDocument(input, verdict, score, confirmed);
      } else if (has_quote && input.find("\"query\"") != std::string_view::npos) {
        // Check JSON-wrapped GraphQL `"query": "..."` (only if value is a JSON string, never `{`).
        std::array<char, 2048> gql_buf;
        const size_t gql_len = extractJsonQueryString(input, gql_buf);
        if (gql_len >= 4) {
          const std::string_view gql_doc(gql_buf.data(), gql_len);
          if (looksLikeGraphQl(gql_doc)) {
            inspectGraphQlDocument(gql_doc, verdict, score, confirmed);
          }
        }
        // Check GraphQL JSON array query batching DoS (`[{"query":...}, ...]` >= 10 entries).
        if (countJsonGraphQlBatch(input) >= 10) {
          verdict.dialect_mask |= kDialectGraphQl;
          verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(input.size()));
          score = std::max<uint8_t>(score, 86);
          confirmed = true;
        }
      }
    }

    // 3. JWT Abuse: inspect BOTH raw JSON headers and stack-decoded Base64URL JWT headers (`eyJ*.`)
    //    Requires adjacent `"alg":"none"` key-value (preventing FP on `{"alg":"RS256","compression":"none"}`).
    if (has_quote) {
      inspectJwtHeaderJson(input, verdict, score, confirmed);
    }
    if (has_dot) {
      size_t search = 0;
      for (int jwt_idx = 0; jwt_idx < 4 && search < input.size(); ++jwt_idx) {
        const size_t eyj = input.find("eyJ", search);
        if (eyj == std::string_view::npos) {
          break;
        }
        const size_t dot1 = input.find('.', eyj + 3);
        if (dot1 == std::string_view::npos) {
          break;
        }
        const size_t seg_len = dot1 - eyj;
        if (seg_len >= 8 && seg_len <= 344) {
          std::array<char, 260> decoded{};
          const size_t dlen = decodeBase64Url(input.substr(eyj, seg_len), decoded);
          if (dlen >= 6 && decoded[0] == '{') {
            inspectJwtHeaderJson(std::string_view(decoded.data(), dlen), verdict, score, confirmed);
          }
        }
        search = dot1 + 1;
      }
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
    static constexpr std::array<std::string_view, 11> kInjectedHeaders = {
        "set-cookie:",        "location:",       "content-length:",
        "transfer-encoding:", "content-type:",   "content-disposition:",
        "refresh:",           "x-forwarded-",    "access-control-",
        "http/1.",            "http/2",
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
        // Advance past the entire CRLF run so repeated `\r\n\r\n...` stays strictly O(N).
        i = p - 1;
      }
    }
    return std::string_view::npos;
  }

  /**
   * Matches `"alg" : "none"` (or `'none'`) as an ADJACENT JSON key-value pair so benign JSON
   * like `{"alg":"RS256","compression":"none"}` never false-positives.
   */
  [[nodiscard]] static bool hasJsonAlgNone(std::string_view s) noexcept {
    size_t pos = 0;
    while (pos + 11 <= s.size()) {
      const size_t q = s.find('"', pos);
      if (q == std::string_view::npos || q + 5 > s.size()) {
        break;
      }
      if (detail::iequals(s.substr(q, 5), "\"alg\"")) {
        size_t p = q + 5;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == ':') {
          ++p;
          while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
          if (p + 6 <= s.size() && (s[p] == '"' || s[p] == '\'')) {
            const char vq = s[p];
            if (detail::iequals(s.substr(p + 1, 4), "none") && s[p + 5] == vq) {
              return true;
            }
          }
        }
      }
      pos = q + 1;
    }
    return false;
  }

  static void inspectJwtHeaderJson(std::string_view json, SyntaxVerdict& verdict, uint8_t& score,
                                   bool& confirmed) noexcept {
    if (hasJsonAlgNone(json)) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtAlgNone, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }
    if ((detail::icontains(json, "\"jku\"") || detail::icontains(json, "\"x5u\"")) &&
        detail::icontains(json, "http")) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }
    // Embedded attacker JWK (`{"alg":"RS256","jwk":{"kty":"RSA",...}}`, CVE-2018-0114) or x5c
    if (detail::icontains(json, "\"alg\"") &&
        ((detail::icontains(json, "\"jwk\"") && detail::icontains(json, "\"kty\"")) ||
         (detail::icontains(json, "\"x5c\"") && json.find('[') != std::string_view::npos))) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }
    if (detail::icontains(json, "\"kid\"") &&
        (detail::icontains(json, "../") || detail::icontains(json, "' union ") ||
         detail::icontains(json, "/dev/null") || detail::icontains(json, "||") ||
         detail::icontains(json, "$(") ||
         (detail::icontains(json, "\"alg\"") &&
          (json.find(';') != std::string_view::npos || json.find('|') != std::string_view::npos ||
           json.find('`') != std::string_view::npos)))) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }
  }

  static void inspectGraphQlDocument(std::string_view doc, SyntaxVerdict& verdict, uint8_t& score,
                                     bool& confirmed) noexcept {
    if (detail::icontains(doc, "__schema") || detail::icontains(doc, "__type(")) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlIntrospection, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 84);
      confirmed = true;
    }
    const uint32_t max_depth = measureBraceDepth(doc);
    if (max_depth >= 9) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlDeepNest, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }
    const uint32_t alias_count = countGraphQlAliases(doc);
    if (alias_count >= 7) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 88);
      confirmed = true;
    }
    const uint32_t dir_count = countGraphQlDirectives(doc);
    if (dir_count >= 8) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 86);
      confirmed = true;
    }
  }

  /**
   * Stack-extracts the JSON string value of `"query": "..."` (unescaping `\"`, `\n`, `\t`, `\\`)
   * without heap allocation. Tracks `{`/`}` depth so quotes already unescaped by AutoCanonicalize
   * inside GraphQL arguments (`a1:login(u:"a")`) do not prematurely truncate the query string.
   */
  [[nodiscard]] static size_t extractJsonQueryString(std::string_view s,
                                                     std::array<char, 2048>& out) noexcept {
    size_t pos = 0;
    while ((pos = s.find("\"query\"", pos)) != std::string_view::npos) {
      size_t p = pos + 7;
      while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
      if (p < s.size() && s[p] == ':') {
        ++p;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == '"') {
          ++p;
          size_t out_len = 0;
          int brace_depth = 0;
          while (p < s.size() && out_len < out.size()) {
            if (s[p] == '\\' && p + 1 < s.size()) {
              const char esc = s[p + 1];
              if (esc == 'n' || esc == 'r' || esc == 't') {
                out[out_len++] = ' ';
              } else {
                out[out_len++] = esc;
              }
              p += 2;
              continue;
            }
            if (s[p] == '{') {
              ++brace_depth;
            } else if (s[p] == '}' && brace_depth > 0) {
              --brace_depth;
            } else if (s[p] == '"' && brace_depth == 0) {
              return out_len;
            }
            out[out_len++] = s[p++];
          }
          return out_len;
        }
      }
      pos += 7;
    }
    return 0;
  }

  [[nodiscard]] static uint32_t countJsonGraphQlBatch(std::string_view s) noexcept {
    // Only consider JSON arrays starting with `[` (after optional whitespace).
    size_t start = 0;
    while (start < s.size() && detail::isAsciiSpace(s[start])) ++start;
    if (start >= s.size() || s[start] != '[') {
      return 0;
    }
    uint32_t count = 0;
    size_t pos = start + 1;
    while ((pos = s.find("\"query\"", pos)) != std::string_view::npos) {
      size_t p = pos + 7;
      while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
      if (p < s.size() && s[p] == ':') {
        ++p;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == '"') {
          if (++count >= 10) {
            return count;
          }
        }
      }
      pos += 7;
    }
    return count;
  }

  [[nodiscard]] static uint32_t countGraphQlDirectives(std::string_view s) noexcept {
    uint32_t count = 0;
    bool in_str = false;
    for (size_t i = 0; i + 1 < s.size(); ++i) {
      if (s[i] == '\\' && in_str && i + 1 < s.size()) {
        ++i;
        continue;
      }
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str && s[i] == '@' && detail::isAsciiAlpha(s[i + 1])) {
        if (++count >= 8) {
          return count;
        }
      }
    }
    return count;
  }

  [[nodiscard]] static int base64UrlVal(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
  }

  [[nodiscard]] static size_t decodeBase64Url(std::string_view in,
                                              std::array<char, 260>& out) noexcept {
    uint32_t buf = 0;
    int bits = 0;
    size_t out_len = 0;
    for (char c : in) {
      if (c == '=') break;
      const int v = base64UrlVal(c);
      if (v < 0) return 0;
      buf = (buf << 6) | static_cast<uint32_t>(v);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        if (out_len >= out.size()) return out_len;
        out[out_len++] = static_cast<char>((buf >> bits) & 0xFFu);
      }
    }
    return out_len;
  }

  [[nodiscard]] static bool looksLikeGraphQl(std::string_view s) noexcept {
    // Distinguish GraphQL (including shorthand `{ a1:login ... }` and `{a{b{c...}}}`) from
    // pure JSON objects (`{"query":{"a":{"b":...}}}`): GraphQL selection sets contain `{`
    // immediately followed (after optional whitespace) by an UNQUOTED identifier `[A-Za-z_]`.
    bool has_unquoted_selection = false;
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
      if (!in_str && s[i] == '{') {
        size_t p = i + 1;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && (detail::isAsciiAlpha(s[p]) || s[p] == '_')) {
          has_unquoted_selection = true;
          break;
        }
      }
    }
    return has_unquoted_selection;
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
