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
 * Zero-heap-allocation NoSQL Injection (MongoDB / Elasticsearch / Redis) Structural Analyzer.
 *
 * Detects:
 * - JSON key operator injection (`{"$ne": null}`, `{"$gt": ""}`, `{"$regex": ".*"}`, `{"$expr": ...}`)
 * - Bracket query-param operator smuggling (`username[$ne]=admin`, `password[$regex]=^a`)
 * - Server-side JS execution in `$where` / `$function` / `$accumulator`
 * - Elasticsearch painless/MVEL script injection (`"script":{"source":"..."Runtime...}`)
 * Rejects benign currency strings (`"$19.99"`, `"price is $50"`) and normal JSON objects cleanly.
 */
class NoSqlSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::NoSql;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Fast-path pre-gate: NoSQL operator injection requires `$` or `"script"` (ES painless)
    const bool has_dollar = (input.find('$') != std::string_view::npos);
    const bool has_quote = (input.find('"') != std::string_view::npos);
    const bool has_script_key = has_quote && detail::icontains(input, "\"script\"");
    if (!has_dollar && !has_script_key) {
      return verdict;
    }

    const bool has_braces =
        (input.find('{') != std::string_view::npos && input.find('}') != std::string_view::npos);
    uint8_t score = 0;
    bool confirmed = false;

    // 1. High-risk MongoDB server-side JS execution operators ($where, $function, $accumulator)
    if (has_dollar) {
      static constexpr std::array<std::string_view, 3> kExecOps = {"$where", "$function",
                                                                    "$accumulator"};
      for (std::string_view op : kExecOps) {
        if (const size_t pos = findNoSqlOperatorKey(input, op, has_braces);
            pos != std::string_view::npos) {
          verdict.dialect_mask |= kDialectMongoNoSql;
          verdict.addFlag(kNoSqlAstJsExec, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(op.size()));
          score = std::max<uint8_t>(score, 95);
          confirmed = true;
        }
      }

      // 2. MongoDB comparison/logical/evaluation/pipeline/mutation operators strictly in JSON key
      //    `"$op":`, bracket query syntax `[$op]`, or unquoted JS object `{ $op: ... }`
      static constexpr std::array<std::string_view, 21> kQueryOps = {
          "$ne",       "$gt",     "$gte",    "$lt",     "$lte",   "$in",     "$nin",
          "$regex",    "$exists", "$expr",   "$or",     "$and",   "$nor",    "$not",
          "$lookup",   "$merge",  "$out",    "$set",    "$unset", "$elemMatch", "$type",
      };
      uint8_t op_hits = 0;
      for (std::string_view op : kQueryOps) {
        if (const size_t pos = findNoSqlOperatorKey(input, op, has_braces);
            pos != std::string_view::npos) {
          ++op_hits;
          verdict.dialect_mask |= kDialectMongoNoSql;
          const bool is_bracket = (pos > 0 && input[pos - 1] == '[');
          verdict.addFlag(is_bracket ? kNoSqlAstBracketOperator : kNoSqlAstJsonOperator,
                          static_cast<uint32_t>(pos), static_cast<uint32_t>(op.size()));
        }
      }
      if (op_hits > 0) {
        score = std::max<uint8_t>(score, op_hits >= 2 ? 92 : 86);
        confirmed = true;
      }
    }

    // 3. Elasticsearch script injection (`"script"` + dangerous runtime/exec primitives)
    if (has_script_key &&
        (detail::icontains(input, "runtime") || detail::icontains(input, "processbuilder") ||
         detail::icontains(input, "java.lang.") || detail::icontains(input, "exec(") ||
         detail::icontains(input, "getclass"))) {
      verdict.dialect_mask |= kDialectMongoNoSql;
      verdict.addFlag(kNoSqlAstElasticScript, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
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
   * Matches `$op` ONLY when it appears as a structural JSON object key (`"$op" :`),
   * HTTP query bracket key (`[$op]`), or unquoted JS object key (`{ $op: ... }`),
   * preventing false positives on currency or prose.
   */
  [[nodiscard]] static size_t findNoSqlOperatorKey(std::string_view input,
                                                   std::string_view op,
                                                   bool has_braces) noexcept {
    size_t pos = 0;
    while ((pos = input.find(op, pos)) != std::string_view::npos) {
      const size_t after = pos + op.size();
      // Form A: JSON key `"$ne" :` or `'$ne' :`
      if (pos > 0 && after < input.size() &&
          ((input[pos - 1] == '"' && input[after] == '"') ||
           (input[pos - 1] == '\'' && input[after] == '\''))) {
        size_t p = after + 1;
        while (p < input.size() && detail::isAsciiSpace(input[p])) ++p;
        if (p < input.size() && input[p] == ':') {
          return pos;
        }
      }
      // Form B: Query bracket notation `field[$ne]=1` or `[$ne]`
      if (pos > 0 && after < input.size() && input[pos - 1] == '[' && input[after] == ']') {
        return pos;
      }
      // Form C: Unquoted JS object literal `{ $ne: null, $gt: '' }`
      if (has_braces && pos > 0 && after < input.size()) {
        const char prev = input[pos - 1];
        if (prev == '{' || prev == ',' || detail::isAsciiSpace(prev)) {
          size_t p = after;
          while (p < input.size() && detail::isAsciiSpace(input[p])) ++p;
          if (p < input.size() && input[p] == ':') {
            return pos;
          }
        }
      }
      pos = after;
    }
    return std::string_view::npos;
  }
};

/**
 * Zero-heap-allocation XXE (XML External Entity) & XPath Injection Structural Analyzer.
 *
 * Detects:
 * - XML External Entity declarations (`<!ENTITY ... SYSTEM/PUBLIC ...>`)
 * - Parameter entity exfiltration (`<!ENTITY % xxe ...>`, `%xxe;`)
 * - DTD Billion Laughs / recursive entity expansion (`<!DOCTYPE` + multiple `<!ENTITY`)
 * - XInclude (`<xi:include ... href=...>`) & XSLT dangerous document()/system-property()
 * - XPath authentication/boolean breakout (boolean union, wildcard path, count predicates)
 */
class XxeSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::Xxe;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    const bool has_xml_angle = (input.find('<') != std::string_view::npos);
    const bool has_xpath_char = (input.find('\'') != std::string_view::npos) ||
                                (input.find('|') != std::string_view::npos) ||
                                (input.find("//") != std::string_view::npos);
    if (!has_xml_angle && !has_xpath_char) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    if (has_xml_angle) {
      const bool has_bang = (input.find("<!") != std::string_view::npos);
      const bool has_doctype = has_bang && detail::icontains(input, "<!doctype");
      const bool has_entity = has_bang && detail::icontains(input, "<!entity");
      const bool has_system_or_public =
          (has_doctype || has_entity) &&
          (hasXmlKeywordWithWs(input, "system") || hasXmlKeywordWithWs(input, "public"));

      // 1. Classic & Blind XXE: <!ENTITY ... SYSTEM / PUBLIC ...> (tab/newline whitespace safe)
      if (has_entity && has_system_or_public) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstExternalEntity, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 97);
        confirmed = true;
      }

      // 2. Parameter entity XXE: <!ENTITY [ws] % name ...>
      if (has_entity && hasParamEntityDecl(input)) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstParamEntity, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 96);
        confirmed = true;
      }

      // 3. External DTD fetch: <!DOCTYPE root SYSTEM "http://...">
      if (has_doctype && has_system_or_public) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstExternalDtd, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
      }

      // 4. Billion Laughs / Entity Bomb: <!DOCTYPE + >= 3 <!ENTITY declarations
      if (has_doctype && has_entity) {
        uint32_t entity_count = 0;
        size_t pos = 0;
        while (pos < input.size() && entity_count < 8) {
          if (detail::istartsWith(input.substr(pos), "<!entity")) {
            ++entity_count;
            pos += 8;
          } else {
            ++pos;
          }
        }
        if (entity_count >= 3) {
          verdict.dialect_mask |= kDialectXmlDtd;
          verdict.addFlag(kXxeAstEntityExpansion, 0, static_cast<uint32_t>(input.size()));
          score = std::max<uint8_t>(score, 94);
          confirmed = true;
        }
      }

      // 5. XInclude (any namespace prefix bound to 2001/XInclude or `<xi:include`) & XSLT
      if (detail::icontains(input, "href=") &&
          (detail::icontains(input, "<xi:include") ||
           (detail::icontains(input, ":include") &&
            detail::icontains(input, "2001/xinclude")))) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXinclude, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
      }
      if (detail::icontains(input, "<xsl:") &&
          (detail::icontains(input, "document(") || detail::icontains(input, "system-property("))) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXinclude, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
    }

    // 6. XPath injection breakout (`'] | //user/*`, `count(//*)`, `string-length(//password)`)
    if (has_xpath_char) {
      if ((detail::icontains(input, "| //") || detail::icontains(input, "|//") ||
           detail::icontains(input, "']|") || detail::icontains(input, "\"]|")) &&
          (input.find('*') != std::string_view::npos ||
           detail::icontains(input, "user") || detail::icontains(input, "pass") ||
           detail::icontains(input, "node()") || detail::icontains(input, "text()"))) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXpathBreakout, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      } else if (detail::icontains(input, "count(//") ||
                 detail::icontains(input, "string-length(//") ||
                 detail::icontains(input, "substring(//")) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXpathBreakout, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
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
  [[nodiscard]] static bool hasXmlKeywordWithWs(std::string_view s,
                                                std::string_view kw) noexcept {
    if (s.size() < kw.size() + 2) {
      return false;
    }
    const char first = detail::toLowerAscii(kw[0]);
    for (size_t i = 1; i + kw.size() < s.size(); ++i) {
      if (detail::toLowerAscii(s[i]) == first && detail::isAsciiSpace(s[i - 1]) &&
          detail::iequals(s.substr(i, kw.size()), kw)) {
        const char after = s[i + kw.size()];
        if (detail::isAsciiSpace(after) || after == '"' || after == '\'') {
          return true;
        }
      }
    }
    return false;
  }

  [[nodiscard]] static bool hasParamEntityDecl(std::string_view s) noexcept {
    for (size_t i = 0; i + 9 < s.size(); ++i) {
      if (s[i] == '<' && s[i + 1] == '!' && detail::istartsWith(s.substr(i), "<!entity")) {
        size_t p = i + 8;
        if (p < s.size() && detail::isAsciiSpace(s[p])) {
          while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
          if (p < s.size() && s[p] == '%') {
            return true;
          }
        }
      }
    }
    return false;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
