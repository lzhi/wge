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

    // Fast-path pre-gate: NoSQL operator injection requires `$`, `"script"` (ES painless),
    // or MongoDB JS call (`db.<col>.<op>(` / `this.<prop>.match(`).
    const bool has_dollar = (input.find('$') != std::string_view::npos);
    const bool has_quote = (input.find('"') != std::string_view::npos);
    const bool has_script_key = has_quote && detail::icontains(input, "\"script\"");
    const bool has_dot_paren =
        (input.find('.') != std::string_view::npos && input.find('(') != std::string_view::npos);
    const bool has_semi_paren =
        (input.find(';') != std::string_view::npos && input.find('(') != std::string_view::npos);
    if (!has_dollar && !has_script_key && !has_dot_paren && !has_semi_paren) {
      return verdict;
    }

    const bool has_braces =
        (input.find('{') != std::string_view::npos && input.find('}') != std::string_view::npos);
    uint8_t score = 0;
    bool confirmed = false;

    // 1 & 2. Single-pass case-insensitive MongoDB operator scan strictly in JSON key `"$op":`,
    //        bracket query `[$op]`, unquoted JS object `{ $op: ... }`, or brace-less `$where:`
    //        JS execution operator injection (`true, $where: '1 == 1'`).
    if (has_dollar) {
      uint8_t op_hits = 0;
      size_t pos = 0;
      while ((pos = input.find('$', pos)) != std::string_view::npos) {
        size_t end = pos + 1;
        while (end < input.size() && detail::isAsciiAlpha(input[end]) && (end - pos) <= 16) {
          ++end;
        }
        const size_t tok_len = end - pos;
        if (tok_len >= 3 && tok_len <= 12) {
          const std::string_view op = input.substr(pos, tok_len);
          const OpClass cls = classifyNoSqlOp(op);
          bool is_bracket = false;
          if (cls != OpClass::None &&
              isNoSqlKeyContext(input, pos, end, has_braces, cls == OpClass::Exec, is_bracket)) {
            if (cls == OpClass::Exec) {
              verdict.dialect_mask |= kDialectMongoNoSql;
              verdict.addFlag(kNoSqlAstJsExec, static_cast<uint32_t>(pos),
                              static_cast<uint32_t>(tok_len));
              score = std::max<uint8_t>(score, 95);
              confirmed = true;
            } else {
              ++op_hits;
              verdict.dialect_mask |= kDialectMongoNoSql;
              verdict.addFlag(is_bracket ? kNoSqlAstBracketOperator : kNoSqlAstJsonOperator,
                              static_cast<uint32_t>(pos), static_cast<uint32_t>(tok_len));
            }
          }
        }
        pos = end;
      }
      if (op_hits > 0) {
        score = std::max<uint8_t>(score, op_hits >= 2 ? 92 : 86);
        confirmed = true;
      }
    }

    // 2b. MongoDB server-side JS injection: `db.<col>.(insert|drop|find|remove|update|mapReduce)(`
    //     or `$where` boolean predicate breakout `' && this.<prop>.match(/.../)`
    if (!confirmed && has_dot_paren) {
      auto ifindAscii = [](std::string_view hay, std::string_view needle) noexcept -> size_t {
        if (needle.empty() || needle.size() > hay.size()) return std::string_view::npos;
        for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
          if (detail::istartsWith(hay.substr(i), needle)) return i;
        }
        return std::string_view::npos;
      };
      const size_t db_pos = ifindAscii(input, "db.");
      if (db_pos != std::string_view::npos &&
          (db_pos == 0 || !detail::isAsciiAlnum(input[db_pos - 1]))) {
        size_t p = db_pos + 3;
        while (p < input.size() && (detail::isAsciiAlnum(input[p]) || input[p] == '_')) ++p;
        if (p > db_pos + 3 && p < input.size() && input[p] == '.') {
          const std::string_view method = input.substr(p + 1);
          if (detail::istartsWith(method, "insert(") || detail::istartsWith(method, "drop(") ||
              detail::istartsWith(method, "mapreduce(") || detail::istartsWith(method, "remove(") ||
              detail::istartsWith(method, "find(")) {
            verdict.dialect_mask |= kDialectMongoNoSql;
            verdict.addFlag(kNoSqlAstJsExec, static_cast<uint32_t>(db_pos),
                            static_cast<uint32_t>(std::min<size_t>(input.size() - db_pos, 32)));
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
          }
        }
      }
      if (!confirmed &&
          (input.find("&&") != std::string_view::npos ||
           input.find("||") != std::string_view::npos)) {
        const size_t th = ifindAscii(input, "this.");
        if (th != std::string_view::npos &&
            (th == 0 || !detail::isAsciiAlnum(input[th - 1]))) {
          const size_t mp = ifindAscii(input.substr(th), ".match(/");
          if (mp != std::string_view::npos && mp <= 32) {
            verdict.dialect_mask |= kDialectMongoNoSql;
            verdict.addFlag(kNoSqlAstJsExec, static_cast<uint32_t>(th),
                            static_cast<uint32_t>(mp + 8));
            score = std::max<uint8_t>(score, 90);
            confirmed = true;
          }
        }
      }
    }

    // 2b. JavaScript busy-wait timing-blind NoSQL injection:
    //     e.g. `0;var date=new Date(); do{curDate = new Date();}while(curDate-date<10000)`
    if (!confirmed && input.find('(') != std::string_view::npos &&
        detail::icontains(input, "new date()") && detail::icontains(input, "while(")) {
      verdict.dialect_mask |= kDialectMongoNoSql;
      verdict.addFlag(kNoSqlAstJsExec, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    // 3. Elasticsearch script injection (`"script"` + dangerous runtime/exec primitives)
    if (has_script_key &&
        (detail::icontains(input, "runtime") || detail::icontains(input, "processbuilder") ||
         detail::icontains(input, "java.lang.") || detail::icontains(input, "java.io.") ||
         detail::icontains(input, "javax.script.") || detail::icontains(input, "exec(") ||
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
  enum class OpClass : uint8_t { None = 0, Query = 1, Exec = 2 };

  [[nodiscard]] static OpClass classifyNoSqlOp(std::string_view op) noexcept {
    // op starts with '$' and has length 3..12.
    switch (op.size()) {
    case 3:
      if (detail::iequals(op, "$ne") || detail::iequals(op, "$gt") ||
          detail::iequals(op, "$lt") || detail::iequals(op, "$eq") ||
          detail::iequals(op, "$in") || detail::iequals(op, "$or")) {
        return OpClass::Query;
      }
      break;
    case 4:
      if (detail::iequals(op, "$gte") || detail::iequals(op, "$lte") ||
          detail::iequals(op, "$nin") || detail::iequals(op, "$and") ||
          detail::iequals(op, "$nor") || detail::iequals(op, "$not") ||
          detail::iequals(op, "$out") || detail::iequals(op, "$set")) {
        return OpClass::Query;
      }
      break;
    case 5:
      if (detail::iequals(op, "$expr") || detail::iequals(op, "$type")) {
        return OpClass::Query;
      }
      break;
    case 6:
      if (detail::iequals(op, "$where")) {
        return OpClass::Exec;
      }
      if (detail::iequals(op, "$regex") || detail::iequals(op, "$merge") ||
          detail::iequals(op, "$unset")) {
        return OpClass::Query;
      }
      break;
    case 7:
      if (detail::iequals(op, "$exists") || detail::iequals(op, "$lookup")) {
        return OpClass::Query;
      }
      break;
    case 8:
      if (detail::iequals(op, "$comment")) {
        return OpClass::Query;
      }
      break;
    case 9:
      if (detail::iequals(op, "$function")) {
        return OpClass::Exec;
      }
      break;
    case 10:
      if (detail::iequals(op, "$elemmatch")) {
        return OpClass::Query;
      }
      break;
    case 11:
      if (detail::iequals(op, "$jsonschema")) {
        return OpClass::Query;
      }
      break;
    case 12:
      if (detail::iequals(op, "$accumulator")) {
        return OpClass::Exec;
      }
      break;
    default:
      break;
    }
    return OpClass::None;
  }

  /**
   * Verifies `$op` at [pos, end) appears strictly as a JSON object key (`"$op" :`),
   * HTTP query bracket key (`[$op]`), or unquoted JS object key (`{ $op: ... }` or
   * brace-less `$where: ...` / `, $comment: ...`), preventing false positives on currency or prose.
   */
  [[nodiscard]] static bool isNoSqlKeyContext(std::string_view input, size_t pos, size_t end,
                                              bool has_braces, bool is_exec_op,
                                              bool& out_is_bracket) noexcept {
    out_is_bracket = false;
    // Form A: JSON key `"$op" :` or `'$op' :`
    if (pos > 0 && end < input.size() &&
        ((input[pos - 1] == '"' && input[end] == '"') ||
         (input[pos - 1] == '\'' && input[end] == '\''))) {
      size_t p = end + 1;
      while (p < input.size() && detail::isAsciiSpace(input[p])) ++p;
      if (p < input.size() && input[p] == ':') {
        return true;
      }
    }
    // Form B: Query bracket notation `field[$ne]=1` or `[$ne]`
    if (pos > 0 && end < input.size() && input[pos - 1] == '[' && input[end] == ']') {
      out_is_bracket = true;
      return true;
    }
    // Form C: Unquoted JS object literal `{ $ne: null }` OR brace-less JS exec operator `$where:`
    const bool allow_unquoted = has_braces || is_exec_op ||
                                (input.find('}') != std::string_view::npos);
    if (allow_unquoted && end < input.size()) {
      const bool valid_prev = (pos == 0) || input[pos - 1] == '{' || input[pos - 1] == ',' ||
                              input[pos - 1] == ';' || detail::isAsciiSpace(input[pos - 1]);
      if (valid_prev) {
        size_t p = end;
        while (p < input.size() && detail::isAsciiSpace(input[p])) ++p;
        if (p < input.size() && input[p] == ':') {
          return true;
        }
      }
    }
    return false;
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
                                (input.find('"') != std::string_view::npos) ||
                                (input.find('|') != std::string_view::npos) ||
                                (input.find("//") != std::string_view::npos) ||
                                (input.find("::") != std::string_view::npos);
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

      // 2. Parameter entity XXE: `<!ENTITY [ws] % name ...>` or `%name;` inside DOCTYPE subset
      if ((has_entity && hasParamEntityDecl(input)) ||
          (has_doctype && hasParamEntityRefInDoctype(input))) {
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

      // 5. XInclude (any namespace prefix bound to 2001/XInclude or `<xi:include`), XSLT,
      //    `<?import implementation="...">`, and XML Data Island `<xml src="...">` external fetch
      if (detail::icontains(input, "href=") &&
          (detail::icontains(input, "<xi:include") ||
           (detail::icontains(input, ":include") &&
            detail::icontains(input, "2001/xinclude")))) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXinclude, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
      }
      if ((detail::icontains(input, "<xsl:") &&
           (detail::icontains(input, "document(") || detail::icontains(input, "system-property(") ||
            detail::icontains(input, "unparsed-text(") ||
            detail::icontains(input, "php:function(") ||
            detail::icontains(input, "<xsl:import") ||
            detail::icontains(input, "<xsl:include"))) ||
          (detail::icontains(input, "<?import") && detail::icontains(input, "implementation=")) ||
          (detail::icontains(input, "<xml") && detail::icontains(input, "src=") &&
           (detail::icontains(input, "datasrc=") || detail::icontains(input, "http://") ||
            detail::icontains(input, "https://")))) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXinclude, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
    }

    // 6. XPath injection breakout (`'] | //user/*`, `count(//*)`, `count(/child::node())`,
    //    `' or name()='`, `' and count(/*)=1`)
    if (has_xpath_char) {
      const bool has_xpath_axis =
          input.find("::") != std::string_view::npos &&
          (detail::icontains(input, "/child::") || detail::icontains(input, "/descendant::") ||
           detail::icontains(input, "/ancestor::") || detail::icontains(input, "/parent::") ||
           detail::icontains(input, "/following::") ||
           detail::icontains(input, "/following-sibling::") ||
           detail::icontains(input, "/preceding::"));
      const bool has_quote_xpath_fn =
          (input.find('\'') != std::string_view::npos ||
           input.find('"') != std::string_view::npos) &&
          (detail::icontains(input, " or ") || detail::icontains(input, " and ")) &&
          (detail::icontains(input, "count(") || detail::icontains(input, "string-length(") ||
           detail::icontains(input, "name()=") || detail::icontains(input, "local-name(") ||
           detail::icontains(input, "position()=") || detail::icontains(input, "substring(") ||
           detail::icontains(input, "contains(../") ||
           detail::icontains(input, "starts-with(../") ||
           detail::icontains(input, "contains(//") ||
           detail::icontains(input, "starts-with(//"));
      if ((detail::icontains(input, "| //") || detail::icontains(input, "|//") ||
           detail::icontains(input, "']|") || detail::icontains(input, "\"]|")) &&
          (input.find('*') != std::string_view::npos ||
           detail::icontains(input, "user") || detail::icontains(input, "pass") ||
           detail::icontains(input, "node()") || detail::icontains(input, "text()"))) {
        verdict.dialect_mask |= kDialectXmlDtd;
        verdict.addFlag(kXxeAstXpathBreakout, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      } else if (has_xpath_axis || has_quote_xpath_fn ||
                 detail::icontains(input, "count(//") ||
                 detail::icontains(input, "string-length(//") ||
                 detail::icontains(input, "string(//") ||
                 detail::icontains(input, "substring(//") ||
                 detail::icontains(input, "starts-with(//") ||
                 detail::icontains(input, "contains(//") ||
                 detail::icontains(input, "normalize-space(//") ||
                 detail::icontains(input, "local-name(//") ||
                 (detail::icontains(input, "//") && detail::icontains(input, "/text()="))) {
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

  /**
   * Detects parameter entity references `%name;` inside a `<!DOCTYPE ... [ ... ]>` internal
   * subset (e.g. `<!DOCTYPE r [ %xxe; ]>`), even when the entity declaration is external or split.
   */
  [[nodiscard]] static bool hasParamEntityRefInDoctype(std::string_view s) noexcept {
    const size_t lb = s.find('[');
    if (lb == std::string_view::npos) {
      return false;
    }
    const size_t rb = s.find(']', lb + 1);
    const size_t limit = (rb == std::string_view::npos) ? s.size() : rb;
    for (size_t i = lb + 1; i + 2 < limit; ++i) {
      if (s[i] == '%' && (detail::isAsciiAlpha(s[i + 1]) || s[i + 1] == '_')) {
        size_t p = i + 2;
        while (p < limit && (detail::isAsciiAlnum(s[p]) || s[p] == '_' || s[p] == '-' ||
                             s[p] == '.')) {
          ++p;
        }
        if (p < limit && s[p] == ';') {
          return true;
        }
      }
    }
    return false;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
