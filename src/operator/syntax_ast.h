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

#include <charconv>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>

#include "operator_base.h"

#include "../common/syntax/syntax_engine.h"

namespace Wge {
namespace Operator {

/**
 * First-class SecLang++ operator (`@syntaxAst "<lang>:<threshold>"`) powered by
 * Common::Syntax::SyntaxEngine (dialect-aware bounded AST analyzers + AutoCanonicalize).
 *
 * Languages: any (default), sql, db_sql, xss, cmd, ssti, mcp.
 * Default threshold: 70 (range 0..100).
 * On match, emits an explainable capture string:
 *   "<lang>:<context>:<confidence>:0x<ast_flags>"
 */
class SyntaxAst final : public OperatorBase {
  DECLARE_OPERATOR_NAME(syntaxAst);

public:
  struct ParsedSpec {
    Common::Syntax::SyntaxLang lang_{Common::Syntax::SyntaxLang::Any};
    uint8_t threshold_{70};
    bool valid_{true};
  };

public:
  SyntaxAst(std::string&& literal_value, bool is_not, std::string_view curr_rule_file_path)
      : OperatorBase(std::move(literal_value), is_not) {
    (void)curr_rule_file_path;
    spec_ = parseSpec(literal_value_);
  }

  SyntaxAst(std::unique_ptr<Macro::MacroBase>&& macro, bool is_not,
            std::string_view curr_rule_file_path)
      : OperatorBase(std::move(macro), is_not) {
    (void)curr_rule_file_path;
  }

public:
  static ParsedSpec parseSpec(std::string_view raw) {
    ParsedSpec spec;
    auto trim = [](std::string_view sv) {
      while (!sv.empty() &&
             (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '"' || sv.front() == '\'')) {
        sv.remove_prefix(1);
      }
      while (!sv.empty() &&
             (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '"' || sv.back() == '\'')) {
        sv.remove_suffix(1);
      }
      if (sv.size() >= 2 && sv.front() == '\\' && sv[1] == '"') {
        sv.remove_prefix(2);
      }
      if (sv.size() >= 2 && sv[sv.size() - 2] == '\\' && sv.back() == '"') {
        sv.remove_suffix(2);
      }
      return sv;
    };

    std::string_view s = trim(raw);
    if (s.empty()) {
      return spec;
    }

    auto parseThreshold = [](std::string_view num_sv, uint8_t& out_threshold) -> bool {
      if (num_sv.empty()) {
        return false;
      }
      uint32_t val = 0;
      auto [ptr, ec] = std::from_chars(num_sv.data(), num_sv.data() + num_sv.size(), val);
      if (ec != std::errc{} || ptr != num_sv.data() + num_sv.size()) {
        return false;
      }
      out_threshold = val > 100u ? 100u : static_cast<uint8_t>(val);
      return true;
    };

    std::string_view lang_part = s;
    std::string_view thresh_part;
    const auto colon = s.find(':');
    if (colon != std::string_view::npos) {
      lang_part = trim(s.substr(0, colon));
      thresh_part = trim(s.substr(colon + 1));
    } else {
      uint8_t numeric_threshold = 0;
      if (parseThreshold(lang_part, numeric_threshold)) {
        spec.lang_ = Common::Syntax::SyntaxLang::Any;
        spec.threshold_ = numeric_threshold;
        spec.valid_ = true;
        return spec;
      }
    }

    using Common::Syntax::SyntaxLang;
    using Common::Syntax::detail::iequals;
    if (lang_part.empty() || iequals(lang_part, "any") || iequals(lang_part, "all")) {
      spec.lang_ = SyntaxLang::Any;
    } else if (iequals(lang_part, "sql") || iequals(lang_part, "sqli")) {
      spec.lang_ = SyntaxLang::Sql;
    } else if (iequals(lang_part, "db_sql") || iequals(lang_part, "dbsql")) {
      spec.lang_ = SyntaxLang::DbSql;
    } else if (iequals(lang_part, "xss") || iequals(lang_part, "html") ||
               iequals(lang_part, "htmljs")) {
      spec.lang_ = SyntaxLang::HtmlJs;
    } else if (iequals(lang_part, "cmd") || iequals(lang_part, "cmdi") ||
               iequals(lang_part, "shell")) {
      spec.lang_ = SyntaxLang::ShellCmd;
    } else if (iequals(lang_part, "ssti") || iequals(lang_part, "template")) {
      spec.lang_ = SyntaxLang::Template;
    } else if (iequals(lang_part, "mcp") || iequals(lang_part, "jsonrpc") ||
               iequals(lang_part, "prompt")) {
      spec.lang_ = SyntaxLang::McpJsonRpc;
    } else if (iequals(lang_part, "ssrf") || iequals(lang_part, "url")) {
      spec.lang_ = SyntaxLang::SsrfUrl;
    } else if (iequals(lang_part, "nosql") || iequals(lang_part, "mongo")) {
      spec.lang_ = SyntaxLang::NoSql;
    } else if (iequals(lang_part, "xxe") || iequals(lang_part, "xml") ||
               iequals(lang_part, "xpath")) {
      spec.lang_ = SyntaxLang::Xxe;
    } else if (iequals(lang_part, "deser") || iequals(lang_part, "proto_pollution") ||
               iequals(lang_part, "deserialize")) {
      spec.lang_ = SyntaxLang::DeserProto;
    } else if (iequals(lang_part, "proto") || iequals(lang_part, "crlf") ||
               iequals(lang_part, "graphql") || iequals(lang_part, "jwt")) {
      spec.lang_ = SyntaxLang::ProtocolAbuse;
    } else {
      spec.valid_ = false;
      return spec;
    }

    if (colon != std::string_view::npos && !thresh_part.empty()) {
      if (!parseThreshold(thresh_part, spec.threshold_)) {
        spec.valid_ = false;
        return spec;
      }
    }

    spec.valid_ = true;
    return spec;
  }

  void evaluate(Transaction& t, const Common::Variant& operand, Results& results) const override {
    performComparison<std::string_view, std::string_view>(
        t, operand, literal_value_, results,
        [](Transaction& tx, std::string_view left_operand, std::string_view right_operand,
           Results& results, void* user_data) {
          const auto* obj = reinterpret_cast<const SyntaxAst*>(user_data);
          ParsedSpec active_spec = obj->macro_ ? parseSpec(right_operand) : obj->spec_;
          if (!active_spec.valid_ || left_operand.empty()) {
            results.emplace_back(false);
            return;
          }

          if (tx.evaluationBudget().enabled()) [[unlikely]] {
            const uint64_t cost = 1u + static_cast<uint64_t>(left_operand.size() >> 12);
            if (!tx.evaluationBudget().consume(cost, static_cast<int8_t>(tx.getCurrentPhase())))
                [[unlikely]] {
              results.emplace_back(obj->isNot());
              return;
            }
          }

          const Common::Syntax::SyntaxVerdict verdict =
              Common::Syntax::SyntaxEngine::analyze(left_operand, active_spec.lang_);

          if (verdict.confidence >= active_spec.threshold_) {
            std::string capture = std::format(
                "{}:{}:{}:0x{:x}", Common::Syntax::langName(verdict.lang),
                Common::Syntax::contextName(verdict.context), verdict.confidence,
                verdict.ast_flags);
            std::string_view interned = tx.internString(std::move(capture));
            results.emplace_back(true, interned);
          } else {
            results.emplace_back(false);
          }
        },
        const_cast<SyntaxAst*>(this));
  }

private:
  ParsedSpec spec_;
};

} // namespace Operator
} // namespace Wge
