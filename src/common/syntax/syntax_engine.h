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
#include <string_view>

#include "../auto_canonicalize.h"
#include "cmd_ssti_syntax_analyzer.h"
#include "deser_proto_syntax_analyzer.h"
#include "mcp_syntax_analyzer.h"
#include "nosql_xxe_syntax_analyzer.h"
#include "sql_syntax_analyzer.h"
#include "ssrf_syntax_analyzer.h"
#include "syntax_types.h"
#include "xss_syntax_analyzer.h"

namespace Wge {
namespace Common {
namespace Syntax {

/**
 * Unified facade for WGE's Lightweight AST Syntax Engine.
 *
 * Automatically runs bounded recursive canonicalization (AutoCanonicalize) before dispatching to
 * the target language AST analyzer, keeping a zero-allocation fast path when no decoding trigger
 * bytes are present.
 */
class SyntaxEngine final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw, SyntaxLang lang = SyntaxLang::Any,
                                             const SyntaxConfig& cfg = {}) {
    if (raw.empty()) {
      SyntaxVerdict empty;
      empty.lang = lang;
      return empty;
    }

    const std::string_view bounded =
        raw.size() > cfg.max_input_bytes ? raw.substr(0, cfg.max_input_bytes) : raw;

    // For MCP steganography, inspect raw bytes first so UTF-8 invisible chars aren't lost.
    if (lang == SyntaxLang::McpJsonRpc) {
      SyntaxVerdict v = McpSyntaxAnalyzer::analyze(bounded, cfg);
      if (cfg.enable_auto_canonicalize) {
        auto canon = AutoCanonicalize::canonicalize(bounded);
        if (canon.modified()) {
          SyntaxVerdict v2 = McpSyntaxAnalyzer::analyze(canon.view(), cfg);
          v2.evasion_depth = static_cast<uint8_t>(
              std::min<uint32_t>(16u, v2.evasion_depth + canon.layers_decoded_));
          if (v2.confidence > v.confidence) {
            return v2;
          }
        }
      }
      return v;
    }

    std::string_view target = bounded;
    uint8_t canon_layers = 0;
    CanonicalizeResult canon_holder;
    if (cfg.enable_auto_canonicalize && lang != SyntaxLang::DbSql) {
      canon_holder = AutoCanonicalize::canonicalize(bounded);
      if (canon_holder.modified()) {
        target = canon_holder.view();
        canon_layers = static_cast<uint8_t>(std::min<uint32_t>(16u, canon_holder.layers_decoded_));
      }
    }

    auto attachEvasion = [canon_layers](SyntaxVerdict v) noexcept {
      if (canon_layers > 0) {
        v.evasion_depth = static_cast<uint8_t>(std::min<uint32_t>(16u, v.evasion_depth + canon_layers));
        if (v.isBreakout() && v.confidence < 100) {
          v.confidence = static_cast<uint8_t>(std::min<uint32_t>(100u, v.confidence + canon_layers * 2u));
        }
      }
      return v;
    };

    switch (lang) {
    case SyntaxLang::Sql:
      return attachEvasion(SqlSyntaxAnalyzer::analyzeInjection(target, cfg));
    case SyntaxLang::DbSql:
      return SqlSyntaxAnalyzer::analyzeFullSql(bounded, cfg);
    case SyntaxLang::HtmlJs:
      return attachEvasion(XssSyntaxAnalyzer::analyze(target, cfg));
    case SyntaxLang::ShellCmd:
      return attachEvasion(CmdSstiSyntaxAnalyzer::analyzeShell(target, cfg));
    case SyntaxLang::Template:
      return attachEvasion(CmdSstiSyntaxAnalyzer::analyzeTemplate(target, cfg));
    case SyntaxLang::SsrfUrl:
      return attachEvasion(SsrfSyntaxAnalyzer::analyze(target, cfg));
    case SyntaxLang::NoSql:
      return attachEvasion(NoSqlSyntaxAnalyzer::analyze(target, cfg));
    case SyntaxLang::Xxe:
      return attachEvasion(XxeSyntaxAnalyzer::analyze(target, cfg));
    case SyntaxLang::DeserProto:
      return attachEvasion(DeserProtoSyntaxAnalyzer::analyze(target, cfg));
    case SyntaxLang::ProtocolAbuse:
      return attachEvasion(ProtocolAbuseSyntaxAnalyzer::analyze(target, cfg));
    case SyntaxLang::Any:
    default: {
      SyntaxVerdict best = attachEvasion(SqlSyntaxAnalyzer::analyzeInjection(target, cfg));
      auto pick = [&](const SyntaxVerdict& cand) {
        if (cand.confidence > best.confidence ||
            (cand.confidence == best.confidence && cand.isBreakout() && !best.isBreakout())) {
          best = cand;
        }
      };
      pick(attachEvasion(XssSyntaxAnalyzer::analyze(target, cfg)));
      pick(attachEvasion(CmdSstiSyntaxAnalyzer::analyzeShell(target, cfg)));
      pick(attachEvasion(CmdSstiSyntaxAnalyzer::analyzeTemplate(target, cfg)));
      pick(attachEvasion(SsrfSyntaxAnalyzer::analyze(target, cfg)));
      pick(attachEvasion(NoSqlSyntaxAnalyzer::analyze(target, cfg)));
      pick(attachEvasion(XxeSyntaxAnalyzer::analyze(target, cfg)));
      pick(attachEvasion(DeserProtoSyntaxAnalyzer::analyze(target, cfg)));
      pick(attachEvasion(ProtocolAbuseSyntaxAnalyzer::analyze(target, cfg)));
      pick(McpSyntaxAnalyzer::analyze(bounded, cfg));
      return best;
    }
    }
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
