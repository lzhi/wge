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
 * Optional cache of extended AST verdicts (Template / SSRF / MCP) computed during SyntaxEngine
 * analysis so TriEngineDecisionMatrix can reuse them in SemanticScorer without re-scanning.
 */
struct SyntaxExtCache {
  bool has_ssti{false};
  bool has_ssrf{false};
  bool has_mcp{false};
  SyntaxVerdict ssti{};
  SyntaxVerdict ssrf{};
  SyntaxVerdict mcp{};
};

/**
 * Unified facade for WGE's Lightweight AST Syntax Engine.
 *
 * Automatically runs bounded recursive canonicalization (AutoCanonicalize) before dispatching to
 * the target language AST analyzer, keeping a zero-allocation fast path when no decoding trigger
 * bytes are present.
 */
class SyntaxEngine final {
public:
  [[nodiscard]] static SyntaxConfig normalizeConfig(const SyntaxConfig& cfg) noexcept {
    SyntaxConfig out = cfg;
    if (out.max_input_bytes == 0) {
      out.max_input_bytes = 8192;
    }
    return out;
  }

  /**
   * 100%-sound conservative detail::FastByteMask trigger checks per language.
   * Each mask is a proven necessary condition over BOTH baseline and Wave-4 evasion rules.
   */
  [[nodiscard]] static bool mayMatchSql(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("'\"`;()=<>!#$|&*/- \t\n\r")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    return m.intersects(kMask);
  }

  [[nodiscard]] static bool mayMatchXss(const detail::FastByteMask& m) noexcept {
    if (!m.isPureAscii()) {
      return true;
    }
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("<>\"'=:(`$")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    if (m.intersects(kMask)) {
      return true;
    }
    // UTF-7 `<tag` (`+ADw-tag` or `ADw-tag` after `+`->space canonicalization)
    return m.test('-') && (m.test('a') || m.test('A')) && (m.test('d') || m.test('D')) &&
           (m.test('w') || m.test('W'));
  }

  [[nodiscard]] static bool mayMatchShell(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view(";|&`$\n\r></-'\"{\\=")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    if (m.intersects(kMask)) {
      return true;
    }
    return m.test(' ') || m.test('\t');
  }

  [[nodiscard]] static bool mayMatchTemplate(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      b.set('{');
      b.set('<');
      b.set('#');
      b.set('@');
      return b;
    }();
    return m.intersects(kMask) || (m.test('&') && m.test(';')) ||
           (m.test('[') && (m.test('#') || m.test('$'))) ||
           (m.test('$') && m.test('.')) ||
           (m.test('_') && m.test('|'));
  }

  [[nodiscard]] static bool mayMatchSsrf(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      b.set(':');
      b.set('/');
      b.set('.');
      return b;
    }();
    return m.intersects(kMask);
  }

  [[nodiscard]] static bool mayMatchNoSql(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      b.set('$');
      b.set('"');
      b.set('\'');
      return b;
    }();
    return m.intersects(kMask) || (m.test('.') && m.test('('));
  }

  [[nodiscard]] static bool mayMatchXxe(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("<'|/")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    return m.intersects(kMask);
  }

  [[nodiscard]] static bool mayMatchDeserProto(const detail::FastByteMask& m,
                                               size_t len = 16) noexcept {
    if (!m.isPureAscii()) {
      return true;
    }
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("_.[\":!\n0<$('=/")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    if (m.intersects(kMask)) {
      return true;
    }
    // Standalone Java gadget identifiers (`InvokerTransformer`, `ProcessBuilder`, `XMLDecoder`,
    // `ForClosure`) and Base64 serialization/gadget tokens (`KztAAU`, `Cs7QAF`, `cnVudGltZQ`)
    return len >= 8 &&
           (m.test('r') || m.test('R') || m.test('t') || m.test('T') || m.test('A') ||
            m.test('Q') || m.test('U') || m.test('F'));
  }

  [[nodiscard]] static bool mayMatchProtocolAbuse(const detail::FastByteMask& m) noexcept {
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("\r\n{\".")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    return m.intersects(kMask) || (m.test('e') && m.test('y') && m.test('J')) ||
           ((m.test('(') || m.test(')')) &&
            (m.test('*') || m.test('|') || m.test('&') || m.test('=')));
  }

  [[nodiscard]] static bool mayMatchMcp(const detail::FastByteMask& m, size_t len) noexcept {
    if (!m.isPureAscii()) {
      return true;
    }
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("\"<[# \t\n\r./")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    if (m.intersects(kMask)) {
      return true;
    }
    // Single-word stealth directive "exfiltrate" (len >= 10, contains 'x'/'X')
    return len >= 10 && (m.test('x') || m.test('X'));
  }

  [[nodiscard]] static SyntaxVerdict analyzePreCanonicalized(
      std::string_view raw_bounded, std::string_view target, uint8_t canon_layers,
      const detail::FastByteMask& raw_mask, const detail::FastByteMask& target_mask,
      SyntaxLang lang = SyntaxLang::Any, const SyntaxConfig& cfg = {},
      SyntaxExtCache* ext_cache = nullptr) {
    const SyntaxConfig eff_cfg = normalizeConfig(cfg);

    auto attachEvasion = [canon_layers](SyntaxVerdict v) noexcept {
      if (canon_layers > 0) {
        v.evasion_depth =
            static_cast<uint8_t>(std::min<uint32_t>(16u, v.evasion_depth + canon_layers));
        if (v.isBreakout() && v.confidence < 100) {
          v.confidence =
              static_cast<uint8_t>(std::min<uint32_t>(100u, v.confidence + canon_layers * 2u));
        }
      }
      return v;
    };

    switch (lang) {
    case SyntaxLang::Sql: {
      if (!mayMatchSql(target_mask)) {
        SyntaxVerdict empty;
        empty.lang = SyntaxLang::Sql;
        return empty;
      }
      return attachEvasion(SqlSyntaxAnalyzer::analyzeInjection(target, eff_cfg));
    }
    case SyntaxLang::DbSql:
      return SqlSyntaxAnalyzer::analyzeFullSql(raw_bounded, eff_cfg);
    case SyntaxLang::HtmlJs: {
      if (!mayMatchXss(target_mask)) {
        SyntaxVerdict empty;
        empty.lang = SyntaxLang::HtmlJs;
        return empty;
      }
      return attachEvasion(XssSyntaxAnalyzer::analyze(target, eff_cfg));
    }
    case SyntaxLang::ShellCmd: {
      if (!mayMatchShell(target_mask)) {
        SyntaxVerdict empty;
        empty.lang = SyntaxLang::ShellCmd;
        return empty;
      }
      return attachEvasion(CmdSstiSyntaxAnalyzer::analyzeShell(target, eff_cfg));
    }
    case SyntaxLang::Template: {
      SyntaxVerdict raw_v;
      raw_v.lang = SyntaxLang::Template;
      if (mayMatchTemplate(target_mask)) {
        raw_v = CmdSstiSyntaxAnalyzer::analyzeTemplate(target, eff_cfg);
      }
      if (!raw_v.isSuspiciousOrWorse() && canon_layers > 0 && raw_mask.test('+') &&
          mayMatchTemplate(raw_mask)) {
        raw_v = CmdSstiSyntaxAnalyzer::analyzeTemplate(raw_bounded, eff_cfg);
        for (uint8_t ei = 0; ei < raw_v.evidence_count; ++ei) {
          if (raw_v.evidence[ei].offset >= target.size()) {
            raw_v.evidence[ei].offset = 0;
          }
          if (raw_v.evidence[ei].offset + raw_v.evidence[ei].length > target.size()) {
            raw_v.evidence[ei].length =
                static_cast<uint32_t>(target.size() - raw_v.evidence[ei].offset);
          }
        }
      }
      if (ext_cache) {
        ext_cache->has_ssti = true;
        ext_cache->ssti = raw_v;
      }
      return attachEvasion(raw_v);
    }
    case SyntaxLang::SsrfUrl: {
      SyntaxVerdict raw_v;
      raw_v.lang = SyntaxLang::SsrfUrl;
      if (mayMatchSsrf(target_mask)) {
        raw_v = SsrfSyntaxAnalyzer::analyze(target, eff_cfg);
      }
      if (ext_cache) {
        ext_cache->has_ssrf = true;
        ext_cache->ssrf = raw_v;
      }
      return attachEvasion(raw_v);
    }
    case SyntaxLang::NoSql: {
      if (!mayMatchNoSql(target_mask)) {
        SyntaxVerdict empty;
        empty.lang = SyntaxLang::NoSql;
        return empty;
      }
      return attachEvasion(NoSqlSyntaxAnalyzer::analyze(target, eff_cfg));
    }
    case SyntaxLang::Xxe: {
      if (!mayMatchXxe(target_mask)) {
        SyntaxVerdict empty;
        empty.lang = SyntaxLang::Xxe;
        return empty;
      }
      return attachEvasion(XxeSyntaxAnalyzer::analyze(target, eff_cfg));
    }
    case SyntaxLang::DeserProto: {
      SyntaxVerdict v;
      v.lang = SyntaxLang::DeserProto;
      if (mayMatchDeserProto(target_mask, target.size())) {
        v = attachEvasion(DeserProtoSyntaxAnalyzer::analyze(target, eff_cfg));
      }
      if (!v.isBreakout() && !raw_mask.isPureAscii() && raw_mask.test(0x00)) {
        const SyntaxVerdict rv = DeserProtoSyntaxAnalyzer::analyze(raw_bounded, eff_cfg);
        if (rv.confidence > v.confidence) v = rv;
      }
      return v;
    }
    case SyntaxLang::ProtocolAbuse: {
      if (!mayMatchProtocolAbuse(target_mask)) {
        SyntaxVerdict empty;
        empty.lang = SyntaxLang::ProtocolAbuse;
        return empty;
      }
      return attachEvasion(ProtocolAbuseSyntaxAnalyzer::analyze(target, eff_cfg));
    }
    case SyntaxLang::McpJsonRpc: {
      SyntaxVerdict v;
      v.lang = SyntaxLang::McpJsonRpc;
      if (mayMatchMcp(raw_mask, raw_bounded.size())) {
        v = McpSyntaxAnalyzer::analyze(raw_bounded, eff_cfg);
      }
      if (canon_layers > 0 && mayMatchMcp(target_mask, target.size())) {
        SyntaxVerdict v2 = McpSyntaxAnalyzer::analyze(target, eff_cfg);
        v2.evasion_depth =
            static_cast<uint8_t>(std::min<uint32_t>(16u, v2.evasion_depth + canon_layers));
        if (v2.isBreakout() && v2.confidence < 100) {
          v2.confidence =
              static_cast<uint8_t>(std::min<uint32_t>(100u, v2.confidence + canon_layers * 2u));
        }
        if (v2.confidence > v.confidence ||
            (v2.confidence == v.confidence && v2.isBreakout() && !v.isBreakout())) {
          v = v2;
        }
      }
      if (ext_cache) {
        ext_cache->has_mcp = true;
        ext_cache->mcp = v;
      }
      return v;
    }
    case SyntaxLang::Any:
    default: {
      SyntaxVerdict best;
      best.lang = SyntaxLang::Sql;
      if (mayMatchSql(target_mask)) {
        best = attachEvasion(SqlSyntaxAnalyzer::analyzeInjection(target, eff_cfg));
      }
      auto pick = [&](const SyntaxVerdict& cand) {
        if (cand.confidence > best.confidence ||
            (cand.confidence == best.confidence && cand.isBreakout() && !best.isBreakout())) {
          best = cand;
        }
      };
      if (mayMatchXss(target_mask)) {
        pick(attachEvasion(XssSyntaxAnalyzer::analyze(target, eff_cfg)));
      }
      if (mayMatchShell(target_mask)) {
        pick(attachEvasion(CmdSstiSyntaxAnalyzer::analyzeShell(target, eff_cfg)));
      }
      {
        SyntaxVerdict ssti_v;
        ssti_v.lang = SyntaxLang::Template;
        if (mayMatchTemplate(target_mask)) {
          ssti_v = CmdSstiSyntaxAnalyzer::analyzeTemplate(target, eff_cfg);
        }
        if (!ssti_v.isSuspiciousOrWorse() && canon_layers > 0 && raw_mask.test('+') &&
            mayMatchTemplate(raw_mask)) {
          ssti_v = CmdSstiSyntaxAnalyzer::analyzeTemplate(raw_bounded, eff_cfg);
          for (uint8_t ei = 0; ei < ssti_v.evidence_count; ++ei) {
            if (ssti_v.evidence[ei].offset >= target.size()) {
              ssti_v.evidence[ei].offset = 0;
            }
            if (ssti_v.evidence[ei].offset + ssti_v.evidence[ei].length > target.size()) {
              ssti_v.evidence[ei].length =
                  static_cast<uint32_t>(target.size() - ssti_v.evidence[ei].offset);
            }
          }
        }
        if (ssti_v.isSuspiciousOrWorse()) {
          pick(attachEvasion(ssti_v));
        }
        if (ext_cache) {
          ext_cache->has_ssti = true;
          ext_cache->ssti = ssti_v;
        }
      }
      {
        SyntaxVerdict ssrf_v;
        ssrf_v.lang = SyntaxLang::SsrfUrl;
        if (mayMatchSsrf(target_mask)) {
          ssrf_v = SsrfSyntaxAnalyzer::analyze(target, eff_cfg);
          pick(attachEvasion(ssrf_v));
        }
        if (ext_cache) {
          ext_cache->has_ssrf = true;
          ext_cache->ssrf = ssrf_v;
        }
      }
      if (mayMatchNoSql(target_mask)) {
        pick(attachEvasion(NoSqlSyntaxAnalyzer::analyze(target, eff_cfg)));
      }
      if (mayMatchXxe(target_mask)) {
        pick(attachEvasion(XxeSyntaxAnalyzer::analyze(target, eff_cfg)));
      }
      if (mayMatchDeserProto(target_mask, target.size())) {
        pick(attachEvasion(DeserProtoSyntaxAnalyzer::analyze(target, eff_cfg)));
      }
      if (!raw_mask.isPureAscii() && raw_mask.test(0x00)) {
        pick(DeserProtoSyntaxAnalyzer::analyze(raw_bounded, eff_cfg));
      }
      if (mayMatchProtocolAbuse(target_mask)) {
        pick(attachEvasion(ProtocolAbuseSyntaxAnalyzer::analyze(target, eff_cfg)));
      }
      {
        SyntaxVerdict mcp_v;
        mcp_v.lang = SyntaxLang::McpJsonRpc;
        if (mayMatchMcp(raw_mask, raw_bounded.size())) {
          mcp_v = McpSyntaxAnalyzer::analyze(raw_bounded, eff_cfg);
        }
        if (canon_layers > 0 && mayMatchMcp(target_mask, target.size())) {
          SyntaxVerdict decoded_mcp = McpSyntaxAnalyzer::analyze(target, eff_cfg);
          decoded_mcp.evasion_depth = static_cast<uint8_t>(
              std::min<uint32_t>(16u, decoded_mcp.evasion_depth + canon_layers));
          if (decoded_mcp.isBreakout() && decoded_mcp.confidence < 100) {
            decoded_mcp.confidence = static_cast<uint8_t>(
                std::min<uint32_t>(100u, decoded_mcp.confidence + canon_layers * 2u));
          }
          if (decoded_mcp.confidence > mcp_v.confidence ||
              (decoded_mcp.confidence == mcp_v.confidence && decoded_mcp.isBreakout() &&
               !mcp_v.isBreakout())) {
            mcp_v = decoded_mcp;
          }
        }
        if (mcp_v.confidence > 0) {
          pick(mcp_v);
        }
        if (ext_cache) {
          ext_cache->has_mcp = true;
          ext_cache->mcp = mcp_v;
        }
      }
      return best;
    }
    }
  }

  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw, SyntaxLang lang = SyntaxLang::Any,
                                             const SyntaxConfig& cfg = {}) {
    if (raw.empty()) {
      SyntaxVerdict empty;
      empty.lang = lang;
      return empty;
    }

    const SyntaxConfig eff_cfg = normalizeConfig(cfg);
    const std::string_view bounded =
        raw.size() > eff_cfg.max_input_bytes ? raw.substr(0, eff_cfg.max_input_bytes) : raw;

    if (lang == SyntaxLang::DbSql) {
      return SqlSyntaxAnalyzer::analyzeFullSql(bounded, eff_cfg);
    }

    std::string_view target = bounded;
    uint8_t canon_layers = 0;
    CanonicalizeResult canon_holder;
    if (eff_cfg.enable_auto_canonicalize) {
      canon_holder = AutoCanonicalize::canonicalize(bounded);
      if (canon_holder.modified()) {
        target = canon_holder.view();
        canon_layers = static_cast<uint8_t>(std::min<uint32_t>(16u, canon_holder.layers_decoded_));
      }
    }

    const detail::FastByteMask raw_mask = detail::FastByteMask::compute(bounded);
    const detail::FastByteMask target_mask =
        canon_holder.modified() ? detail::FastByteMask::compute(target) : raw_mask;
    return analyzePreCanonicalized(bounded, target, canon_layers, raw_mask, target_mask, lang,
                                   eff_cfg);
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
