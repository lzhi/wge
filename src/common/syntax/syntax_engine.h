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
    return m.intersects(kMask) || (m.test('.') && m.test('(')) || (m.test(';') && m.test('('));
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
    if (!m.isPureAscii()) {
      return true;
    }
    static const detail::FastByteMask kMask = []() {
      detail::FastByteMask b;
      for (char c : std::string_view("\r\n{\".")) {
        b.set(static_cast<uint8_t>(c));
      }
      return b;
    }();
    return m.intersects(kMask) || (m.test('e') && m.test('y') && m.test('J')) ||
           (m.test(':') && m.test('=')) ||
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
      const bool need_raw_mcp =
          (canon_layers == 0) || !raw_mask.isPureAscii() || raw_mask.test('\\') ||
          raw_mask.test('+');
      if (need_raw_mcp && mayMatchMcp(raw_mask, raw_bounded.size())) {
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
        const bool need_raw_mcp =
            (canon_layers == 0) || !raw_mask.isPureAscii() || raw_mask.test('\\') ||
            raw_mask.test('+');
        if (need_raw_mcp && mayMatchMcp(raw_mask, raw_bounded.size())) {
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
      // Bounded single-pass Base64 parameter value unwrapping (stack-only, zero-heap, O(n)):
      // catches attacks smuggled inside Base64 query/form values like `id=MSB1bmlvbi...` or
      // `id=PHNjcmlwdD...` without causing FPs on binary/UUID/JWT tokens (which decode to
      // non-printable bytes or score PureData in AST).
      if (!best.isBreakout() && raw_bounded.size() >= 12 && raw_bounded.size() <= 2048) {
        char b64_buf[1024];
        size_t dec_len = tryDecodeBase64ParamValue(raw_bounded, b64_buf, sizeof(b64_buf));
        if (dec_len == 0 && target != raw_bounded && target.size() >= 12 && target.size() <= 2048) {
          dec_len = tryDecodeBase64ParamValue(target, b64_buf, sizeof(b64_buf));
        }
        if (dec_len >= 6) {
          const std::string_view dec_sv(b64_buf, dec_len);
          const detail::FastByteMask dec_mask = detail::FastByteMask::compute(dec_sv);
          SyntaxVerdict b64_v;
          b64_v.lang = SyntaxLang::Sql;
          auto pickB64 = [&](SyntaxVerdict cand) {
            if (!cand.isBreakout()) return;
            cand.evasion_depth =
                static_cast<uint8_t>(std::min<uint32_t>(16u, cand.evasion_depth + canon_layers + 1u));
            for (uint8_t ei = 0; ei < cand.evidence_count; ++ei) {
              cand.evidence[ei].offset = 0;
              cand.evidence[ei].length =
                  static_cast<uint32_t>(std::min<size_t>(target.size(), 64u));
            }
            if (cand.confidence > b64_v.confidence ||
                (cand.confidence == b64_v.confidence && !b64_v.isBreakout())) {
              b64_v = cand;
            }
          };
          if (mayMatchSql(dec_mask)) pickB64(SqlSyntaxAnalyzer::analyzeInjection(dec_sv, eff_cfg));
          if (mayMatchXss(dec_mask)) pickB64(XssSyntaxAnalyzer::analyze(dec_sv, eff_cfg));
          if (mayMatchShell(dec_mask)) pickB64(CmdSstiSyntaxAnalyzer::analyzeShell(dec_sv, eff_cfg));
          if (mayMatchTemplate(dec_mask)) {
            pickB64(CmdSstiSyntaxAnalyzer::analyzeTemplate(dec_sv, eff_cfg));
          }
          if (mayMatchXxe(dec_mask)) pickB64(XxeSyntaxAnalyzer::analyze(dec_sv, eff_cfg));
          if (mayMatchDeserProto(dec_mask, dec_sv.size())) {
            pickB64(DeserProtoSyntaxAnalyzer::analyze(dec_sv, eff_cfg));
          }
          // Decoded absolute sensitive Unix/Windows LFI path (e.g. `f=L2V0Yy9wYXNzd2Q=` -> `/etc/passwd`)
          if (!b64_v.isBreakout() &&
              (detail::icontains(dec_sv, "/etc/passwd") ||
               detail::icontains(dec_sv, "/etc/shadow") ||
               detail::icontains(dec_sv, "/proc/self/") ||
               detail::icontains(dec_sv, "win.ini") ||
               detail::icontains(dec_sv, "boot.ini") ||
               dec_sv.find("../") != std::string_view::npos ||
               dec_sv.find("..\\") != std::string_view::npos)) {
            SyntaxVerdict lfi_v;
            lfi_v.lang = SyntaxLang::ShellCmd;
            lfi_v.context = ExecutionContext::ConfirmedBreakout;
            lfi_v.confidence = 82;
            lfi_v.evasion_depth =
                static_cast<uint8_t>(std::min<uint32_t>(16u, canon_layers + 1u));
            lfi_v.addFlag(kCmdAstSensitiveTarget, 0,
                          static_cast<uint32_t>(std::min<size_t>(target.size(), 64u)));
            b64_v = lfi_v;
          }
          if (b64_v.isBreakout()) {
            pick(b64_v);
          }
        }
      }
      return best;
    }
    }
  }

  [[nodiscard]] static size_t tryDecodeBase64ParamValue(std::string_view input, char* out,
                                                        size_t out_cap) noexcept {
    // Reject obvious JWTs (`eyJ... . ... . ...`) or multi-word prose immediately.
    if (input.size() < 12 || input.size() > 2048) return 0;
    // Extract value after optional `key=` (only simple identifier key before first `=`)
    std::string_view cand = input;
    const size_t eq = input.find('=');
    if (eq != std::string_view::npos && eq > 0 && eq <= 32) {
      bool valid_key = true;
      for (size_t k = 0; k < eq; ++k) {
        const char kc = input[k];
        if (!detail::isAsciiAlnum(kc) && kc != '_' && kc != '-' && kc != '.') {
          valid_key = false;
          break;
        }
      }
      if (valid_key) {
        cand = input.substr(eq + 1);
        const size_t amp = cand.find('&');
        if (amp != std::string_view::npos) {
          cand = cand.substr(0, amp);
        }
      }
    }
    if (cand.size() < 12 || cand.size() > 1360 || (cand.size() % 4) != 0) return 0;
    if (cand.size() >= 3 && cand[0] == 'e' && cand[1] == 'y' && cand[2] == 'J') {
      // Let JWT/JSON analyzers handle JWTs natively without redundant decode.
      return 0;
    }
    static constexpr int8_t kB64[256] = {
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,62,-1,62,-1,63,
        52,53,54,55,56,57,58,59,60,61,-1,-1,-1,-2,-1,-1,
        -1, 0, 1, 2, 3, 4, 5, 6, 7, 8, 9,10,11,12,13,14,
        15,16,17,18,19,20,21,22,23,24,25,-1,-1,-1,-1,63,
        -1,26,27,28,29,30,31,32,33,34,35,36,37,38,39,40,
        41,42,43,44,45,46,47,48,49,50,51,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,
        -1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1,-1
    };
    size_t out_n = 0;
    size_t printable = 0;
    bool has_meta = false;
    bool has_alpha = false;
    for (size_t i = 0; i < cand.size(); i += 4) {
      const int8_t v0 = kB64[static_cast<uint8_t>(cand[i])];
      const int8_t v1 = kB64[static_cast<uint8_t>(cand[i + 1])];
      const int8_t v2 = kB64[static_cast<uint8_t>(cand[i + 2])];
      const int8_t v3 = kB64[static_cast<uint8_t>(cand[i + 3])];
      if (v0 < 0 || v1 < 0 || v2 == -1 || v3 == -1) return 0;
      if (v2 == -2 && (v3 != -2 || i + 4 != cand.size())) return 0;
      if (v3 == -2 && i + 4 != cand.size()) return 0;
      const uint32_t triple = (static_cast<uint32_t>(v0) << 18) |
                              (static_cast<uint32_t>(v1) << 12) |
                              (static_cast<uint32_t>(v2 == -2 ? 0 : v2) << 6) |
                              static_cast<uint32_t>(v3 == -2 ? 0 : v3);
      const size_t bytes_this = (v2 == -2) ? 1u : (v3 == -2 ? 2u : 3u);
      if (out_n + bytes_this > out_cap) return 0;
      const uint8_t bs[3] = {static_cast<uint8_t>((triple >> 16) & 0xFFu),
                             static_cast<uint8_t>((triple >> 8) & 0xFFu),
                             static_cast<uint8_t>(triple & 0xFFu)};
      for (size_t b = 0; b < bytes_this; ++b) {
        const uint8_t ch = bs[b];
        out[out_n++] = static_cast<char>(ch);
        if ((ch >= 0x20u && ch <= 0x7Eu) || ch == '\t' || ch == '\n' || ch == '\r') {
          ++printable;
          if ((ch >= 'a' && ch <= 'z') || (ch >= 'A' && ch <= 'Z')) has_alpha = true;
          if (ch == '<' || ch == '\'' || ch == '"' || ch == '(' || ch == '/' || ch == ';' ||
              ch == '$' || ch == '{' || ch == ' ') {
            has_meta = true;
          }
        }
      }
    }
    if (out_n < 6 || !has_alpha || !has_meta || printable * 20 < out_n * 19) return 0;
    return out_n;
  }

  static void clampVerdictEvidence(SyntaxVerdict& v, size_t max_len) noexcept {
    const uint32_t cap = static_cast<uint32_t>(max_len);
    for (uint8_t ei = 0; ei < v.evidence_count; ++ei) {
      if (v.evidence[ei].offset >= cap) {
        v.evidence[ei].offset = 0;
        v.evidence[ei].length = std::min<uint32_t>(v.evidence[ei].length, std::min<uint32_t>(cap, 64u));
      } else if (v.evidence[ei].offset + v.evidence[ei].length > cap) {
        v.evidence[ei].length = cap - v.evidence[ei].offset;
      }
    }
  }

  /**
   * Bounded O(n) interior high-density window locator (up to 512KB, zero heap allocation):
   * skips monotonous padding runs (e.g. `'A'*65536 + payload + 'A'*65536`) and returns an
   * `8KB` (`win_bytes`) interior slice centered on the 512B block with highest attack-metacharacter
   * & character-diversity density. Returns empty `string_view` if interior is pure monotonous padding.
   */
  [[nodiscard]] static std::string_view findInteriorAttackWindow(std::string_view raw,
                                                                 size_t win_bytes) noexcept {
    if (raw.size() <= win_bytes * 2 || win_bytes == 0) {
      return {};
    }
    const size_t scan_start = win_bytes / 2;
    const size_t raw_tail_guard = raw.size() - (win_bytes / 2);
    const size_t scan_end = std::min<size_t>(raw_tail_guard, 524288u);
    if (scan_start >= scan_end) {
      return {};
    }

    uint32_t best_score = 0;
    size_t best_pos = 0;
    for (size_t b = scan_start; b < scan_end; b += 512u) {
      const size_t bend = std::min<size_t>(b + 512u, scan_end);
      // Fast monotonous-run skip: check if first/mid/last sample match and verify 64B uniformity
      uint32_t meta_pts = 0;
      uint64_t div_mask = 0;
      for (size_t i = b; i < bend; ++i) {
        const unsigned char uc = static_cast<unsigned char>(raw[i]);
        div_mask |= (1ULL << (uc & 63u));
        switch (raw[i]) {
        case '<':
        case '>':
        case '\'':
        case '"':
        case ';':
        case '(':
        case ')':
        case '{':
        case '}':
        case '[':
        case ']':
        case '$':
        case '`':
        case '|':
        case '%':
        case '\\':
        case '/':
        case ':':
        case '=':
          meta_pts += 4u;
          break;
        default:
          break;
        }
      }
      const uint32_t distinct = static_cast<uint32_t>(__builtin_popcountll(div_mask));
      if (distinct <= 2u && meta_pts == 0u) {
        continue;
      }
      const uint32_t blk_score = meta_pts + (distinct >= 6u ? distinct * 2u : 0u);
      if (blk_score > best_score) {
        best_score = blk_score;
        best_pos = b;
      }
    }
    if (best_score == 0u) {
      return {};
    }
    size_t win_off = (best_pos > 1024u) ? (best_pos - 1024u) : best_pos;
    if (win_off + win_bytes > raw.size()) {
      win_off = raw.size() - win_bytes;
    }
    return raw.substr(win_off, win_bytes);
  }

  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw, SyntaxLang lang = SyntaxLang::Any,
                                             const SyntaxConfig& cfg = {}) {
    if (raw.empty()) {
      SyntaxVerdict empty;
      empty.lang = lang;
      return empty;
    }

    const SyntaxConfig eff_cfg = normalizeConfig(cfg);
    auto evalWindow = [&](std::string_view win) -> SyntaxVerdict {
      if (lang == SyntaxLang::DbSql) {
        return SqlSyntaxAnalyzer::analyzeFullSql(win, eff_cfg);
      }
      std::string_view target = win;
      uint8_t canon_layers = 0;
      CanonicalizeResult canon_holder;
      if (eff_cfg.enable_auto_canonicalize) {
        canon_holder = AutoCanonicalize::canonicalize(win);
        if (canon_holder.modified()) {
          target = canon_holder.view();
          canon_layers =
              static_cast<uint8_t>(std::min<uint32_t>(16u, canon_holder.layers_decoded_));
        }
      }
      const detail::FastByteMask raw_mask = detail::FastByteMask::compute(win);
      const detail::FastByteMask target_mask =
          canon_holder.modified() ? detail::FastByteMask::compute(target) : raw_mask;
      return analyzePreCanonicalized(win, target, canon_layers, raw_mask, target_mask, lang,
                                     eff_cfg);
    };

    const std::string_view head =
        raw.size() > eff_cfg.max_input_bytes ? raw.substr(0, eff_cfg.max_input_bytes) : raw;
    SyntaxVerdict v = evalWindow(head);
    // Head + Tail + Interior High-Density windowing defeats 8KB-512KB leading, trailing, and
    // mid-body padding WAF bypasses in strictly bounded time.
    if (raw.size() > eff_cfg.max_input_bytes && !v.isBreakout()) {
      const std::string_view tail = raw.substr(raw.size() - eff_cfg.max_input_bytes);
      SyntaxVerdict tail_v = evalWindow(tail);
      clampVerdictEvidence(tail_v, head.size());
      if (tail_v.confidence > v.confidence ||
          (tail_v.confidence == v.confidence && tail_v.isBreakout() && !v.isBreakout())) {
        v = tail_v;
      }
      if (!v.isBreakout() && raw.size() > eff_cfg.max_input_bytes * 2) {
        const std::string_view mid = findInteriorAttackWindow(raw, eff_cfg.max_input_bytes);
        if (!mid.empty()) {
          SyntaxVerdict mid_v = evalWindow(mid);
          clampVerdictEvidence(mid_v, head.size());
          if (mid_v.confidence > v.confidence ||
              (mid_v.confidence == v.confidence && mid_v.isBreakout() && !v.isBreakout())) {
            v = mid_v;
          }
        }
      }
    }
    return v;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
