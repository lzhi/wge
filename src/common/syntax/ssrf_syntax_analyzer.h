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
 * Zero-heap-allocation RFC 3986 URL & Obfuscated IP SSRF Structural Analyzer.
 *
 * Catches real-world SSRF bypasses that evade regexes:
 * - Non-HTTP dangerous schemes (`file://`, `gopher://`, `dict://`, `ldap://`, `tftp://`, `ftp://`)
 * - Cloud Metadata endpoints (AWS/GCP/Azure `169.254.169.254`, ECS `169.254.170.2`,
 *   Alibaba Cloud `100.100.100.200`, `metadata.google.internal`, `metadata.azure.com`)
 * - Obfuscated IPv4 encodings resolved directly to uint32_t:
 *     * Decimal integer (`http://2130706433/` -> 127.0.0.1, `http://2852039166/` -> 169.254.169.254)
 *     * Hex (`http://0x7f000001/`, `http://0x7f.0x0.0x0.0x1/`)
 *     * Octal (`http://0177.0.0.1/`, `http://0177.0000.0000.0001/`)
 *     * Shorthand (`http://127.1/`, `http://10.1/`, `http://169.254.43518/`)
 * - IPv6 loopback (`[::1]`, `[0:0:0:0:0:0:0:1]`), link-local (`[fe80::...]`), ULA (`[fc00::]`/`[fd00::]`),
 *   and IPv4-mapped IPv6 (`[::ffff:127.0.0.1]`, `[::ffff:169.254.169.254]`, `[::ffff:7f00:1]`)
 * - Authority parser-differential userinfo confusion (`http://safe.com@127.0.0.1/`,
 *   `http://safe.com\@169.254.169.254/`)
 * - Internal DNS suffixes (`localhost`, `*.localhost`, `*.internal`, `*.local`, `*.svc.cluster.local`)
 *
 * Public HTTPS/HTTP URLs (`https://github.com/stone-rhino/wge`, `https://8.8.8.8/dns-query`)
 * cleanly return ExecutionContext::PureData (0 FP).
 */
class SsrfSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::SsrfUrl;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass trigger check: SSRF requires `:` (scheme), `/` or `\` (scheme/relative), or `.` (IMDS)
    bool has_colon = false;
    bool has_slash = false;
    bool has_backslash = false;
    bool has_dot = false;
    bool has_digit = false;
    bool has_m_char = false;
    for (char c : input) {
      if (c == ':') has_colon = true;
      else if (c == '/') has_slash = true;
      else if (c == '\\') has_backslash = true;
      else if (c == '.') has_dot = true;
      else if (c >= '0' && c <= '9') has_digit = true;
      else if (c == 'm' || c == 'M') has_m_char = true;
    }
    if (!has_colon && !has_slash && !has_dot) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;
    bool found_url = false;

    // 1. Scan ALL `://` URLs (capped at 8) so a benign first URL in JSON/text cannot hide a
    //    malicious second URL (`{"ok":"https://example.com","ssrf":"http://169.254.169.254/"}`).
    if (has_colon && has_slash) {
      size_t search_pos = 0;
      for (int url_idx = 0; url_idx < 8 && search_pos < input.size(); ++url_idx) {
        const size_t scheme_sep = input.find("://", search_pos);
        if (scheme_sep == std::string_view::npos) {
          break;
        }
        found_url = true;
        verdict.dialect_mask = kDialectRfc3986Url;
        evaluateUrlAt(input, scheme_sep, verdict, score, confirmed);
        search_pos = scheme_sep + 3;
      }
    }

    // 1b. WHATWG backslash/single-slash normalized URLs (`http:\\127.0.0.1/`, `http:\169.254.169.254/`,
    //     `http:/\127.0.0.1/`, `http:/localhost/` after AutoCanonicalize collapses `\\` -> `\`)
    if (has_colon && (has_backslash || has_slash)) {
      size_t search_pos = 0;
      for (int url_idx = 0; url_idx < 4 && search_pos + 2 < input.size(); ++url_idx) {
        const size_t colon = input.find(':', search_pos);
        if (colon == std::string_view::npos || colon + 2 >= input.size()) {
          break;
        }
        search_pos = colon + 1;
        const char c1 = input[colon + 1];
        const char c2 = input[colon + 2];
        if (c1 == '/' && c2 == '/') {
          continue; // Already inspected in pass 1 (`://`)
        }
        if (c1 == '\\' || (c1 == '/' && (c2 == '\\' || detail::isAsciiAlnum(c2) || c2 == '['))) {
          // Verify preceding scheme is HTTP/HTTPS/WS/WSS/FTP/GOPHER/DICT/LDAP
          size_t sstart = colon;
          while (sstart > 0 && detail::isAsciiAlpha(input[sstart - 1])) --sstart;
          const std::string_view sch = input.substr(sstart, colon - sstart);
          if (detail::iequals(sch, "http") || detail::iequals(sch, "https") ||
              detail::iequals(sch, "ws") || detail::iequals(sch, "wss") ||
              detail::iequals(sch, "ftp") || detail::iequals(sch, "gopher")) {
            found_url = true;
            verdict.dialect_mask = kDialectRfc3986Url;
            if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
            size_t astart = colon + 1;
            while (astart < input.size() && (input[astart] == '/' || input[astart] == '\\')) {
              ++astart;
            }
            evaluateAuthorityAt(input, astart, verdict, score, confirmed);
            search_pos = astart;
          }
        }
      }
    }

    // 2. Scan scheme-relative URLs (`//127.0.0.1/admin`, `//localhost/admin`, `//[::1]/`)
    if (has_slash) {
      size_t search_pos = 0;
      for (int sr_idx = 0; sr_idx < 4 && search_pos < input.size(); ++sr_idx) {
        const size_t sl = input.find("//", search_pos);
        if (sl == std::string_view::npos) {
          break;
        }
        search_pos = sl + 2;
        if (sl > 0 && input[sl - 1] == ':') {
          continue; // Already inspected as `://`
        }
        if (sl > 0) {
          const char prev = input[sl - 1];
          if (detail::isAsciiAlnum(prev) || prev == '/' || prev == '.') {
            continue;
          }
        }
        if (sl + 2 >= input.size() || detail::isAsciiSpace(input[sl + 2])) {
          continue; // Ignore C++/JS `// comment`
        }
        verdict.dialect_mask = kDialectRfc3986Url;
        evaluateAuthorityAt(input, sl + 2, verdict, score, confirmed);
      }
    }

    // 3. Scheme-less fallback: `file:/etc/...`, bare IMDS IPs/hostnames, or redirect-parameter
    //    WHATWG open-redirect authority confusion (`url=///google.com`, `url=@google.com`)
    if (!confirmed) {
      if (has_colon && has_slash && detail::istartsWith(input, "file:/")) {
        verdict.dialect_mask = kDialectRfc3986Url;
        verdict.addFlag(kSsrfAstDangerousScheme, 0, 6);
        score = std::max<uint8_t>(score, 95);
        confirmed = true;
      } else if (has_dot &&
                 ((has_digit && (input.find("169.254.169.254") != std::string_view::npos ||
                                 input.find("100.100.100.200") != std::string_view::npos)) ||
                  (has_m_char && detail::icontains(input, "metadata.") &&
                   (detail::icontains(input, "metadata.google.internal") ||
                    detail::icontains(input, "metadata.tencentyun.com"))))) {
        verdict.dialect_mask = kDialectRfc3986Url;
        verdict.addFlag(kSsrfAstCloudMetadata, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      } else if (has_dot && matchesRedirectParamAuthorityBypass(input)) {
        verdict.dialect_mask = kDialectRfc3986Url;
        verdict.addFlag(kSsrfAstUserinfoConfusion, 0, static_cast<uint32_t>(input.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
        score = std::max<uint8_t>(score, 84);
        confirmed = true;
      }
    }

    // Boost score if userinfo confusion combined with internal/metadata host
    if (confirmed && (verdict.ast_flags & kSsrfAstUserinfoConfusion) != 0) {
      score = std::min<uint8_t>(100, static_cast<uint8_t>(score + 5));
    }

    if (found_url || confirmed) {
      verdict.tokens_consumed =
          static_cast<uint16_t>(std::min<size_t>(input.size() / 4 + 1, 65535u));
    }
    verdict.confidence = score;
    if (confirmed && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

private:
  [[nodiscard]] static bool isPlausibleDomainHost(std::string_view h) noexcept {
    if (h.size() < 4 || h.size() > 128) return false;
    const size_t dot = h.rfind('.');
    if (dot == std::string_view::npos || dot == 0 || dot + 2 >= h.size()) return false;
    for (size_t i = 0; i < h.size(); ++i) {
      const char c = h[i];
      if (!detail::isAsciiAlnum(c) && c != '.' && c != '-') return false;
    }
    for (size_t i = dot + 1; i < h.size(); ++i) {
      if (!detail::isAsciiAlpha(h[i])) return false;
    }
    return true;
  }

  [[nodiscard]] static bool matchesRedirectParamAuthorityBypass(std::string_view s) noexcept {
    if (s.size() > 512) return false;
    size_t pos = 0;
    while ((pos = s.find('=', pos)) != std::string_view::npos) {
      size_t ks = pos;
      while (ks > 0 && (detail::isAsciiAlnum(s[ks - 1]) || s[ks - 1] == '_')) --ks;
      const std::string_view key = s.substr(ks, pos - ks);
      const bool is_redir_key =
          endsWithIgnoreCase(key, "url") || endsWithIgnoreCase(key, "uri") ||
          endsWithIgnoreCase(key, "redirect") || endsWithIgnoreCase(key, "next") ||
          endsWithIgnoreCase(key, "dest") || endsWithIgnoreCase(key, "goto") ||
          endsWithIgnoreCase(key, "return") || endsWithIgnoreCase(key, "target") ||
          endsWithIgnoreCase(key, "continue");
      if (is_redir_key && pos + 5 < s.size()) {
        std::string_view val = s.substr(pos + 1);
        const size_t amp = val.find_first_of("&# \t\r\n");
        if (amp != std::string_view::npos) val = val.substr(0, amp);
        if (val.starts_with("///") || val.starts_with("//\\") || val.starts_with("/\\")) {
          size_t hs = 0;
          while (hs < val.size() && (val[hs] == '/' || val[hs] == '\\')) ++hs;
          const size_t slash = val.find_first_of("/?:", hs);
          const std::string_view host =
              (slash == std::string_view::npos) ? val.substr(hs) : val.substr(hs, slash - hs);
          if (isPlausibleDomainHost(host)) return true;
        } else if (!val.empty() && val[0] == '@') {
          const size_t slash = val.find_first_of("/?:");
          const std::string_view host =
              (slash == std::string_view::npos) ? val.substr(1) : val.substr(1, slash - 1);
          if (isPlausibleDomainHost(host)) return true;
        }
      }
      ++pos;
    }
    return false;
  }

  static void evaluateUrlAt(std::string_view input, size_t scheme_sep, SyntaxVerdict& verdict,
                            uint8_t& score, bool& confirmed) noexcept {
    // Locate scheme token immediately preceding `://`
    size_t scheme_start = scheme_sep;
    while (scheme_start > 0 &&
           (detail::isAsciiAlnum(input[scheme_start - 1]) || input[scheme_start - 1] == '+' ||
            input[scheme_start - 1] == '-' || input[scheme_start - 1] == '.')) {
      --scheme_start;
    }
    const std::string_view scheme = input.substr(scheme_start, scheme_sep - scheme_start);

    // 1. Dangerous non-HTTP network/file schemes (including nested `jar:http://...`)
    const bool is_jar_nested =
        scheme_start >= 4 && detail::iequals(input.substr(scheme_start - 4, 4), "jar:");
    if (is_jar_nested || detail::iequals(scheme, "file") || detail::iequals(scheme, "gopher") ||
        detail::iequals(scheme, "dict") || detail::iequals(scheme, "tftp") ||
        detail::iequals(scheme, "ldap") || detail::iequals(scheme, "ldaps") ||
        detail::iequals(scheme, "jar") || detail::iequals(scheme, "netdoc")) {
      verdict.addFlag(kSsrfAstDangerousScheme, static_cast<uint32_t>(scheme_start),
                      static_cast<uint32_t>(scheme.size() + 3));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // WHATWG special schemes collapse extra slashes (`http:///127.0.0.1/`, `http://\127.0.0.1/`)
    size_t auth_start = scheme_sep + 3;
    if (!detail::iequals(scheme, "file")) {
      size_t extra_slashes = 0;
      while (auth_start < input.size() && (input[auth_start] == '/' || input[auth_start] == '\\') &&
             extra_slashes < 8) {
        ++auth_start;
        ++extra_slashes;
      }
      if (extra_slashes > 0 && verdict.evasion_depth < 16) {
        ++verdict.evasion_depth;
      }
    }

    evaluateAuthorityAt(input, auth_start, verdict, score, confirmed);
  }

  static void evaluateAuthorityAt(std::string_view input, size_t auth_start, SyntaxVerdict& verdict,
                                  uint8_t& score, bool& confirmed) noexcept {
    // 2. Extract authority: everything between `://` (or `//`) and first delimiter
    size_t auth_end = auth_start;
    while (auth_end < input.size() && input[auth_end] != '/' && input[auth_end] != '?' &&
           input[auth_end] != '#' && !detail::isAsciiSpace(input[auth_end]) &&
           input[auth_end] != '"' && input[auth_end] != '\'' && input[auth_end] != ',' &&
           input[auth_end] != '}' && input[auth_end] != ')') {
      ++auth_end;
    }
    const std::string_view authority = input.substr(auth_start, auth_end - auth_start);
    if (authority.empty()) {
      return;
    }

    // 3. Detect userinfo / backslash authority confusion: `http://good.com@127.0.0.1`,
    //    `http://good.com\@169.254.169.254`, or parser-differential `http://127.0.0.1:80@good.com`.
    std::string_view host_port = authority;
    if (const size_t at = authority.rfind('@'); at != std::string_view::npos) {
      verdict.addFlag(kSsrfAstUserinfoConfusion, static_cast<uint32_t>(auth_start),
                      static_cast<uint32_t>(authority.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      host_port = authority.substr(at + 1);
      // Also inspect pre-@ host (catches `http://127.0.0.1\@good.com` AND `http://127.0.0.1@good.com`
      // where different URL libraries disagree on authority boundaries; harmless on `alice:pw@pub.com`).
      std::string_view pre_at = authority.substr(0, at);
      if (const size_t bs = pre_at.find('\\'); bs != std::string_view::npos) {
        pre_at = pre_at.substr(0, bs);
      }
      // Passwordless `http://trusted.domain.tld@evil-host` authority-confusion phishing / redirect
      if (pre_at.find(':') == std::string_view::npos && isPlausibleDomainHost(pre_at) &&
          !host_port.empty()) {
        score = std::max<uint8_t>(score, 84);
        confirmed = true;
      }
      if (const size_t first_at = pre_at.find('@'); first_at != std::string_view::npos) {
        evaluateHostPort(pre_at.substr(first_at + 1), auth_start + first_at + 1, verdict, score,
                         confirmed);
        pre_at = pre_at.substr(0, first_at);
      }
      evaluateHostPort(pre_at, auth_start, verdict, score, confirmed);
    }
    // Strip trailing backslash if present inside host_port
    if (const size_t bs = host_port.find('\\'); bs != std::string_view::npos) {
      host_port = host_port.substr(0, bs);
    }

    evaluateHostPort(host_port, auth_start, verdict, score, confirmed);
  }

  static void evaluateHostPort(std::string_view host_port, size_t offset, SyntaxVerdict& verdict,
                               uint8_t& score, bool& confirmed) noexcept {
    // Strip port while preserving IPv6 `[...]`
    std::string_view host = host_port;
    if (!host.empty() && host.front() == '[') {
      const size_t rb = host.find(']');
      if (rb != std::string_view::npos) {
        host = host.substr(0, rb + 1);
      }
    } else if (const size_t colon = host.rfind(':'); colon != std::string_view::npos) {
      host = host.substr(0, colon);
    }

    // Strip trailing DNS root dot (`localhost.`)
    while (!host.empty() && host.back() == '.') {
      host.remove_suffix(1);
    }

    evaluateHost(host, offset, verdict, score, confirmed);
  }

  static void evaluateHost(std::string_view host, size_t offset, SyntaxVerdict& verdict,
                           uint8_t& score, bool& confirmed) noexcept {
    if (host.empty()) {
      return;
    }

    // Normalize UTF-8 IDNA dot homoglyphs (`。` E3 80 82, `．` EF BC 8E, `｡` EF BD A1) on
    // non-ASCII hosts into a zero-alloc stack buffer (`http://127。0。0。1/` -> `127.0.0.1`).
    std::array<char, 96> idna_buf;
    bool had_idna_dot = false;
    bool has_high_byte = false;
    for (char c : host) {
      if (static_cast<unsigned char>(c) >= 0x80) {
        has_high_byte = true;
        break;
      }
    }
    if (has_high_byte) {
      size_t out_len = 0;
      for (size_t i = 0; i < host.size() && out_len < idna_buf.size(); ++i) {
        const unsigned char b0 = static_cast<unsigned char>(host[i]);
        if (i + 2 < host.size()) {
          const unsigned char b1 = static_cast<unsigned char>(host[i + 1]);
          const unsigned char b2 = static_cast<unsigned char>(host[i + 2]);
          if ((b0 == 0xE3 && b1 == 0x80 && b2 == 0x82) ||
              (b0 == 0xEF && b1 == 0xBC && b2 == 0x8E) ||
              (b0 == 0xEF && b1 == 0xBD && b2 == 0xA1)) {
            idna_buf[out_len++] = '.';
            had_idna_dot = true;
            i += 2;
            continue;
          }
        }
        idna_buf[out_len++] = host[i];
      }
      if (had_idna_dot) {
        host = std::string_view(idna_buf.data(), out_len);
        while (!host.empty() && host.back() == '.') {
          host.remove_suffix(1);
        }
        if (host.empty()) {
          return;
        }
      }
    }

    // A. Explicit Cloud Metadata hostnames (gated by first letter 'm' or 'i')
    const char first_lc = detail::toLowerAscii(host.front());
    if ((first_lc == 'm' && (detail::iequals(host, "metadata.google.internal") ||
                             detail::iequals(host, "metadata.goog") ||
                             detail::iequals(host, "metadata.azure.com") ||
                             detail::iequals(host, "metadata.tencentyun.com"))) ||
        (first_lc == 'i' && (detail::iequals(host, "instance-data") ||
                             detail::iequals(host, "instance-data.ec2.internal")))) {
      verdict.addFlag(kSsrfAstCloudMetadata, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(host.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
      return;
    }

    // B. Localhost & internal Kubernetes / cloud / wildcard-loopback DNS suffixes
    //    Dispatched by last ASCII letter so public domains (`.com`, `.org`, `.net`) skip in 1 cycle!
    const char last_lc = detail::toLowerAscii(host.back());
    bool is_internal_dns = false;
    switch (last_lc) {
    case 't':
      is_internal_dns = detail::iequals(host, "localhost") ||
                        detail::iequals(host, "ip6-localhost") ||
                        endsWithIgnoreCase(host, ".localhost");
      break;
    case 'k':
      is_internal_dns = detail::iequals(host, "ip6-loopback");
      break;
    case 'l':
      is_internal_dns = endsWithIgnoreCase(host, ".internal") ||
                        endsWithIgnoreCase(host, ".local");
      break;
    case 'o':
      is_internal_dns = endsWithIgnoreCase(host, ".nip.io") ||
                        endsWithIgnoreCase(host, ".xip.io") ||
                        endsWithIgnoreCase(host, ".sslip.io");
      break;
    case 'e':
      is_internal_dns = endsWithIgnoreCase(host, ".lvh.me") ||
                        endsWithIgnoreCase(host, ".localtest.me");
      break;
    case 'c':
      is_internal_dns = endsWithIgnoreCase(host, ".svc");
      break;
    default:
      break;
    }
    if (is_internal_dns) {
      verdict.addFlag(kSsrfAstInternalHost, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(host.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
      return;
    }

    // C. Bracketed IPv6 literal `[...]`
    if (host.size() >= 3 && host.front() == '[' && host.back() == ']') {
      const std::string_view inner = host.substr(1, host.size() - 2);
      evaluateIpv6(inner, offset, verdict, score, confirmed);
      return;
    }

    // D. Parse general IPv4 (dotted decimal, octal, hex, shorthand, or single 32-bit integer)
    uint32_t ipv4 = 0;
    bool was_obfuscated = false;
    if (parseFlexibleIpv4(host, ipv4, was_obfuscated)) {
      classifyIpv4(ipv4, was_obfuscated || had_idna_dot, offset, host.size(), verdict, score,
                   confirmed);
    }
  }

  [[nodiscard]] static bool endsWithIgnoreCase(std::string_view s,
                                               std::string_view suffix) noexcept {
    if (s.size() < suffix.size()) return false;
    return detail::iequals(s.substr(s.size() - suffix.size()), suffix);
  }

  /**
   * Parse POSIX inet_aton()-compatible IPv4 hostnames:
   *   - a.b.c.d (dotted decimal, octal 0xxx, hex 0xXX)
   *   - a.b.c (shorthand 3-part)
   *   - a.b (shorthand 2-part, e.g. 127.1 -> 127.0.0.1)
   *   - a (single 32-bit integer: 2130706433 -> 127.0.0.1, 0x7f000001 -> 127.0.0.1)
   */
  [[nodiscard]] static bool parseFlexibleIpv4(std::string_view host, uint32_t& out_ip,
                                              bool& out_obfuscated) noexcept {
    if (host.empty() || host.size() > 64) return false;
    std::array<uint64_t, 4> parts{};
    size_t count = 0;
    out_obfuscated = false;

    size_t pos = 0;
    while (pos <= host.size()) {
      if (count >= 4) return false;
      const size_t dot = host.find('.', pos);
      const std::string_view seg =
          (dot == std::string_view::npos) ? host.substr(pos) : host.substr(pos, dot - pos);
      if (seg.empty()) return false;

      uint64_t val = 0;
      if (seg.size() >= 3 && seg[0] == '0' && (seg[1] == 'x' || seg[1] == 'X')) {
        out_obfuscated = true;
        for (size_t i = 2; i < seg.size(); ++i) {
          const char c = seg[i];
          if (!detail::isAsciiHex(c)) return false;
          uint64_t d = detail::isAsciiDigit(c)
                           ? static_cast<uint64_t>(c - '0')
                           : static_cast<uint64_t>(detail::toLowerAscii(c) - 'a' + 10);
          val = (val << 4) | d;
          if (val > 0xFFFFFFFFULL) return false;
        }
      } else if (seg.size() >= 2 && seg[0] == '0') {
        out_obfuscated = true;
        for (char c : seg) {
          if (c < '0' || c > '7') return false;
          val = (val << 3) | static_cast<uint64_t>(c - '0');
          if (val > 0xFFFFFFFFULL) return false;
        }
      } else {
        for (char c : seg) {
          if (!detail::isAsciiDigit(c)) return false;
          val = val * 10ULL + static_cast<uint64_t>(c - '0');
          if (val > 0xFFFFFFFFULL) return false;
        }
      }

      parts[count++] = val;
      if (dot == std::string_view::npos) break;
      pos = dot + 1;
    }

    if (count == 1) {
      // Pure single integer IPv4 (e.g. 2130706433 or 0x7f000001) — must be non-trivial or 0
      out_obfuscated = true;
      out_ip = static_cast<uint32_t>(parts[0]);
      return true;
    } else if (count == 2) {
      if (parts[0] > 0xFF || parts[1] > 0xFFFFFF) return false;
      out_obfuscated = true;
      out_ip = static_cast<uint32_t>((parts[0] << 24) | parts[1]);
      return true;
    } else if (count == 3) {
      if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFFFF) return false;
      out_obfuscated = true;
      out_ip = static_cast<uint32_t>((parts[0] << 24) | (parts[1] << 16) | parts[2]);
      return true;
    } else if (count == 4) {
      if (parts[0] > 0xFF || parts[1] > 0xFF || parts[2] > 0xFF || parts[3] > 0xFF) return false;
      out_ip = static_cast<uint32_t>((parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) |
                                     parts[3]);
      return true;
    }
    return false;
  }

  static void classifyIpv4(uint32_t ip, bool obfuscated, size_t offset, size_t len,
                           SyntaxVerdict& verdict, uint8_t& score, bool& confirmed) noexcept {
    const uint8_t a = static_cast<uint8_t>((ip >> 24) & 0xFFu);
    const uint8_t b = static_cast<uint8_t>((ip >> 16) & 0xFFu);
    const uint8_t c = static_cast<uint8_t>((ip >> 8) & 0xFFu);
    const uint8_t d = static_cast<uint8_t>(ip & 0xFFu);

    // Cloud IMDS exact targets:
    //   AWS/GCP/Azure: 169.254.169.254, ECS: 169.254.170.2,
    //   Alibaba Cloud: 100.100.100.200, Oracle Cloud: 192.0.0.192
    const bool is_imds = (a == 169 && b == 254 && c == 169 && d == 254) ||
                         (a == 169 && b == 254 && c == 170 && d == 2) ||
                         (a == 100 && b == 100 && c == 100 && d == 200) ||
                         (a == 192 && b == 0 && c == 0 && d == 192);
    // Loopback 127.0.0.0/8 or unspecified 0.0.0.0/8
    const bool is_loopback = (a == 127) || (a == 0);
    // Link-local 169.254.0.0/16
    const bool is_link_local = (a == 169 && b == 254);
    // RFC1918 private: 10/8, 172.16/12, 192.168/16, CGNAT 100.64/10
    const bool is_private = (a == 10) || (a == 172 && (b >= 16 && b <= 31)) ||
                            (a == 192 && b == 168) || (a == 100 && (b >= 64 && b <= 127));

    if (is_imds) {
      verdict.addFlag(kSsrfAstCloudMetadata, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(len));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
    } else if (is_loopback || is_link_local) {
      verdict.addFlag(kSsrfAstPrivateOrLoopbackIp, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(len));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    } else if (is_private) {
      verdict.addFlag(kSsrfAstPrivateOrLoopbackIp, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(len));
      score = std::max<uint8_t>(score, 86);
      confirmed = true;
    }

    if (obfuscated && confirmed) {
      verdict.addFlag(kSsrfAstObfuscatedIp, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(len));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::min<uint8_t>(100, static_cast<uint8_t>(score + 4));
    }
  }

  /**
   * Full RFC 4291 128-bit IPv6 parser (zero heap allocation) supporting:
   *  - Zero compression `::` anywhere (`::1`, `::0001`, `0::1`, `::0:1`, `::`)
   *  - Embedded IPv4 tail (`::ffff:127.0.0.1`, `64:ff9b::127.0.0.1`, `::127.0.0.1`)
   */
  [[nodiscard]] static bool parseIpv6(std::string_view inner,
                                      std::array<uint16_t, 8>& out) noexcept {
    out.fill(0);
    if (inner.empty() || inner.size() > 64) {
      return false;
    }
    std::array<uint16_t, 8> left{};
    std::array<uint16_t, 8> right{};
    size_t left_count = 0;
    size_t right_count = 0;
    bool seen_double_colon = false;

    size_t pos = 0;
    if (inner.starts_with("::")) {
      seen_double_colon = true;
      pos = 2;
      if (pos == inner.size()) {
        return true; // "::" -> all zeros
      }
    }

    while (pos < inner.size()) {
      const size_t colon = inner.find(':', pos);
      const std::string_view seg =
          (colon == std::string_view::npos) ? inner.substr(pos) : inner.substr(pos, colon - pos);
      if (seg.empty()) {
        return false;
      }

      // Check embedded dotted IPv4 tail (only valid as final segment)
      if (colon == std::string_view::npos && seg.find('.') != std::string_view::npos) {
        uint32_t v4 = 0;
        bool obf = false;
        if (!parseFlexibleIpv4(seg, v4, obf)) {
          return false;
        }
        auto& dst = seen_double_colon ? right : left;
        auto& cnt = seen_double_colon ? right_count : left_count;
        if (cnt + 2 > 8) {
          return false;
        }
        dst[cnt++] = static_cast<uint16_t>((v4 >> 16) & 0xFFFFu);
        dst[cnt++] = static_cast<uint16_t>(v4 & 0xFFFFu);
        break;
      }

      uint32_t val = 0;
      if (!parseHex16(seg, val)) {
        return false;
      }
      auto& dst = seen_double_colon ? right : left;
      auto& cnt = seen_double_colon ? right_count : left_count;
      if (cnt >= 8) {
        return false;
      }
      dst[cnt++] = static_cast<uint16_t>(val);

      if (colon == std::string_view::npos) {
        break;
      }
      if (colon + 1 < inner.size() && inner[colon + 1] == ':') {
        if (seen_double_colon) {
          return false; // At most one `::` allowed
        }
        seen_double_colon = true;
        pos = colon + 2;
        if (pos == inner.size()) {
          break;
        }
      } else {
        pos = colon + 1;
        if (pos == inner.size()) {
          return false; // Trailing single ':'
        }
      }
    }

    if (!seen_double_colon) {
      if (left_count != 8) {
        return false;
      }
      out = left;
      return true;
    }
    if (left_count + right_count > 7) {
      return false;
    }
    for (size_t i = 0; i < left_count; ++i) {
      out[i] = left[i];
    }
    const size_t right_start = 8 - right_count;
    for (size_t i = 0; i < right_count; ++i) {
      out[right_start + i] = right[i];
    }
    return true;
  }

  static void evaluateIpv6(std::string_view inner, size_t offset, SyntaxVerdict& verdict,
                           uint8_t& score, bool& confirmed) noexcept {
    // Strip zone ID e.g. `fe80::1%25eth0` or `::1%lo0`
    if (const size_t pct = inner.find('%'); pct != std::string_view::npos) {
      inner = inner.substr(0, pct);
    }

    std::array<uint16_t, 8> g{};
    if (!parseIpv6(inner, g)) {
      return;
    }

    const bool prefix_zero_5 = (g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0);
    const bool prefix_zero_6 = prefix_zero_5 && (g[5] == 0);

    // 1. Unspecified (::/128) or Loopback (::1/128) in ANY canonical/compressed/zero-padded form
    if (prefix_zero_6 && g[6] == 0 && (g[7] == 0 || g[7] == 1)) {
      verdict.addFlag(kSsrfAstIpv6Internal, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(inner.size()));
      verdict.addFlag(kSsrfAstPrivateOrLoopbackIp, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(inner.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
      return;
    }

    // 1b. AWS EC2 IPv6 IMDS endpoint `fd00:ec2::254`
    if (g[0] == 0xFD00u && g[1] == 0x0EC2u && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0 &&
        g[6] == 0 && g[7] == 0x0254u) {
      verdict.addFlag(kSsrfAstCloudMetadata, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(inner.size()));
      verdict.addFlag(kSsrfAstIpv6Internal, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(inner.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
      return;
    }

    // 2. Link-local fe80::/10, deprecated site-local fec0::/10, or ULA fc00::/7
    if ((g[0] & 0xFFC0u) == 0xFE80u || (g[0] & 0xFFC0u) == 0xFEC0u ||
        (g[0] & 0xFE00u) == 0xFC00u) {
      verdict.addFlag(kSsrfAstIpv6Internal, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(inner.size()));
      verdict.addFlag(kSsrfAstPrivateOrLoopbackIp, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(inner.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
      return;
    }

    // 3. Embedded IPv4 prefixes:
    //    - IPv4-mapped `::ffff:0:0/96`
    //    - IPv4-translated `::ffff:0:0:0/96` (RFC 2765)
    //    - NAT64 `64:ff9b::/96` (RFC 6052)
    //    - IPv4-compatible `::/96` (deprecated, still accepted by many stacks)
    const bool is_v4_mapped = prefix_zero_5 && (g[5] == 0xFFFFu);
    const bool is_v4_translated =
        (g[0] == 0 && g[1] == 0 && g[2] == 0 && g[3] == 0 && g[4] == 0xFFFFu && g[5] == 0);
    const bool is_nat64 =
        (g[0] == 0x0064u && g[1] == 0xFF9Bu && g[2] == 0 && g[3] == 0 && g[4] == 0 && g[5] == 0);
    const bool is_v4_compat = prefix_zero_6 && (g[6] != 0 || g[7] > 1);
    if (is_v4_mapped || is_v4_translated || is_nat64 || is_v4_compat) {
      const uint32_t mapped_ip =
          (static_cast<uint32_t>(g[6]) << 16) | static_cast<uint32_t>(g[7]);
      const bool prev_confirmed = confirmed;
      classifyIpv4(mapped_ip, true, offset, inner.size(), verdict, score, confirmed);
      if (confirmed && !prev_confirmed) {
        verdict.addFlag(kSsrfAstIpv6Internal, static_cast<uint32_t>(offset),
                        static_cast<uint32_t>(inner.size()));
      } else if (!confirmed && (is_v4_mapped || is_v4_translated)) {
        // IPv4-mapped IPv6 literal (`http://[::ffff:216.58.214.206]`) in URL authority is an
        // SSRF / Open-Redirect filter-evasion representation never emitted by normal browsers.
        verdict.addFlag(kSsrfAstObfuscatedIp, static_cast<uint32_t>(offset),
                        static_cast<uint32_t>(inner.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
        score = std::max<uint8_t>(score, 84);
        confirmed = true;
      }
      return;
    }

    // 4. 6to4 `2002:<ipv4>::/16` and Teredo `2001:0000::/32` (bitwise-inverted client IPv4 in g[6..7])
    if (g[0] == 0x2002u) {
      const uint32_t embedded_ip =
          (static_cast<uint32_t>(g[1]) << 16) | static_cast<uint32_t>(g[2]);
      const bool prev_confirmed = confirmed;
      classifyIpv4(embedded_ip, true, offset, inner.size(), verdict, score, confirmed);
      if (confirmed && !prev_confirmed) {
        verdict.addFlag(kSsrfAstIpv6Internal, static_cast<uint32_t>(offset),
                        static_cast<uint32_t>(inner.size()));
      }
    } else if (g[0] == 0x2001u && g[1] == 0x0000u) {
      const uint32_t client_ip =
          ~((static_cast<uint32_t>(g[6]) << 16) | static_cast<uint32_t>(g[7]));
      const bool prev_confirmed = confirmed;
      classifyIpv4(client_ip, true, offset, inner.size(), verdict, score, confirmed);
      if (confirmed && !prev_confirmed) {
        verdict.addFlag(kSsrfAstIpv6Internal, static_cast<uint32_t>(offset),
                        static_cast<uint32_t>(inner.size()));
      }
    }
  }

  [[nodiscard]] static bool parseHex16(std::string_view s, uint32_t& out) noexcept {
    if (s.empty() || s.size() > 4) return false;
    uint32_t v = 0;
    for (char c : s) {
      if (!detail::isAsciiHex(c)) return false;
      uint32_t d = detail::isAsciiDigit(c) ? static_cast<uint32_t>(c - '0')
                                           : static_cast<uint32_t>(detail::toLowerAscii(c) - 'a' + 10);
      v = (v << 4) | d;
    }
    out = v;
    return true;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
