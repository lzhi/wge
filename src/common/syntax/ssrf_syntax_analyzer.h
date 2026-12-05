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

    const std::string_view input =
        raw.size() > cfg.max_input_bytes ? raw.substr(0, cfg.max_input_bytes) : raw;

    // Fast-path pre-gate: SSRF requires `://` or `file:/` or IP/metadata indicator.
    const size_t scheme_sep = input.find("://");
    if (scheme_sep == std::string_view::npos) {
      // Check scheme-less `file:/etc/...` or bare IMDS IP `169.254.169.254` / `100.100.100.200`
      if (detail::istartsWith(input, "file:/")) {
        verdict.dialect_mask = kDialectRfc3986Url;
        verdict.addFlag(kSsrfAstDangerousScheme, 0, 6);
        verdict.confidence = 95;
        verdict.context = ExecutionContext::ConfirmedBreakout;
      } else if (detail::icontains(input, "169.254.169.254") ||
                 detail::icontains(input, "metadata.google.internal") ||
                 detail::icontains(input, "100.100.100.200")) {
        verdict.dialect_mask = kDialectRfc3986Url;
        verdict.addFlag(kSsrfAstCloudMetadata, 0, static_cast<uint32_t>(input.size()));
        verdict.confidence = 94;
        verdict.context = ExecutionContext::ConfirmedBreakout;
      }
      return verdict;
    }

    verdict.dialect_mask = kDialectRfc3986Url;

    // Locate scheme token immediately preceding `://`
    size_t scheme_start = scheme_sep;
    while (scheme_start > 0 &&
           (detail::isAsciiAlnum(input[scheme_start - 1]) || input[scheme_start - 1] == '+' ||
            input[scheme_start - 1] == '-' || input[scheme_start - 1] == '.')) {
      --scheme_start;
    }
    const std::string_view scheme = input.substr(scheme_start, scheme_sep - scheme_start);

    uint8_t score = 0;
    bool confirmed = false;

    // 1. Dangerous non-HTTP network/file schemes (php:// & expect:// belong to LFI PathTraversal)
    if (detail::iequals(scheme, "file") || detail::iequals(scheme, "gopher") ||
        detail::iequals(scheme, "dict") || detail::iequals(scheme, "tftp") ||
        detail::iequals(scheme, "ldap") || detail::iequals(scheme, "ldaps") ||
        detail::iequals(scheme, "jar") || detail::iequals(scheme, "netdoc")) {
      verdict.addFlag(kSsrfAstDangerousScheme, static_cast<uint32_t>(scheme_start),
                      static_cast<uint32_t>(scheme.size() + 3));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 2. Extract authority: everything between `://` and first `/`, `?`, `#`, or whitespace
    const size_t auth_start = scheme_sep + 3;
    size_t auth_end = auth_start;
    while (auth_end < input.size() && input[auth_end] != '/' && input[auth_end] != '?' &&
           input[auth_end] != '#' && !detail::isAsciiSpace(input[auth_end]) &&
           input[auth_end] != '"' && input[auth_end] != '\'') {
      ++auth_end;
    }
    std::string_view authority = input.substr(auth_start, auth_end - auth_start);
    if (authority.empty()) {
      verdict.confidence = score;
      if (confirmed) verdict.context = ExecutionContext::ConfirmedBreakout;
      return verdict;
    }

    // 3. Detect userinfo / backslash authority confusion: `http://good.com@127.0.0.1` or
    //    `http://good.com\@169.254.169.254`
    std::string_view host_port = authority;
    if (const size_t at = authority.rfind('@'); at != std::string_view::npos) {
      verdict.addFlag(kSsrfAstUserinfoConfusion, static_cast<uint32_t>(auth_start),
                      static_cast<uint32_t>(authority.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      host_port = authority.substr(at + 1);
      // Also inspect the pre-@ portion if backslash trick (`http://127.0.0.1\@good.com`) was used
      const std::string_view pre_at = authority.substr(0, at);
      if (const size_t bs = pre_at.find('\\'); bs != std::string_view::npos) {
        evaluateHost(pre_at.substr(0, bs), auth_start, verdict, score, confirmed);
      }
    }
    // Strip trailing backslash if present inside host_port
    if (const size_t bs = host_port.find('\\'); bs != std::string_view::npos) {
      host_port = host_port.substr(0, bs);
    }

    // 4. Strip port while preserving IPv6 `[...]`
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

    evaluateHost(host, auth_start, verdict, score, confirmed);

    // Boost score if userinfo confusion combined with internal/metadata host
    if (confirmed && (verdict.ast_flags & kSsrfAstUserinfoConfusion) != 0) {
      score = std::min<uint8_t>(100, static_cast<uint8_t>(score + 5));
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
  static void evaluateHost(std::string_view host, size_t offset, SyntaxVerdict& verdict,
                           uint8_t& score, bool& confirmed) noexcept {
    if (host.empty()) {
      return;
    }

    // A. Explicit Cloud Metadata hostnames
    if (detail::iequals(host, "metadata.google.internal") ||
        detail::iequals(host, "metadata.goog") ||
        detail::iequals(host, "metadata.azure.com") ||
        detail::iequals(host, "instance-data") ||
        detail::iequals(host, "instance-data.ec2.internal")) {
      verdict.addFlag(kSsrfAstCloudMetadata, static_cast<uint32_t>(offset),
                      static_cast<uint32_t>(host.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
      return;
    }

    // B. Localhost & internal Kubernetes / cloud DNS suffixes
    if (detail::iequals(host, "localhost") || detail::iequals(host, "ip6-localhost") ||
        detail::iequals(host, "ip6-loopback") || endsWithIgnoreCase(host, ".localhost") ||
        endsWithIgnoreCase(host, ".internal") || endsWithIgnoreCase(host, ".local") ||
        endsWithIgnoreCase(host, ".svc.cluster.local") ||
        endsWithIgnoreCase(host, ".nip.io") || endsWithIgnoreCase(host, ".xip.io")) {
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
      classifyIpv4(ipv4, was_obfuscated, offset, host.size(), verdict, score, confirmed);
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
    //   AWS/GCP/Azure: 169.254.169.254, ECS: 169.254.170.2, Alibaba Cloud: 100.100.100.200
    const bool is_imds = (a == 169 && b == 254 && c == 169 && d == 254) ||
                         (a == 169 && b == 254 && c == 170 && d == 2) ||
                         (a == 100 && b == 100 && c == 100 && d == 200);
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

  static void evaluateIpv6(std::string_view inner, size_t offset, SyntaxVerdict& verdict,
                           uint8_t& score, bool& confirmed) noexcept {
    // Strip zone ID e.g. `fe80::1%25eth0`
    if (const size_t pct = inner.find('%'); pct != std::string_view::npos) {
      inner = inner.substr(0, pct);
    }

    // Loopback / unspecified: ::1, ::, 0:0:0:0:0:0:0:1, 0:0:0:0:0:0:0:0, ::0001
    if (inner == "::1" || inner == "::" || inner == "::0" ||
        detail::iequals(inner, "0:0:0:0:0:0:0:1") ||
        detail::iequals(inner, "0:0:0:0:0:0:0:0") ||
        detail::iequals(inner, "0000:0000:0000:0000:0000:0000:0000:0001")) {
      verdict.addFlag(kSsrfAstIpv6Internal | kSsrfAstPrivateOrLoopbackIp,
                      static_cast<uint32_t>(offset), static_cast<uint32_t>(inner.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
      return;
    }

    // Link-local fe80::/10 or ULA fc00::/7 (fc.. / fd..)
    if (detail::istartsWith(inner, "fe80:") || detail::istartsWith(inner, "fe9") ||
        detail::istartsWith(inner, "fea") || detail::istartsWith(inner, "feb") ||
        detail::istartsWith(inner, "fc") || detail::istartsWith(inner, "fd")) {
      verdict.addFlag(kSsrfAstIpv6Internal | kSsrfAstPrivateOrLoopbackIp,
                      static_cast<uint32_t>(offset), static_cast<uint32_t>(inner.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
      return;
    }

    // IPv4-mapped IPv6: `::ffff:127.0.0.1`, `::ffff:169.254.169.254`, `::ffff:7f00:1`,
    // `0:0:0:0:0:ffff:127.0.0.1`
    size_t ffff_pos = std::string_view::npos;
    for (size_t i = 0; i + 5 <= inner.size(); ++i) {
      if (detail::istartsWith(inner.substr(i), "ffff:")) {
        ffff_pos = i + 5;
        break;
      }
    }
    if (ffff_pos != std::string_view::npos && ffff_pos < inner.size()) {
      const std::string_view tail = inner.substr(ffff_pos);
      uint32_t mapped_ip = 0;
      bool obf = false;
      if (parseFlexibleIpv4(tail, mapped_ip, obf)) {
        verdict.addFlag(kSsrfAstIpv6Internal | kSsrfAstObfuscatedIp,
                        static_cast<uint32_t>(offset), static_cast<uint32_t>(inner.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
        classifyIpv4(mapped_ip, true, offset, inner.size(), verdict, score, confirmed);
        return;
      }
      // Hex pair form: `::ffff:7f00:1` or `::ffff:a9fe:a9fe`
      if (const size_t colon = tail.find(':'); colon != std::string_view::npos) {
        const std::string_view hi_s = tail.substr(0, colon);
        const std::string_view lo_s = tail.substr(colon + 1);
        uint32_t hi = 0;
        uint32_t lo = 0;
        if (parseHex16(hi_s, hi) && parseHex16(lo_s, lo)) {
          verdict.addFlag(kSsrfAstIpv6Internal | kSsrfAstObfuscatedIp,
                          static_cast<uint32_t>(offset), static_cast<uint32_t>(inner.size()));
          if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
          classifyIpv4((hi << 16) | lo, true, offset, inner.size(), verdict, score, confirmed);
        }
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
