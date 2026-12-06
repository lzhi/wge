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
#include <string>
#include <string_view>
#include <vector>

#include "redaction.h"
#include "syntax/syntax_types.h"

namespace Wge {
namespace Common {

/**
 * Bitmask of high-value egress/ingress DLP secret & PII categories.
 */
enum DlpCategory : uint32_t {
  kDlpNone = 0,
  kDlpAwsKey = 1u << 0,           // AWS AKIA/ASIA access keys
  kDlpAlibabaKey = 1u << 1,       // Alibaba Cloud LTAI access keys
  kDlpApiSecretKey = 1u << 2,     // OpenAI/Stripe sk-, GitHub ghp_/github_pat_, Slack xox, GCP AIza
  kDlpPrivateKeyPem = 1u << 3,    // PEM private key blocks
  kDlpJwtToken = 1u << 4,         // 3-segment JWT tokens (eyJ... . eyJ... . ...)
  kDlpCreditCard = 1u << 5,       // Payment cards (IIN + strict Luhn checksum verified)
  kDlpCnIdCard = 1u << 6,         // China 18-digit Resident ID (GB 11643-1999 mod-11 verified)
  kDlpCnMobile = 1u << 7,         // China 11-digit mobile number (1[3-9]xxxxxxxxx)
  kDlpEmail = 1u << 8,            // Email addresses
  kDlpSecretAssignment = 1u << 9, // password=/secret=/api_key=/access_token= assignments
  kDlpSecretsMask =
      kDlpAwsKey | kDlpAlibabaKey | kDlpApiSecretKey | kDlpPrivateKeyPem | kDlpJwtToken |
      kDlpSecretAssignment,
  kDlpPiiMask = kDlpCreditCard | kDlpCnIdCard | kDlpCnMobile | kDlpEmail,
  kDlpAllMask = kDlpSecretsMask | kDlpPiiMask,
};

struct DlpFinding {
  DlpCategory category{kDlpNone};
  size_t start{0};
  size_t end{0};
  uint8_t confidence{95};
  bool checksum_verified{false};

  [[nodiscard]] size_t length() const noexcept { return end > start ? (end - start) : 0; }
};

struct DlpScanConfig {
  uint32_t enabled_categories{kDlpAllMask};
  size_t max_scan_bytes{65536};
  size_t max_findings{64};
};

struct DlpScanResult {
  uint32_t categories_mask{kDlpNone};
  std::vector<DlpFinding> findings;
  bool truncated{false};

  [[nodiscard]] bool hasFindings() const noexcept { return !findings.empty(); }
};

/**
 * High-speed, zero-external-dependency, checksum-validated Ingress/Egress DLP Scanner.
 *
 * Designed for Stone Rhino's inline Envoy proxy (HTTP response DLP + AI/LLM prompt PII scrubbing
 * + forensic ExplainRecord redaction):
 * - Validates Luhn checksum + IIN prefixes for credit cards and GB 11643-1999 weighted mod-11 +
 *   calendar date bounds for 18-digit Chinese Resident IDs -> near-zero FPR on order/tracking IDs.
 * - Integrates natively with WGE's RedactionPlan for both static masking (`[REDACTED:CN_ID]`) and
 *   reversible AI/LLM tokenization (`[CN_ID_1]` <-> `restore()`).
 */
class DlpScanner final {
public:
  [[nodiscard]] static constexpr std::string_view categoryCode(DlpCategory cat) noexcept {
    switch (cat) {
    case kDlpAwsKey: return "AWS_KEY";
    case kDlpAlibabaKey: return "ALIBABA_KEY";
    case kDlpApiSecretKey: return "API_KEY";
    case kDlpPrivateKeyPem: return "PRIVATE_KEY";
    case kDlpJwtToken: return "JWT";
    case kDlpCreditCard: return "CC";
    case kDlpCnIdCard: return "CN_ID";
    case kDlpCnMobile: return "CN_MOBILE";
    case kDlpEmail: return "EMAIL";
    case kDlpSecretAssignment: return "SECRET";
    default: return "REDACTED";
    }
  }

  [[nodiscard]] static constexpr std::string_view staticMaskFor(DlpCategory cat) noexcept {
    switch (cat) {
    case kDlpAwsKey: return "[REDACTED:AWS_KEY]";
    case kDlpAlibabaKey: return "[REDACTED:ALIBABA_KEY]";
    case kDlpApiSecretKey: return "[REDACTED:API_KEY]";
    case kDlpPrivateKeyPem: return "[REDACTED:PRIVATE_KEY]";
    case kDlpJwtToken: return "[REDACTED:JWT]";
    case kDlpCreditCard: return "[REDACTED:CC]";
    case kDlpCnIdCard: return "[REDACTED:CN_ID]";
    case kDlpCnMobile: return "[REDACTED:CN_MOBILE]";
    case kDlpEmail: return "[REDACTED:EMAIL]";
    case kDlpSecretAssignment: return "[REDACTED:SECRET]";
    default: return "[REDACTED]";
    }
  }

  [[nodiscard]] static bool verifyLuhn(std::string_view digits_only) noexcept {
    if (digits_only.size() < 13 || digits_only.size() > 19) {
      return false;
    }
    int sum = 0;
    bool alt = false;
    for (size_t i = digits_only.size(); i > 0; --i) {
      const char c = digits_only[i - 1];
      if (c < '0' || c > '9') return false;
      int d = c - '0';
      if (alt) {
        d *= 2;
        if (d > 9) d -= 9;
      }
      sum += d;
      alt = !alt;
    }
    return (sum % 10) == 0;
  }

  /**
   * Strict GB 11643-1999 18-digit Chinese Resident ID validation:
   * - Valid province code (11..82)
   * - Valid birth date (year 1900..2099, month 01..12, day 01..31)
   * - Exact weighted modulo-11 check digit (`10X98765432`)
   */
  [[nodiscard]] static bool verifyCnId18(std::string_view id) noexcept {
    if (id.size() != 18) return false;
    for (size_t i = 0; i < 17; ++i) {
      if (id[i] < '0' || id[i] > '9') return false;
    }
    const int prov = (id[0] - '0') * 10 + (id[1] - '0');
    if (prov < 11 || prov > 82) return false;

    const int year = (id[6] - '0') * 1000 + (id[7] - '0') * 100 + (id[8] - '0') * 10 + (id[9] - '0');
    const int month = (id[10] - '0') * 10 + (id[11] - '0');
    const int day = (id[12] - '0') * 10 + (id[13] - '0');
    if (year < 1900 || year > 2099 || month < 1 || month > 12 || day < 1 || day > 31) {
      return false;
    }

    static constexpr std::array<int, 17> kWeights = {7, 9, 10, 5, 8, 4, 2, 1, 6,
                                                     3, 7, 9,  10, 5, 8, 4, 2};
    static constexpr std::array<char, 11> kCheck = {'1', '0', 'X', '9', '8', '7',
                                                    '6', '5', '4', '3', '2'};
    int sum = 0;
    for (size_t i = 0; i < 17; ++i) {
      sum += (id[i] - '0') * kWeights[i];
    }
    const char expected = kCheck[static_cast<size_t>(sum % 11)];
    const char actual = (id[17] == 'x') ? 'X' : id[17];
    return actual == expected;
  }

  [[nodiscard]] static DlpScanResult scan(std::string_view raw, const DlpScanConfig& cfg = {}) {
    DlpScanResult res;
    if (raw.empty() || cfg.enabled_categories == kDlpNone) {
      return res;
    }

    const size_t limit = cfg.max_scan_bytes == 0 ? 65536 : cfg.max_scan_bytes;
    const std::string_view input = raw.size() > limit ? raw.substr(0, limit) : raw;
    if (raw.size() > limit) {
      res.truncated = true;
    }

    auto emit = [&](DlpCategory cat, size_t s, size_t e, uint8_t conf, bool csum) -> bool {
      if (res.findings.size() >= cfg.max_findings) {
        res.truncated = true;
        return false;
      }
      res.categories_mask |= cat;
      res.findings.push_back(DlpFinding{cat, s, e, conf, csum});
      return true;
    };

    const uint32_t en = cfg.enabled_categories;

    // 1. PEM Private Keys
    if ((en & kDlpPrivateKeyPem) != 0) {
      size_t pos = 0;
      while ((pos = input.find("-----BEGIN ", pos)) != std::string_view::npos) {
        const size_t hdr_end = input.find("PRIVATE KEY-----", pos);
        if (hdr_end != std::string_view::npos && (hdr_end - pos) <= 48) {
          size_t block_end = input.find("PRIVATE KEY-----", hdr_end + 16);
          block_end = (block_end == std::string_view::npos)
                          ? std::min(input.size(), hdr_end + 256)
                          : (block_end + 16);
          if (!emit(kDlpPrivateKeyPem, pos, block_end, 100, false)) return res;
          pos = block_end;
        } else {
          pos += 11;
        }
      }
    }

    // 2. AWS Access Keys (AKIA / ASIA + 16 uppercase alnum)
    if ((en & kDlpAwsKey) != 0) {
      scanPrefixedKey(input, "AKIA", 16, 16, true, kDlpAwsKey, emit);
      scanPrefixedKey(input, "ASIA", 16, 16, true, kDlpAwsKey, emit);
    }

    // 3. Alibaba Cloud Access Keys (LTAI + 12..24 alnum)
    if ((en & kDlpAlibabaKey) != 0) {
      scanPrefixedKey(input, "LTAI", 12, 24, false, kDlpAlibabaKey, emit);
    }

    // 4. API Secret Keys (sk-, ghp_, gho_, github_pat_, xoxb-/xoxp-/xoxa-, AIza)
    if ((en & kDlpApiSecretKey) != 0) {
      scanPrefixedKey(input, "sk-", 16, 128, false, kDlpApiSecretKey, emit);
      scanPrefixedKey(input, "ghp_", 32, 64, false, kDlpApiSecretKey, emit);
      scanPrefixedKey(input, "gho_", 32, 64, false, kDlpApiSecretKey, emit);
      scanPrefixedKey(input, "github_pat_", 24, 128, false, kDlpApiSecretKey, emit);
      scanPrefixedKey(input, "xoxb-", 20, 128, false, kDlpApiSecretKey, emit);
      scanPrefixedKey(input, "xoxp-", 20, 128, false, kDlpApiSecretKey, emit);
      scanPrefixedKey(input, "AIza", 35, 35, false, kDlpApiSecretKey, emit);
    }

    // 5. JWT Tokens (eyJ... . eyJ... . ...)
    if ((en & kDlpJwtToken) != 0) {
      for (size_t pos = 0; (pos = input.find("eyJ", pos)) != std::string_view::npos;) {
        size_t end = pos;
        int dots = 0;
        while (end < input.size()) {
          const char c = input[end];
          if (Syntax::detail::isAsciiAlnum(c) || c == '-' || c == '_') {
            ++end;
          } else if (c == '.') {
            ++dots;
            ++end;
          } else {
            break;
          }
        }
        if (dots == 2 && (end - pos) >= 24) {
          if (!emit(kDlpJwtToken, pos, end, 98, false)) return res;
          pos = end;
        } else {
          pos += 3;
        }
      }
    }

    // 6. Secret Assignments (`password=`, `passwd=`, `secret=`, `api_key=`, `access_token=`,
    //    and JSON `"password":"..."`, `"secret":"..."`, `"api_key":"..."`)
    if ((en & kDlpSecretAssignment) != 0) {
      scanSecretAssignments(input, emit);
    }

    // 7. Numeric PII & Payment Cards (China 18-digit ID, Luhn Credit Card, China 11-digit Mobile)
    if ((en & (kDlpCnIdCard | kDlpCreditCard | kDlpCnMobile)) != 0) {
      scanNumericPii(input, en, emit);
    }

    // 8. Email Addresses
    if ((en & kDlpEmail) != 0) {
      scanEmails(input, emit);
    }

    return res;
  }

  /**
   * Build a deterministic RedactionPlan directly from a DlpScanResult.
   */
  [[nodiscard]] static RedactionPlan buildRedactionPlan(const DlpScanResult& scan_res,
                                                        bool static_masks = true) {
    RedactionPlan plan;
    plan.reserve(scan_res.findings.size());
    for (const auto& f : scan_res.findings) {
      const int prio = (f.category == kDlpPrivateKeyPem) ? 20
                       : (f.category & kDlpSecretsMask)  ? 15
                                                         : 10;
      plan.addSpan(f.start, f.end, std::string(categoryCode(f.category)), prio,
                   static_masks ? std::string(staticMaskFor(f.category)) : std::string{});
    }
    return plan;
  }

  /**
   * One-line static egress/forensic masking (`[REDACTED:CN_ID]`, `[REDACTED:AWS_KEY]`, ...).
   */
  [[nodiscard]] static RedactionResult redactStatic(std::string_view input,
                                                    const DlpScanConfig& cfg = {}) {
    const DlpScanResult scan_res = scan(input, cfg);
    if (!scan_res.hasFindings()) {
      RedactionResult r;
      r.output.assign(input);
      return r;
    }
    return buildRedactionPlan(scan_res, true).applyStatic(input);
  }

  /**
   * One-line reversible tokenization for AI/LLM ingress & egress pipelines (`[CN_ID_1]`,
   * `[EMAIL_1]`, ...) supporting deterministic `result.restore(llm_output)`.
   */
  [[nodiscard]] static RedactionResult redactReversible(std::string_view input,
                                                        const DlpScanConfig& cfg = {},
                                                        bool deduplicate = true) {
    const DlpScanResult scan_res = scan(input, cfg);
    if (!scan_res.hasFindings()) {
      RedactionResult r;
      r.output.assign(input);
      return r;
    }
    return buildRedactionPlan(scan_res, false).applyReversible(input, deduplicate);
  }

private:
  [[nodiscard]] static bool isBoundaryBefore(std::string_view s, size_t pos) noexcept {
    if (pos == 0) return true;
    const char c = s[pos - 1];
    return !Syntax::detail::isAsciiAlnum(c) && c != '_';
  }

  [[nodiscard]] static bool isBoundaryAfter(std::string_view s, size_t end) noexcept {
    if (end >= s.size()) return true;
    const char c = s[end];
    return !Syntax::detail::isAsciiAlnum(c) && c != '_';
  }

  template <typename EmitFn>
  static void scanPrefixedKey(std::string_view input, std::string_view prefix, size_t min_tail,
                              size_t max_tail, bool upper_alnum_only, DlpCategory cat,
                              EmitFn& emit) {
    for (size_t pos = 0; (pos = input.find(prefix, pos)) != std::string_view::npos;) {
      if (!isBoundaryBefore(input, pos)) {
        pos += prefix.size();
        continue;
      }
      size_t end = pos + prefix.size();
      while (end < input.size() && (end - pos - prefix.size()) < max_tail) {
        const char c = input[end];
        const bool valid =
            upper_alnum_only
                ? ((c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9'))
                : (Syntax::detail::isAsciiAlnum(c) || c == '_' || c == '-');
        if (!valid) break;
        ++end;
      }
      const size_t tail_len = end - pos - prefix.size();
      if (tail_len >= min_tail && isBoundaryAfter(input, end)) {
        if (!emit(cat, pos, end, 98, false)) return;
        pos = end;
      } else {
        pos += prefix.size();
      }
    }
  }

  template <typename EmitFn>
  static void scanSecretAssignments(std::string_view input, EmitFn& emit) {
    static constexpr std::array<std::string_view, 5> kQueryKeys = {
        "password=", "passwd=", "secret=", "api_key=", "access_token=",
    };
    for (std::string_view k : kQueryKeys) {
      size_t pos = 0;
      while (pos + k.size() < input.size()) {
        if (Syntax::detail::istartsWith(input.substr(pos), k) && isBoundaryBefore(input, pos)) {
          const size_t vs = pos + k.size();
          size_t ve = vs;
          while (ve < input.size() && input[ve] != '&' && input[ve] != ' ' && input[ve] != '"' &&
                 input[ve] != '\'' && input[ve] != ';' && input[ve] != '\r' && input[ve] != '\n') {
            ++ve;
          }
          if (ve > vs + 3) {
            if (!emit(kDlpSecretAssignment, vs, ve, 90, false)) return;
          }
          pos = ve;
        } else {
          ++pos;
        }
      }
    }

    // JSON form: `"password" : "value"` / `"secret" : "value"` / `"api_key" : "value"`
    static constexpr std::array<std::string_view, 4> kJsonKeys = {
        "\"password\"", "\"secret\"", "\"api_key\"", "\"access_token\"",
    };
    for (std::string_view jk : kJsonKeys) {
      size_t pos = 0;
      while (pos + jk.size() + 4 < input.size()) {
        if (Syntax::detail::istartsWith(input.substr(pos), jk)) {
          size_t p = pos + jk.size();
          while (p < input.size() && Syntax::detail::isAsciiSpace(input[p])) ++p;
          if (p < input.size() && input[p] == ':') {
            ++p;
            while (p < input.size() && Syntax::detail::isAsciiSpace(input[p])) ++p;
            if (p < input.size() && input[p] == '"') {
              const size_t vs = ++p;
              while (p < input.size() && input[p] != '"' && input[p] != '\r' && input[p] != '\n') {
                ++p;
              }
              if (p > vs + 3 && p < input.size() && input[p] == '"') {
                if (!emit(kDlpSecretAssignment, vs, p, 92, false)) return;
              }
              pos = p + 1;
              continue;
            }
          }
        }
        ++pos;
      }
    }
  }

  template <typename EmitFn>
  static void scanNumericPii(std::string_view input, uint32_t enabled, EmitFn& emit) {
    const size_t n = input.size();
    for (size_t i = 0; i < n; ++i) {
      if (!Syntax::detail::isAsciiDigit(input[i])) continue;
      if (i > 0 && Syntax::detail::isAsciiAlnum(input[i - 1])) continue;

      // A) Check 18-char China Resident ID first (17 digits + digit/X/x)
      if ((enabled & kDlpCnIdCard) != 0 && i + 18 <= n && isBoundaryAfter(input, i + 18)) {
        const std::string_view cand = input.substr(i, 18);
        if (verifyCnId18(cand)) {
          if (!emit(kDlpCnIdCard, i, i + 18, 99, true)) return;
          i += 17;
          continue;
        }
      }

      // B) Check Luhn Credit Card (13..19 digits with optional single '-' or ' ' separators)
      if ((enabled & kDlpCreditCard) != 0 &&
          (input[i] == '3' || input[i] == '4' || input[i] == '5' || input[i] == '6')) {
        std::array<char, 20> digits{};
        size_t dlen = 0;
        size_t p = i;
        while (p < n && dlen < 20) {
          if (Syntax::detail::isAsciiDigit(input[p])) {
            digits[dlen++] = input[p++];
          } else if ((input[p] == '-' || input[p] == ' ') && p + 1 < n &&
                     Syntax::detail::isAsciiDigit(input[p + 1]) && dlen > 0 && dlen < 19) {
            ++p;
          } else {
            break;
          }
        }
        if (dlen >= 13 && dlen <= 19 && isBoundaryAfter(input, p)) {
          if (verifyLuhn(std::string_view(digits.data(), dlen))) {
            if (!emit(kDlpCreditCard, i, p, 97, true)) return;
            i = p - 1;
            continue;
          }
        }
      }

      // C) Check 11-digit China Mobile number `1[3-9]\d{9}`
      if ((enabled & kDlpCnMobile) != 0 && i + 11 <= n && input[i] == '1' &&
          input[i + 1] >= '3' && input[i + 1] <= '9' && isBoundaryAfter(input, i + 11)) {
        bool all_digits = true;
        for (size_t k = 2; k < 11; ++k) {
          if (!Syntax::detail::isAsciiDigit(input[i + k])) {
            all_digits = false;
            break;
          }
        }
        if (all_digits) {
          if (!emit(kDlpCnMobile, i, i + 11, 88, false)) return;
          i += 10;
          continue;
        }
      }

      // Skip remainder of current digit run to stay O(n)
      while (i + 1 < n && Syntax::detail::isAsciiDigit(input[i + 1])) ++i;
    }
  }

  template <typename EmitFn>
  static void scanEmails(std::string_view input, EmitFn& emit) {
    const size_t n = input.size();
    for (size_t at = 1; (at = input.find('@', at)) != std::string_view::npos; ++at) {
      size_t ls = at;
      while (ls > 0 && (Syntax::detail::isAsciiAlnum(input[ls - 1]) || input[ls - 1] == '.' ||
                        input[ls - 1] == '_' || input[ls - 1] == '%' || input[ls - 1] == '+' ||
                        input[ls - 1] == '-')) {
        --ls;
      }
      if (ls == at || (at - ls) > 64) continue;

      size_t de = at + 1;
      size_t last_dot = std::string_view::npos;
      while (de < n && (Syntax::detail::isAsciiAlnum(input[de]) || input[de] == '.' ||
                        input[de] == '-')) {
        if (input[de] == '.') last_dot = de;
        ++de;
      }
      if (last_dot == std::string_view::npos || last_dot <= at + 1 || (de - last_dot - 1) < 2 ||
          (de - last_dot - 1) > 16) {
        continue;
      }
      if (!emit(kDlpEmail, ls, de, 92, false)) return;
      at = de;
    }
  }
};

} // namespace Common
} // namespace Wge
