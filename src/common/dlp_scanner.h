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
#include <cstring>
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
   * - Valid assigned GB/T 2260 province code
   * - Valid real calendar birth date (year 1900..2099, leap-year aware month/day)
   * - Exact weighted modulo-11 check digit (`10X98765432`)
   */
  [[nodiscard]] static bool verifyCnId18(std::string_view id) noexcept {
    if (id.size() != 18) return false;
    for (size_t i = 0; i < 17; ++i) {
      if (id[i] < '0' || id[i] > '9') return false;
    }
    const int prov = (id[0] - '0') * 10 + (id[1] - '0');
    const bool valid_prov =
        (prov >= 11 && prov <= 15) || (prov >= 21 && prov <= 23) || (prov >= 31 && prov <= 37) ||
        (prov >= 41 && prov <= 46) || (prov >= 50 && prov <= 54) || (prov >= 61 && prov <= 65) ||
        prov == 71 || prov == 81 || prov == 82;
    if (!valid_prov) return false;

    const int year = (id[6] - '0') * 1000 + (id[7] - '0') * 100 + (id[8] - '0') * 10 + (id[9] - '0');
    const int month = (id[10] - '0') * 10 + (id[11] - '0');
    const int day = (id[12] - '0') * 10 + (id[13] - '0');
    if (year < 1900 || year > 2099 || month < 1 || month > 12 || day < 1) {
      return false;
    }
    static constexpr std::array<int, 13> kMonthDays = {0,  31, 28, 31, 30, 31, 30,
                                                       31, 31, 30, 31, 30, 31};
    int max_day = kMonthDays[static_cast<size_t>(month)];
    if (month == 2 && ((year % 4 == 0 && year % 100 != 0) || (year % 400 == 0))) {
      max_day = 29;
    }
    if (day > max_day) {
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

    // Single-pass 256-bit byte-presence summary for O(1) trigger gating of all 10 detectors.
    std::array<uint64_t, 4> bmask{};
    for (char c : input) {
      const unsigned char u = static_cast<unsigned char>(c);
      bmask[u >> 6] |= (1ULL << (u & 63u));
    }
    auto hasChar = [&](unsigned char u) noexcept -> bool {
      return (bmask[u >> 6] & (1ULL << (u & 63u))) != 0;
    };
    const bool has_digit = ((bmask[0] & (((1ULL << 10) - 1ULL) << '0')) != 0);

    bool stopped = false;
    auto emit = [&](DlpCategory cat, size_t s, size_t e, uint8_t conf, bool csum) -> bool {
      if (res.findings.size() >= cfg.max_findings) {
        res.truncated = true;
        stopped = true;
        return false;
      }
      res.categories_mask |= cat;
      res.findings.push_back(DlpFinding{cat, s, e, conf, csum});
      return true;
    };

    const uint32_t en = cfg.enabled_categories;

    // 1. PEM Private Keys (handles both complete and truncated PEM blocks up to 4096B)
    if ((en & kDlpPrivateKeyPem) != 0 && hasChar('-') && hasChar('B')) {
      size_t pos = 0;
      while ((pos = input.find("-----BEGIN ", pos)) != std::string_view::npos) {
        const size_t hdr_end = input.find("PRIVATE KEY-----", pos);
        if (hdr_end != std::string_view::npos && (hdr_end - pos) <= 48) {
          size_t block_end = input.find("PRIVATE KEY-----", hdr_end + 16);
          if (block_end != std::string_view::npos) {
            block_end += 16;
          } else {
            // Truncated PEM without END marker: redact the full Base64 key body up to 4096B
            // (stopping only at blank line or non-PEM delimiter like JSON quote/brace).
            const size_t cap = std::min(input.size(), hdr_end + 16 + 4096);
            size_t p = hdr_end + 16;
            while (p < cap) {
              const char c = input[p];
              if (Syntax::detail::isAsciiAlnum(c) || c == '+' || c == '/' || c == '=' ||
                  c == '-' || c == ' ' || c == '\t' || c == '\r' || c == '\n') {
                if (c == '\n' && p + 1 < cap && (input[p + 1] == '\n' || input[p + 1] == '\r')) {
                  break;
                }
                ++p;
              } else {
                break;
              }
            }
            block_end = std::max(p, std::min(input.size(), hdr_end + 16));
          }
          if (!emit(kDlpPrivateKeyPem, pos, block_end, 100, false)) return res;
          pos = block_end;
        } else {
          pos += 11;
        }
      }
    }

    // 2. AWS Access Keys (AKIA / ASIA + 16 uppercase alnum)
    if (!stopped && (en & kDlpAwsKey) != 0 && hasChar('A')) {
      if (hasChar('K')) scanPrefixedKey(input, "AKIA", 16, 16, true, kDlpAwsKey, emit);
      if (!stopped && hasChar('S')) scanPrefixedKey(input, "ASIA", 16, 16, true, kDlpAwsKey, emit);
    }

    // 3. Alibaba Cloud Access Keys (LTAI + 12..24 alnum)
    if (!stopped && (en & kDlpAlibabaKey) != 0 && hasChar('L') && hasChar('T')) {
      scanPrefixedKey(input, "LTAI", 12, 24, false, kDlpAlibabaKey, emit);
    }

    // 4. API Secret Keys (sk-, ghp_, gho_, github_pat_, xoxb-/xoxp-, AIza)
    if (!stopped && (en & kDlpApiSecretKey) != 0) {
      if (hasChar('s') && hasChar('-')) {
        scanPrefixedKey(input, "sk-", 16, 128, false, kDlpApiSecretKey, emit);
      }
      if (!stopped && hasChar('g') && hasChar('_')) {
        scanPrefixedKey(input, "ghp_", 32, 64, false, kDlpApiSecretKey, emit);
        if (!stopped) scanPrefixedKey(input, "gho_", 32, 64, false, kDlpApiSecretKey, emit);
        if (!stopped) scanPrefixedKey(input, "github_pat_", 24, 128, false, kDlpApiSecretKey, emit);
      }
      if (!stopped && hasChar('x') && hasChar('-')) {
        scanPrefixedKey(input, "xoxb-", 20, 128, false, kDlpApiSecretKey, emit);
        if (!stopped) scanPrefixedKey(input, "xoxp-", 20, 128, false, kDlpApiSecretKey, emit);
      }
      if (!stopped && hasChar('A') && hasChar('I')) {
        scanPrefixedKey(input, "AIza", 35, 35, false, kDlpApiSecretKey, emit);
      }
    }

    // 5. JWT Tokens (eyJ... . eyJ... . ...)
    if (!stopped && (en & kDlpJwtToken) != 0 && hasChar('e') && hasChar('y') && hasChar('J') &&
        hasChar('.')) {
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
    if (!stopped && (en & kDlpSecretAssignment) != 0 &&
        (hasChar('=') || (hasChar('"') && hasChar(':')))) {
      scanSecretAssignments(input, hasChar('='), hasChar('"') && hasChar(':'), emit);
    }

    // 7. Numeric PII & Payment Cards (China 18-digit ID, Luhn Credit Card, China 11-digit Mobile)
    if (!stopped && has_digit && (en & (kDlpCnIdCard | kDlpCreditCard | kDlpCnMobile)) != 0) {
      scanNumericPii(input, en, emit);
    }

    // 8. Email Addresses
    if (!stopped && (en & kDlpEmail) != 0 && hasChar('@') && hasChar('.')) {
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

  [[nodiscard]] static bool isSecretKeyName(std::string_view key, bool allow_passwd) noexcept {
    switch (key.size()) {
    case 6:
      return Syntax::detail::iequals(key, "secret") ||
             (allow_passwd && Syntax::detail::iequals(key, "passwd"));
    case 7:
      return Syntax::detail::iequals(key, "api_key");
    case 8:
      return Syntax::detail::iequals(key, "password");
    case 12:
      return Syntax::detail::iequals(key, "access_token");
    default:
      return false;
    }
  }

  template <typename EmitFn>
  static void scanSecretAssignments(std::string_view input, bool has_eq, bool has_json,
                                    EmitFn& emit) {
    const char* data = input.data();
    const size_t n = input.size();

    // Form A: `key=value` anchored on SIMD `std::memchr('=')` (1 pass instead of 5 full scans!)
    if (has_eq) {
      size_t pos = 0;
      while (pos < n) {
        const void* found = std::memchr(data + pos, '=', n - pos);
        if (found == nullptr) break;
        const size_t eq = static_cast<size_t>(static_cast<const char*>(found) - data);
        size_t ks = eq;
        const size_t min_ks = (eq > 14) ? (eq - 14) : 0;
        while (ks > min_ks &&
               (Syntax::detail::isAsciiAlnum(input[ks - 1]) || input[ks - 1] == '_')) {
          --ks;
        }
        const std::string_view key = input.substr(ks, eq - ks);
        if (isSecretKeyName(key, true) && isBoundaryBefore(input, ks)) {
          const size_t vs = eq + 1;
          size_t ve = vs;
          while (ve < n && input[ve] != '&' && input[ve] != ' ' && input[ve] != '"' &&
                 input[ve] != '\'' && input[ve] != ';' && input[ve] != '\r' && input[ve] != '\n') {
            ++ve;
          }
          if (ve > vs + 3) {
            if (!emit(kDlpSecretAssignment, vs, ve, 90, false)) return;
          }
          pos = ve;
        } else {
          pos = eq + 1;
        }
      }
    }

    // Form B: JSON `"key" : "value"` anchored on SIMD `std::memchr(':')` (1 pass instead of 4!)
    // Handles escaped quotes `\"` inside JSON strings so trailing secret bytes never leak!
    if (has_json) {
      size_t pos = 0;
      while (pos < n) {
        const void* found = std::memchr(data + pos, ':', n - pos);
        if (found == nullptr) break;
        const size_t colon = static_cast<size_t>(static_cast<const char*>(found) - data);

        // Walk backward over optional whitespace to closing `"` of the JSON key
        size_t qend = colon;
        while (qend > 0 && Syntax::detail::isAsciiSpace(input[qend - 1])) --qend;
        if (qend > 1 && input[qend - 1] == '"') {
          const size_t key_end = qend - 1;
          size_t key_start = key_end;
          const size_t min_ks = (key_end > 14) ? (key_end - 14) : 0;
          while (key_start > min_ks && input[key_start - 1] != '"') {
            --key_start;
          }
          if (key_start > 0 && input[key_start - 1] == '"' &&
              isSecretKeyName(input.substr(key_start, key_end - key_start), false)) {
            size_t p = colon + 1;
            while (p < n && Syntax::detail::isAsciiSpace(input[p])) ++p;
            if (p < n && input[p] == '"') {
              const size_t vs = ++p;
              while (p < n && input[p] != '\r' && input[p] != '\n') {
                if (input[p] == '\\' && p + 1 < n) {
                  p += 2; // Skip escaped character (including `\"`) inside JSON string
                  continue;
                }
                if (input[p] == '"') {
                  break;
                }
                ++p;
              }
              if (p > vs + 3 && p < n && input[p] == '"') {
                if (!emit(kDlpSecretAssignment, vs, p, 92, false)) return;
              }
              pos = (p < n) ? (p + 1) : n;
              continue;
            }
          }
        }
        pos = colon + 1;
      }
    }
  }

  [[nodiscard]] static bool isValidCnMobilePrefix(char d1, char d2) noexcept {
    // Official MIIT China mobile 3-digit prefixes:
    // 13[0-9], 14[5-9], 15[0-3,5-9], 16[2,5-7], 17[0-8], 18[0-9], 19[0-3,5-9]
    switch (d1) {
    case '3':
    case '8':
      return d2 >= '0' && d2 <= '9';
    case '4':
      return d2 >= '5' && d2 <= '9';
    case '5':
    case '9':
      return (d2 >= '0' && d2 <= '3') || (d2 >= '5' && d2 <= '9');
    case '6':
      return d2 == '2' || (d2 >= '5' && d2 <= '7');
    case '7':
      return d2 >= '0' && d2 <= '8';
    default:
      return false;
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

      // B) Check Luhn Credit Card (Visa 4, Mastercard 5 & 2221-2720, Amex/Diners/JCB 3, Discover/UnionPay 6)
      if ((enabled & kDlpCreditCard) != 0 &&
          (input[i] == '2' || input[i] == '3' || input[i] == '4' || input[i] == '5' ||
           input[i] == '6')) {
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
        bool valid_iin = true;
        if (input[i] == '2') {
          // Mastercard 2-series BIN range: strictly 16 digits starting with 2221..2720
          if (dlen != 16) {
            valid_iin = false;
          } else {
            const int bin4 = (digits[0] - '0') * 1000 + (digits[1] - '0') * 100 +
                             (digits[2] - '0') * 10 + (digits[3] - '0');
            valid_iin = (bin4 >= 2221 && bin4 <= 2720);
          }
        }
        if (valid_iin && dlen >= 13 && dlen <= 19 && isBoundaryAfter(input, p)) {
          if (verifyLuhn(std::string_view(digits.data(), dlen))) {
            if (!emit(kDlpCreditCard, i, p, 97, true)) return;
            i = p - 1;
            continue;
          }
        }
      }

      // C) Check 11-digit China Mobile number with strict MIIT prefix validation
      if ((enabled & kDlpCnMobile) != 0 && i + 11 <= n && input[i] == '1' &&
          isValidCnMobilePrefix(input[i + 1], input[i + 2]) && isBoundaryAfter(input, i + 11)) {
        bool all_digits = true;
        for (size_t k = 3; k < 11; ++k) {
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

  [[nodiscard]] static bool isAssetFileExt(std::string_view tld) noexcept {
    static constexpr std::array<std::string_view, 13> kAssetExts = {
        "png", "jpg", "jpeg", "webp", "gif", "svg", "avif",
        "ico", "bmp", "tiff", "woff", "ttf", "otf",
    };
    for (std::string_view ext : kAssetExts) {
      if (Syntax::detail::iequals(tld, ext)) {
        return true;
      }
    }
    return false;
  }

  template <typename EmitFn>
  static void scanEmails(std::string_view input, EmitFn& emit) {
    const size_t n = input.size();
    for (size_t at = 1; (at = input.find('@', at)) != std::string_view::npos; ++at) {
      // Bounded backward walk (<= 65 bytes) prevents O(N^2) under pathological `@` floods
      const size_t min_ls = (at > 65) ? (at - 65) : 0;
      size_t ls = at;
      while (ls > min_ls &&
             (Syntax::detail::isAsciiAlnum(input[ls - 1]) || input[ls - 1] == '.' ||
              input[ls - 1] == '_' || input[ls - 1] == '%' || input[ls - 1] == '+' ||
              input[ls - 1] == '-')) {
        --ls;
      }
      if (ls == at || (at - ls) > 64) continue;

      size_t de = at + 1;
      size_t last_dot = std::string_view::npos;
      const size_t max_de = std::min(n, at + 256);
      while (de < max_de && (Syntax::detail::isAsciiAlnum(input[de]) || input[de] == '.' ||
                             input[de] == '-')) {
        if (input[de] == '.') last_dot = de;
        ++de;
      }
      if (last_dot == std::string_view::npos || last_dot <= at + 1 || (de - last_dot - 1) < 2 ||
          (de - last_dot - 1) > 16) {
        continue;
      }
      const std::string_view tld = input.substr(last_dot + 1, de - last_dot - 1);
      bool alpha_tld = true;
      for (char c : tld) {
        if (!Syntax::detail::isAsciiAlpha(c)) {
          alpha_tld = false;
          break;
        }
      }
      if (!alpha_tld || isAssetFileExt(tld)) {
        continue;
      }
      if (!emit(kDlpEmail, ls, de, 92, false)) return;
      at = de;
    }
  }
};

} // namespace Common
} // namespace Wge
