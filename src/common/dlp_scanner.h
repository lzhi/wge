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
#include <bit>
#include <cstddef>
#include <cstdint>
#include <cstring>
#include <string>
#include <string_view>
#include <vector>

#if defined(__SSE2__) && !defined(WGE_FORCE_SWAR_FOR_TEST)
#include <emmintrin.h>
#endif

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

    const uint32_t en = cfg.enabled_categories;
    const char* const p = input.data();
    const size_t n = input.size();

    auto emit = [&](DlpCategory cat, size_t s, size_t e, uint8_t conf, bool csum) -> bool {
      if (res.findings.size() >= cfg.max_findings) {
        res.truncated = true;
        return false;
      }
      res.categories_mask |= cat;
      res.findings.push_back(DlpFinding{cat, s, e, conf, csum});
      return true;
    };

    const uint16_t anchor_mask = buildAnchorMask(en);
    ScanState st{};
    size_t i = 0;

#if defined(__SSE2__) && !defined(WGE_FORCE_SWAR_FOR_TEST)
    if (n >= 26) {
      if ((kAnchorLut[static_cast<uint8_t>(p[0])] & anchor_mask) != 0) {
        if (!maybeHandleAnchor(input, 0, en, st, emit)) {
          return res;
        }
      }
      i = 1;

      const __m128i v_dash = _mm_set1_epi8('-');
      const __m128i v_und = _mm_set1_epi8('_');
      const __m128i v_eq = _mm_set1_epi8('=');
      const __m128i v_col = _mm_set1_epi8(':');
      const __m128i v_at = _mm_set1_epi8('@');
      const __m128i v_A = _mm_set1_epi8('A');
      const __m128i v_L = _mm_set1_epi8('L');
      const __m128i v_J = _mm_set1_epi8('J');
      const __m128i v_dsub = _mm_set1_epi8(static_cast<char>('1' - 128));
      const __m128i v_dcmp = _mm_set1_epi8(static_cast<char>(8 - 128));
      const __m128i v_0_sub = _mm_set1_epi8(static_cast<char>('0' - 128));
      const __m128i v_10_cmp = _mm_set1_epi8(static_cast<char>(10 - 128));
      const __m128i v_0x20 = _mm_set1_epi8(0x20);
      const __m128i v_a_sub = _mm_set1_epi8(static_cast<char>('a' - 128));
      const __m128i v_26_cmp = _mm_set1_epi8(static_cast<char>(26 - 128));

      if ((en & kDlpAllMask) == kDlpAllMask) [[likely]] {
        for (; i + 25 <= n; i += 16) {
          const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
          const __m128i vp = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i - 1));
          const __m128i v8 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i + 8));
          const __m128i v9 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i + 9));

          const __m128i vp_dig = _mm_cmplt_epi8(_mm_sub_epi8(vp, v_0_sub), v_10_cmp);
          const __m128i vp_alp =
              _mm_cmplt_epi8(_mm_sub_epi8(_mm_or_si128(vp, v_0x20), v_a_sub), v_26_cmp);
          const __m128i vp_alnum = _mm_or_si128(vp_dig, vp_alp);

          // Every valid CnMobile (11d), CreditCard (>=13 chars, no adjacent separators), or
          // CnIdCard (18d) has at least one ASCII digit at offset +8 or +9.
          const __m128i v89_dig =
              _mm_or_si128(_mm_cmplt_epi8(_mm_sub_epi8(v8, v_0_sub), v_10_cmp),
                           _mm_cmplt_epi8(_mm_sub_epi8(v9, v_0_sub), v_10_cmp));
          const __m128i md =
              _mm_and_si128(_mm_cmplt_epi8(_mm_sub_epi8(v, v_dsub), v_dcmp), v89_dig);

          // Digits '1'..'8', ':', 'A', and 'L' all require !isAlnum(prev).
          const __m128i m_bnd = _mm_andnot_si128(
              vp_alnum,
              _mm_or_si128(_mm_or_si128(md, _mm_cmpeq_epi8(v, v_col)),
                           _mm_or_si128(_mm_cmpeq_epi8(v, v_A), _mm_cmpeq_epi8(v, v_L))));

          // '-', '_', and '=' never match immediately after a digit (PEM "--" handles digit-before-
          // first-dash at the second dash via pem_pos = pos - 1).
          const __m128i m_sym = _mm_andnot_si128(
              vp_dig,
              _mm_or_si128(_mm_cmpeq_epi8(v, v_dash),
                           _mm_or_si128(_mm_cmpeq_epi8(v, v_und), _mm_cmpeq_epi8(v, v_eq))));

          // 'J' ("eyJ") requires an alphabetic predecessor ('y').
          const __m128i m_j_at = _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_J), vp_alp),
                                              _mm_cmpeq_epi8(v, v_at));

          int mask = _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m_bnd, m_sym), m_j_at));
          while (mask != 0) {
            const int bit = std::countr_zero(static_cast<unsigned>(mask));
            mask &= (mask - 1);
            if (!maybeHandleAnchor(input, i + static_cast<size_t>(bit), en, st, emit)) {
              return res;
            }
          }
        }
      } else {
        const __m128i e_dash = _mm_set1_epi8((anchor_mask & kAncDash) ? -1 : 0);
        const __m128i e_und = _mm_set1_epi8((anchor_mask & kAncUnder) ? -1 : 0);
        const __m128i e_eq = _mm_set1_epi8((anchor_mask & kAncEq) ? -1 : 0);
        const __m128i e_col = _mm_set1_epi8((anchor_mask & kAncColon) ? -1 : 0);
        const __m128i e_at = _mm_set1_epi8((anchor_mask & kAncAt) ? -1 : 0);
        const __m128i e_A = _mm_set1_epi8((anchor_mask & kAncA) ? -1 : 0);
        const __m128i e_L = _mm_set1_epi8((anchor_mask & kAncL) ? -1 : 0);
        const __m128i e_J = _mm_set1_epi8((anchor_mask & kAncJ) ? -1 : 0);
        const __m128i e_dig = _mm_set1_epi8((anchor_mask & kAncDigit) ? -1 : 0);

        for (; i + 25 <= n; i += 16) {
          const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
          const __m128i vp = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i - 1));
          const __m128i v8 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i + 8));
          const __m128i v9 = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i + 9));

          const __m128i vp_dig = _mm_cmplt_epi8(_mm_sub_epi8(vp, v_0_sub), v_10_cmp);
          const __m128i vp_alp =
              _mm_cmplt_epi8(_mm_sub_epi8(_mm_or_si128(vp, v_0x20), v_a_sub), v_26_cmp);
          const __m128i vp_alnum = _mm_or_si128(vp_dig, vp_alp);
          const __m128i v89_dig =
              _mm_or_si128(_mm_cmplt_epi8(_mm_sub_epi8(v8, v_0_sub), v_10_cmp),
                           _mm_cmplt_epi8(_mm_sub_epi8(v9, v_0_sub), v_10_cmp));

          const __m128i md = _mm_and_si128(
              _mm_and_si128(_mm_cmplt_epi8(_mm_sub_epi8(v, v_dsub), v_dcmp), v89_dig), e_dig);
          const __m128i m_bnd = _mm_andnot_si128(
              vp_alnum,
              _mm_or_si128(_mm_or_si128(md, _mm_and_si128(_mm_cmpeq_epi8(v, v_col), e_col)),
                           _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_A), e_A),
                                        _mm_and_si128(_mm_cmpeq_epi8(v, v_L), e_L))));
          const __m128i m_sym = _mm_andnot_si128(
              vp_dig,
              _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_dash), e_dash),
                           _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_und), e_und),
                                        _mm_and_si128(_mm_cmpeq_epi8(v, v_eq), e_eq))));
          const __m128i m_j_at = _mm_or_si128(
              _mm_and_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_J), e_J), vp_alp),
              _mm_and_si128(_mm_cmpeq_epi8(v, v_at), e_at));

          int mask = _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m_bnd, m_sym), m_j_at));
          while (mask != 0) {
            const int bit = std::countr_zero(static_cast<unsigned>(mask));
            mask &= (mask - 1);
            if (!maybeHandleAnchor(input, i + static_cast<size_t>(bit), en, st, emit)) {
              return res;
            }
          }
        }
      }
    }
#else
    auto hasZeroByte = [](uint64_t x) noexcept -> uint64_t {
      return (x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL;
    };
    for (; i + 8 <= n; i += 8) {
      uint64_t w = 0;
      std::memcpy(&w, p + i, sizeof(w));
      uint64_t hit = 0;
      if (anchor_mask & kAncDash) hit |= hasZeroByte(w ^ 0x2D2D2D2D2D2D2D2DULL);
      if (anchor_mask & kAncUnder) hit |= hasZeroByte(w ^ 0x5F5F5F5F5F5F5F5FULL);
      if (anchor_mask & kAncEq) hit |= hasZeroByte(w ^ 0x3D3D3D3D3D3D3D3DULL);
      if (anchor_mask & kAncColon) hit |= hasZeroByte(w ^ 0x3A3A3A3A3A3A3A3AULL);
      if (anchor_mask & kAncAt) hit |= hasZeroByte(w ^ 0x4040404040404040ULL);
      if (anchor_mask & kAncA) hit |= hasZeroByte(w ^ 0x4141414141414141ULL);
      if (anchor_mask & kAncL) hit |= hasZeroByte(w ^ 0x4C4C4C4C4C4C4C4CULL);
      if (anchor_mask & kAncJ) hit |= hasZeroByte(w ^ 0x4A4A4A4A4A4A4A4AULL);
      if (anchor_mask & kAncDigit) {
        // Detect any byte in ['1', '8']: (b - '1') < 8 without borrowing across lanes.
        const uint64_t hi_clear = ~w & 0x8080808080808080ULL;
        const uint64_t ge1 = ((w & 0x7F7F7F7F7F7F7F7FULL) + 0x4F4F4F4F4F4F4F4FULL); // >= '1' sets bit 7
        const uint64_t lt9 = ((w & 0x7F7F7F7F7F7F7F7FULL) + 0x4747474747474747ULL); // >= '9' sets bit 7
        hit |= hi_clear & ge1 & ~lt9;
      }
      if (hit != 0) {
        for (size_t k = 0; k < 8; ++k) {
          if ((kAnchorLut[static_cast<uint8_t>(p[i + k])] & anchor_mask) != 0) {
            if (!maybeHandleAnchor(input, i + k, en, st, emit)) {
              return res;
            }
          }
        }
      }
    }
#endif

    for (; i < n; ++i) {
      if ((kAnchorLut[static_cast<uint8_t>(p[i])] & anchor_mask) != 0) {
        if (!maybeHandleAnchor(input, i, en, st, emit)) {
          return res;
        }
      }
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
  static constexpr uint16_t kAncDash = 1u << 0;
  static constexpr uint16_t kAncUnder = 1u << 1;
  static constexpr uint16_t kAncEq = 1u << 2;
  static constexpr uint16_t kAncColon = 1u << 3;
  static constexpr uint16_t kAncAt = 1u << 4;
  static constexpr uint16_t kAncA = 1u << 5;
  static constexpr uint16_t kAncL = 1u << 6;
  static constexpr uint16_t kAncJ = 1u << 7;
  static constexpr uint16_t kAncDigit = 1u << 8;

  static constexpr uint8_t kCcDigit = 1u << 0;
  static constexpr uint8_t kCcUpper = 1u << 1;
  static constexpr uint8_t kCcLower = 1u << 2;
  static constexpr uint8_t kCcAlnum = kCcDigit | kCcUpper | kCcLower;
  static constexpr uint8_t kCcIdent = kCcAlnum | (1u << 3);     // + '_'
  static constexpr uint8_t kCcKeyTail = kCcIdent | (1u << 4);   // + '-' (also Base64URL)
  static constexpr uint8_t kCcSpace = 1u << 5;
  static constexpr uint8_t kCcEmailLoc = 1u << 6;
  static constexpr uint8_t kCcSecStop = 1u << 7;

  static constexpr std::array<uint16_t, 256> kAnchorLut = []() constexpr {
    std::array<uint16_t, 256> t{};
    t[static_cast<uint8_t>('-')] = kAncDash;
    t[static_cast<uint8_t>('_')] = kAncUnder;
    t[static_cast<uint8_t>('=')] = kAncEq;
    t[static_cast<uint8_t>(':')] = kAncColon;
    t[static_cast<uint8_t>('@')] = kAncAt;
    t[static_cast<uint8_t>('A')] = kAncA;
    t[static_cast<uint8_t>('L')] = kAncL;
    t[static_cast<uint8_t>('J')] = kAncJ;
    for (int c = '1'; c <= '8'; ++c) {
      t[static_cast<size_t>(c)] = kAncDigit;
    }
    return t;
  }();

  static constexpr std::array<uint8_t, 256> kCharClass = []() constexpr {
    std::array<uint8_t, 256> t{};
    for (int c = '0'; c <= '9'; ++c) t[c] |= kCcDigit | kCcEmailLoc;
    for (int c = 'A'; c <= 'Z'; ++c) t[c] |= kCcUpper | kCcEmailLoc;
    for (int c = 'a'; c <= 'z'; ++c) t[c] |= kCcLower | kCcEmailLoc;
    t[static_cast<uint8_t>('_')] |= (1u << 3) | kCcEmailLoc;
    t[static_cast<uint8_t>('-')] |= (1u << 4) | kCcEmailLoc;
    t[static_cast<uint8_t>('.')] |= kCcEmailLoc;
    t[static_cast<uint8_t>('%')] |= kCcEmailLoc;
    t[static_cast<uint8_t>('+')] |= kCcEmailLoc;
    t[static_cast<uint8_t>(' ')] |= kCcSpace | kCcSecStop;
    t[static_cast<uint8_t>('\t')] |= kCcSpace;
    t[static_cast<uint8_t>('\n')] |= kCcSpace | kCcSecStop;
    t[static_cast<uint8_t>('\r')] |= kCcSpace | kCcSecStop;
    t[static_cast<uint8_t>('\f')] |= kCcSpace;
    t[static_cast<uint8_t>('\v')] |= kCcSpace;
    t[static_cast<uint8_t>('&')] |= kCcSecStop;
    t[static_cast<uint8_t>('"')] |= kCcSecStop;
    t[static_cast<uint8_t>('\'')] |= kCcSecStop;
    t[static_cast<uint8_t>(';')] |= kCcSecStop;
    return t;
  }();

  struct ScanState {
    size_t pem_skip{0};
    size_t aws_akia_skip{0};
    size_t aws_asia_skip{0};
    size_t ali_skip{0};
    size_t api_sk_skip{0};
    size_t api_stripe_skip{0};
    size_t api_ghp_skip{0};
    size_t api_gho_skip{0};
    size_t api_ghpat_skip{0};
    size_t api_xoxb_skip{0};
    size_t api_xoxp_skip{0};
    size_t api_aiza_skip{0};
    size_t jwt_skip{0};
    size_t sec_eq_skip{0};
    size_t sec_json_skip{0};
    size_t num_skip{0};
    size_t email_skip{0};
  };

  [[nodiscard]] static constexpr uint16_t buildAnchorMask(uint32_t en) noexcept {
    uint16_t m = 0;
    if (en & (kDlpPrivateKeyPem | kDlpApiSecretKey)) m |= kAncDash;
    if (en & kDlpApiSecretKey) m |= kAncUnder;
    if (en & kDlpSecretAssignment) m |= kAncEq | kAncColon;
    if (en & kDlpEmail) m |= kAncAt;
    if (en & (kDlpAwsKey | kDlpApiSecretKey)) m |= kAncA;
    if (en & kDlpAlibabaKey) m |= kAncL;
    if (en & kDlpJwtToken) m |= kAncJ;
    if (en & (kDlpCnIdCard | kDlpCreditCard | kDlpCnMobile)) m |= kAncDigit;
    return m;
  }

  [[nodiscard]] static inline bool isDigitFast(char c) noexcept {
    return (kCharClass[static_cast<uint8_t>(c)] & kCcDigit) != 0;
  }

  [[nodiscard]] static inline bool isAlnumFast(char c) noexcept {
    return (kCharClass[static_cast<uint8_t>(c)] & kCcAlnum) != 0;
  }

  [[nodiscard]] static inline bool isIdentFast(char c) noexcept {
    return (kCharClass[static_cast<uint8_t>(c)] & kCcIdent) != 0;
  }

  [[nodiscard]] static inline bool isSpaceFast(char c) noexcept {
    return (kCharClass[static_cast<uint8_t>(c)] & kCcSpace) != 0;
  }

  [[nodiscard]] static inline bool isBoundaryBefore(const char* p, size_t pos) noexcept {
    return pos == 0 || !isIdentFast(p[pos - 1]);
  }

  [[nodiscard]] static inline bool isBoundaryAfter(const char* p, size_t n, size_t end) noexcept {
    return end >= n || !isIdentFast(p[end]);
  }

  template <typename EmitFn>
  static inline bool tryPrefixedKeyAt(const char* p, size_t n, size_t start, size_t prefix_len,
                                      size_t min_tail, size_t max_tail, bool upper_alnum_only,
                                      DlpCategory cat, size_t& skip_until, EmitFn& emit) {
    if (!isBoundaryBefore(p, start)) {
      skip_until = start + prefix_len;
      return true;
    }
    size_t end = start + prefix_len;
    const size_t max_end = std::min(n, end + max_tail);
    if (upper_alnum_only) {
      while (end < max_end && (kCharClass[static_cast<uint8_t>(p[end])] & (kCcUpper | kCcDigit))) {
        ++end;
      }
    } else {
      while (end < max_end && (kCharClass[static_cast<uint8_t>(p[end])] & kCcKeyTail)) {
        ++end;
      }
    }
    const size_t tail_len = end - (start + prefix_len);
    if (tail_len >= min_tail && isBoundaryAfter(p, n, end)) {
      skip_until = end;
      return emit(cat, start, end, 98, false);
    }
    skip_until = start + prefix_len;
    return true;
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
    case 10:
      return Syntax::detail::iequals(key, "api_secret");
    case 12:
      return Syntax::detail::iequals(key, "access_token");
    case 13:
      return Syntax::detail::iequals(key, "client_secret");
    default:
      return false;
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

  [[nodiscard]] static bool isAssetFileExt(std::string_view tld) noexcept {
    if (tld.size() == 3) {
      return Syntax::detail::iequals(tld, "png") || Syntax::detail::iequals(tld, "jpg") ||
             Syntax::detail::iequals(tld, "gif") || Syntax::detail::iequals(tld, "svg") ||
             Syntax::detail::iequals(tld, "ico") || Syntax::detail::iequals(tld, "bmp") ||
             Syntax::detail::iequals(tld, "ttf") || Syntax::detail::iequals(tld, "otf");
    }
    if (tld.size() == 4) {
      return Syntax::detail::iequals(tld, "jpeg") || Syntax::detail::iequals(tld, "webp") ||
             Syntax::detail::iequals(tld, "avif") || Syntax::detail::iequals(tld, "tiff") ||
             Syntax::detail::iequals(tld, "woff");
    }
    return false;
  }

  static constexpr std::array<uint8_t, 256> kCardSpanLut = []() constexpr {
    std::array<uint8_t, 256> t{};
    for (int c = '0'; c <= '9'; ++c) t[static_cast<size_t>(c)] = 1;
    t[static_cast<uint8_t>('-')] = 1;
    t[static_cast<uint8_t>(' ')] = 1;
    return t;
  }();

  [[nodiscard]] static inline bool all8Digits(const char* s) noexcept {
    uint64_t w = 0;
    std::memcpy(&w, s, sizeof(w));
    return ((w & 0xF0F0F0F0F0F0F0F0ULL) == 0x3030303030303030ULL) &&
           (((w + 0x0606060606060606ULL) & 0xF0F0F0F0F0F0F0F0ULL) == 0x3030303030303030ULL);
  }

  [[nodiscard]] static inline bool all4Digits(const char* s) noexcept {
    uint32_t w = 0;
    std::memcpy(&w, s, sizeof(w));
    return ((w & 0xF0F0F0F0U) == 0x30303030U) &&
           (((w + 0x06060606U) & 0xF0F0F0F0U) == 0x30303030U);
  }

  template <typename EmitFn>
  static inline bool maybeHandleAnchor(std::string_view input, size_t pos, uint32_t en,
                                       ScanState& st, EmitFn& emit) {
    const char* const p = input.data();
    const size_t n = input.size();
    const char c = p[pos];

    if (c >= '1' && c <= '8') {
      if (pos < st.num_skip || pos + 11 > n) return true;
      if (pos > 0 && isAlnumFast(p[pos - 1])) return true;
      if (c == '1') {
        // Only CnIdCard (11..15, 18 digits) and CnMobile (13..19, 11 digits) start with '1':
        // both require 11 contiguous digits and never start with "10".
        if (p[pos + 1] == '0' || !all8Digits(p + pos) || !all4Digits(p + pos + 7)) {
          return true;
        }
      } else if (c == '7' || c == '8') {
        if ((en & kDlpCnIdCard) == 0 || pos + 18 > n ||
            (p[pos + 1] != '1' && (c != '8' || p[pos + 1] != '2')) || !all8Digits(p + pos) ||
            !all8Digits(p + pos + 8) || !isDigitFast(p[pos + 16])) {
          return true;
        }
      } else {
        // '2'..'6': only CnIdCard (18 digits) or CreditCard (13..19 digits + optional '-'/' ').
        if (pos + 13 > n) return true;
        const char next1 = p[pos + 1];
        if (c == '2' && (next1 == '0' || next1 == '8' || next1 == '9')) {
          return true;
        }
        if (!isDigitFast(next1) &&
            !((next1 == '-' || next1 == ' ') && isDigitFast(p[pos + 2]))) {
          return true;
        }
        if ((kCardSpanLut[static_cast<uint8_t>(p[pos + 2])] &
             kCardSpanLut[static_cast<uint8_t>(p[pos + 3])] &
             kCardSpanLut[static_cast<uint8_t>(p[pos + 6])] &
             kCardSpanLut[static_cast<uint8_t>(p[pos + 9])] &
             kCardSpanLut[static_cast<uint8_t>(p[pos + 12])]) == 0) {
          return true;
        }
        if (!isDigitFast(p[pos + 4]) && !isDigitFast(p[pos + 5])) {
          return true;
        }
        if (!isDigitFast(p[pos + 12]) && (pos + 13 >= n || !isDigitFast(p[pos + 13]))) {
          return true;
        }
      }
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == ':') {
      if (pos < st.sec_json_skip || pos < 8 || pos + 6 >= n) return true;
      const char after = p[pos + 1];
      if (after != '"' && !isSpaceFast(after)) return true;
      if (p[pos - 1] == '"') {
        const unsigned char last_ch = static_cast<unsigned char>(p[pos - 2]) | 32u;
        if (last_ch == 't') {
          const bool s6 = p[pos - 8] == '"' && (static_cast<unsigned char>(p[pos - 7]) | 32u) == 's';
          const bool s10 =
              pos >= 12 && p[pos - 12] == '"' && (static_cast<unsigned char>(p[pos - 7]) | 32u) == 's';
          const bool s13 =
              pos >= 15 && p[pos - 15] == '"' && (static_cast<unsigned char>(p[pos - 7]) | 32u) == 's';
          if (!s6 && !s10 && !s13) {
            return true;
          }
        } else if (last_ch == 'y') {
          if (pos < 9 || p[pos - 9] != '"' || p[pos - 5] != '_') return true;
        } else if (last_ch == 'd') {
          if (pos < 10 || p[pos - 10] != '"' ||
              (static_cast<unsigned char>(p[pos - 9]) | 32u) != 'p') {
            return true;
          }
        } else if (last_ch == 'n') {
          if (pos < 14 || p[pos - 14] != '"' || p[pos - 7] != '_') return true;
        } else {
          return true;
        }
      } else if (!isSpaceFast(p[pos - 1])) {
        return true;
      }
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == '-') {
      const size_t pem_pos =
          (pos > 0 && p[pos - 1] == '-' && (pos + 5 >= n || p[pos + 5] != 'B')) ? (pos - 1) : pos;
      const bool maybe_pem = (pem_pos >= st.pem_skip && pem_pos + 11 <= n &&
                              p[pem_pos + 1] == '-' && p[pem_pos + 4] == '-' &&
                              p[pem_pos + 5] == 'B');
      const char prev = (pos >= 2) ? p[pos - 1] : '\0';
      const bool maybe_api = (prev == 'k' && p[pos - 2] == 's') ||
                             ((prev == 'b' || prev == 'p') && pos >= 4 && p[pos - 2] == 'x');
      if (!maybe_pem && !maybe_api) return true;
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == 'A') {
      if (pos + 20 > n) return true;
      const char next1 = p[pos + 1];
      const char next2 = p[pos + 2];
      if (!(((next1 == 'K' || next1 == 'S') && next2 == 'I') || (next1 == 'I' && next2 == 'z'))) {
        return true;
      }
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == '=') {
      if (pos < st.sec_eq_skip || pos < 6) return true;
      const unsigned char last_ch = static_cast<unsigned char>(p[pos - 1]) | 32u;
      if (last_ch == 't') {
        if ((static_cast<unsigned char>(p[pos - 6]) | 32u) != 's') return true;
      } else if (last_ch == 'd') {
        if ((static_cast<unsigned char>(p[pos - 6]) | 32u) != 'p' &&
            (pos < 8 || (static_cast<unsigned char>(p[pos - 8]) | 32u) != 'p')) {
          return true;
        }
      } else if (last_ch == 'y') {
        if (pos < 7 || p[pos - 4] != '_') return true;
      } else if (last_ch == 'n') {
        if (pos < 12 || p[pos - 6] != '_') return true;
      } else {
        return true;
      }
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == '_') {
      if (pos < 3) return true;
      const char prev = p[pos - 1];
      const bool maybe_gh = ((prev == 'p' || prev == 'o') && p[pos - 2] == 'h') ||
                            (prev == 't' && pos >= 10 && p[pos - 2] == 'a' && p[pos - 4] == '_');
      const bool maybe_stripe = (prev == 'e' || prev == 't') && pos >= 7 && p[pos - 5] == '_' &&
                                p[pos - 6] == 'k' && (p[pos - 7] == 's' || p[pos - 7] == 'r');
      if (!maybe_gh && !maybe_stripe) {
        return true;
      }
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == 'L') {
      if (pos < st.ali_skip || pos + 16 > n || p[pos + 1] != 'T' || p[pos + 2] != 'A') return true;
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == 'J') {
      if (pos < 2 || pos - 2 < st.jwt_skip || p[pos - 1] != 'y' || p[pos - 2] != 'e') return true;
      return handleAnchorAt(input, pos, en, st, emit);
    }

    if (c == '@') {
      if (pos == 0 || pos < st.email_skip) return true;
      return handleAnchorAt(input, pos, en, st, emit);
    }

    return true;
  }

  template <typename EmitFn>
#if defined(__GNUC__) || defined(__clang__)
  __attribute__((noinline))
#endif
  static bool handleAnchorAt(std::string_view input, size_t pos, uint32_t en, ScanState& st,
                             EmitFn& emit) {
    const char* const p = input.data();
    const size_t n = input.size();
    const char c = p[pos];

    // Fast path for the most frequent anchors in benign JSON/HTTP payloads: digits and ':'
    if (c >= '1' && c <= '8') {
      if (pos < st.num_skip || pos + 11 > n) return true;
      if (pos > 0 && isAlnumFast(p[pos - 1])) return true;

      // Quick length/shape rejection before invoking full checksum validators.
      if (c == '1') {
        if (!isDigitFast(p[pos + 1]) || !isDigitFast(p[pos + 4]) || !isDigitFast(p[pos + 10])) {
          size_t end = pos + 1;
          while (end < n && isDigitFast(p[end])) ++end;
          st.num_skip = end;
          return true;
        }
      } else if (c == '7' || c == '8') {
        if ((en & kDlpCnIdCard) == 0 || pos + 18 > n ||
            (p[pos + 1] != '1' && p[pos + 1] != '2') || !isDigitFast(p[pos + 10])) {
          size_t end = pos + 1;
          while (end < n && isDigitFast(p[end])) ++end;
          st.num_skip = end;
          return true;
        }
      } else {
        // '2'..'6': requires either a second digit or '-'/' ' followed by a digit.
        const char next1 = p[pos + 1];
        if (!isDigitFast(next1) &&
            !((next1 == '-' || next1 == ' ') && isDigitFast(p[pos + 2]))) {
          st.num_skip = pos + 1;
          return true;
        }
      }

      // A) 18-char China Resident ID (GB 11643-1999)
      if ((en & kDlpCnIdCard) != 0 && pos + 18 <= n && isBoundaryAfter(p, n, pos + 18)) {
        if (verifyCnId18(input.substr(pos, 18))) {
          st.num_skip = pos + 18;
          return emit(kDlpCnIdCard, pos, pos + 18, 99, true);
        }
      }

      // B) Luhn Credit Card (ISO/IEC 7812 IIN + network-specific digit length + Luhn mod-10)
      if ((en & kDlpCreditCard) != 0 && c >= '2' && c <= '6') {
        std::array<char, 20> digits{};
        size_t dlen = 0;
        size_t q = pos;
        while (q < n && dlen < 20) {
          if (isDigitFast(p[q])) {
            digits[dlen++] = p[q++];
          } else if ((p[q] == '-' || p[q] == ' ') && q + 1 < n && isDigitFast(p[q + 1]) &&
                     dlen > 0 && dlen < 19) {
            ++q;
          } else {
            break;
          }
        }
        bool valid_iin = false;
        if (dlen >= 13 && dlen <= 19) {
          const int bin4 = (digits[0] - '0') * 1000 + (digits[1] - '0') * 100 +
                           (digits[2] - '0') * 10 + (digits[3] - '0');
          switch (c) {
          case '2': // Mastercard 2-series (2221..2720, 16 digits)
            valid_iin = (dlen == 16 && bin4 >= 2221 && bin4 <= 2720);
            break;
          case '3':
            if (digits[1] == '4' || digits[1] == '7') {
              valid_iin = (dlen == 15); // American Express
            } else if (digits[1] == '5') {
              valid_iin = (bin4 >= 3528 && bin4 <= 3589 && dlen >= 16 && dlen <= 19); // JCB
            } else if ((digits[1] == '0' && digits[2] <= '5') || digits[1] == '6' ||
                       digits[1] == '8' || digits[1] == '9') {
              valid_iin = (dlen == 14 || dlen == 16); // Diners Club
            }
            break;
          case '4': // Visa (13, 16, or 19 digits; never 18)
            valid_iin = (dlen == 13 || dlen == 16 || dlen == 19);
            break;
          case '5': // Mastercard 51..55 (16 digits)
            valid_iin = (digits[1] >= '1' && digits[1] <= '5' && dlen == 16);
            break;
          case '6': // UnionPay 62 (16..19 digits) & Discover 6011/644..649/65 (16 or 19 digits)
            if (digits[1] == '2') {
              valid_iin = (dlen >= 16 && dlen <= 19);
            } else if (bin4 == 6011 || (bin4 >= 6440 && bin4 <= 6499) || digits[1] == '5') {
              valid_iin = (dlen == 16 || dlen == 19);
            }
            break;
          default:
            break;
          }
        }
        if (valid_iin && isBoundaryAfter(p, n, q)) {
          if (verifyLuhn(std::string_view(digits.data(), dlen))) {
            st.num_skip = q;
            return emit(kDlpCreditCard, pos, q, 97, true);
          }
        }
      }

      // C) 11-digit China Mobile number with strict MIIT prefix validation
      if ((en & kDlpCnMobile) != 0 && c == '1' && isValidCnMobilePrefix(p[pos + 1], p[pos + 2]) &&
          isBoundaryAfter(p, n, pos + 11)) {
        bool all_digits = true;
        for (size_t k = 3; k < 11; ++k) {
          if (!isDigitFast(p[pos + k])) {
            all_digits = false;
            break;
          }
        }
        if (all_digits) {
          st.num_skip = pos + 11;
          return emit(kDlpCnMobile, pos, pos + 11, 88, false);
        }
      }

      // Skip remainder of current contiguous digit run to stay O(n).
      size_t end = pos + 1;
      while (end < n && isDigitFast(p[end])) ++end;
      st.num_skip = end;
      return true;
    }

    switch (c) {
    case ':': {
      // JSON Secret Assignment: `"key" : "value"`
      if (pos < st.sec_json_skip || pos < 8 || pos + 6 >= n) return true;
      const char after = p[pos + 1];
      if (after != '"' && !isSpaceFast(after)) return true;

      size_t qend = pos;
      if (p[qend - 1] != '"') {
        while (qend > 0 && isSpaceFast(p[qend - 1])) --qend;
      }
      if (qend < 8 || p[qend - 1] != '"') return true;
      const unsigned char last_ch = static_cast<unsigned char>(p[qend - 2]) | 32u;
      if (last_ch != 't' && last_ch != 'd' && last_ch != 'y' && last_ch != 'n') return true;

      const size_t key_end = qend - 1;
      size_t key_start = key_end;
      const size_t min_ks = (key_end > 16) ? (key_end - 16) : 0;
      while (key_start > min_ks && p[key_start - 1] != '"') {
        --key_start;
      }
      if (key_start > 0 && p[key_start - 1] == '"' &&
          isSecretKeyName(input.substr(key_start, key_end - key_start), false)) {
        size_t vp = pos + 1;
        while (vp < n && isSpaceFast(p[vp])) ++vp;
        if (vp < n && p[vp] == '"') {
          const size_t vs = ++vp;
          while (vp < n && p[vp] != '\r' && p[vp] != '\n') {
            if (p[vp] == '\\' && vp + 1 < n) {
              vp += 2; // Skip escaped character (including `\"`) inside JSON string
              continue;
            }
            if (p[vp] == '"') break;
            ++vp;
          }
          st.sec_json_skip = (vp < n) ? (vp + 1) : n;
          if (vp > vs + 3 && vp < n && p[vp] == '"') {
            return emit(kDlpSecretAssignment, vs, vp, 92, false);
          }
        }
      }
      return true;
    }

    case '=': {
      // Query/Form/Env Secret Assignment: `key=value` or `key="value"` / `key='value'`
      if (pos < st.sec_eq_skip || pos < 6) return true;
      const unsigned char last_ch = static_cast<unsigned char>(p[pos - 1]) | 32u;
      if (last_ch != 't' && last_ch != 'd' && last_ch != 'y' && last_ch != 'n') return true;

      size_t ks = pos;
      const size_t min_ks = (pos > 16) ? (pos - 16) : 0;
      while (ks > min_ks && isIdentFast(p[ks - 1])) {
        --ks;
      }
      const std::string_view key = input.substr(ks, pos - ks);
      if (isSecretKeyName(key, true) && isBoundaryBefore(p, ks)) {
        size_t vs = pos + 1;
        if (vs < n && (p[vs] == '"' || p[vs] == '\'')) {
          const char qch = p[vs++];
          size_t ve = vs;
          while (ve < n && p[ve] != '\r' && p[ve] != '\n') {
            if (p[ve] == '\\' && ve + 1 < n) {
              ve += 2;
              continue;
            }
            if (p[ve] == qch) break;
            ++ve;
          }
          st.sec_eq_skip = (ve < n && p[ve] == qch) ? (ve + 1) : ve;
          if (ve > vs + 3 && ve < n && p[ve] == qch) {
            return emit(kDlpSecretAssignment, vs, ve, 90, false);
          }
        } else {
          size_t ve = vs;
          while (ve < n && (kCharClass[static_cast<uint8_t>(p[ve])] & kCcSecStop) == 0) {
            ++ve;
          }
          st.sec_eq_skip = ve;
          if (ve > vs + 3) {
            return emit(kDlpSecretAssignment, vs, ve, 90, false);
          }
        }
      }
      return true;
    }

    case '-': {
      // 1. PEM Private Keys (`-----BEGIN ... PRIVATE KEY-----`)
      const size_t pem_pos =
          (pos > 0 && p[pos - 1] == '-' && (pos + 5 >= n || p[pos + 5] != 'B')) ? (pos - 1) : pos;
      if ((en & kDlpPrivateKeyPem) != 0 && pem_pos >= st.pem_skip && pem_pos + 11 <= n &&
          p[pem_pos + 1] == '-' && std::memcmp(p + pem_pos, "-----BEGIN ", 11) == 0) {
        // The header marker must start within 48 bytes of "-----BEGIN ", so only search that
        // window (48 + 16 bytes). An unbounded find() here made every "-----BEGIN " anchor rescan
        // to the end of the input: O(n^2) on adversarial bodies.
        constexpr size_t kPemHdrWindow = 48 + 16;
        size_t hdr_end = input.substr(pem_pos, kPemHdrWindow).find("PRIVATE KEY-----");
        if (hdr_end != std::string_view::npos) {
          hdr_end += pem_pos;
        }
        if (hdr_end != std::string_view::npos && (hdr_end - pem_pos) <= 48) {
          size_t block_end = input.find("PRIVATE KEY-----", hdr_end + 16);
          if (block_end != std::string_view::npos) {
            block_end += 16;
          } else {
            const size_t cap = std::min(n, hdr_end + 16 + 4096);
            size_t bp = hdr_end + 16;
            while (bp < cap) {
              const char bc = p[bp];
              if (isAlnumFast(bc) || bc == '+' || bc == '/' || bc == '=' || bc == '-' ||
                  bc == ' ' || bc == '\t' || bc == '\r' || bc == '\n') {
                if (bc == '\n' && bp + 1 < cap && (p[bp + 1] == '\n' || p[bp + 1] == '\r')) {
                  break;
                }
                ++bp;
              } else {
                break;
              }
            }
            block_end = std::max(bp, std::min(n, hdr_end + 16));
          }
          st.pem_skip = block_end;
          if (!emit(kDlpPrivateKeyPem, pem_pos, block_end, 100, false)) return false;
        } else {
          st.pem_skip = pem_pos + 11;
        }
      }

      // 2. Dash-anchored API keys (`sk-`, `xoxb-`, `xoxp-`)
      if ((en & kDlpApiSecretKey) != 0 && pos >= 2) {
        const char prev = p[pos - 1];
        if (prev == 'k' && p[pos - 2] == 's') {
          const size_t start = pos - 2;
          if (start >= st.api_sk_skip) {
            if (!tryPrefixedKeyAt(p, n, start, 3, 16, 128, false, kDlpApiSecretKey, st.api_sk_skip,
                                  emit)) {
              return false;
            }
          }
        } else if ((prev == 'b' || prev == 'p') && pos >= 4 && p[pos - 2] == 'x' &&
                   p[pos - 3] == 'o' && p[pos - 4] == 'x') {
          const size_t start = pos - 4;
          size_t& skip = (prev == 'b') ? st.api_xoxb_skip : st.api_xoxp_skip;
          if (start >= skip) {
            if (!tryPrefixedKeyAt(p, n, start, 5, 20, 128, false, kDlpApiSecretKey, skip, emit)) {
              return false;
            }
          }
        }
      }
      return true;
    }

    case '_': {
      // Underscore-anchored API keys (`ghp_`, `gho_`, `github_pat_`, `sk_live_`, `sk_test_`, `rk_live_`)
      if (pos < 3) return true;
      const char prev = p[pos - 1];
      if ((prev == 'p' || prev == 'o') && p[pos - 2] == 'h' && p[pos - 3] == 'g') {
        const size_t start = pos - 3;
        size_t& skip = (prev == 'p') ? st.api_ghp_skip : st.api_gho_skip;
        if (start >= skip) {
          return tryPrefixedKeyAt(p, n, start, 4, 32, 64, false, kDlpApiSecretKey, skip, emit);
        }
      } else if (prev == 't' && pos >= 10 && pos - 10 >= st.api_ghpat_skip &&
                 std::memcmp(p + pos - 10, "github_pat_", 11) == 0) {
        return tryPrefixedKeyAt(p, n, pos - 10, 11, 24, 128, false, kDlpApiSecretKey,
                                st.api_ghpat_skip, emit);
      } else if ((prev == 'e' || prev == 't') && pos >= 7 && pos - 7 >= st.api_stripe_skip &&
                 (std::memcmp(p + pos - 7, "sk_live_", 8) == 0 ||
                  std::memcmp(p + pos - 7, "sk_test_", 8) == 0 ||
                  std::memcmp(p + pos - 7, "rk_live_", 8) == 0 ||
                  std::memcmp(p + pos - 7, "rk_test_", 8) == 0)) {
        return tryPrefixedKeyAt(p, n, pos - 7, 8, 16, 128, false, kDlpApiSecretKey,
                                st.api_stripe_skip, emit);
      }
      return true;
    }

    case 'A': {
      if (pos + 20 > n) return true;
      const char next1 = p[pos + 1];
      if ((en & kDlpAwsKey) != 0 && (next1 == 'K' || next1 == 'S') && p[pos + 2] == 'I' &&
          p[pos + 3] == 'A') {
        size_t& skip = (next1 == 'K') ? st.aws_akia_skip : st.aws_asia_skip;
        if (pos >= skip) {
          return tryPrefixedKeyAt(p, n, pos, 4, 16, 16, true, kDlpAwsKey, skip, emit);
        }
      } else if ((en & kDlpApiSecretKey) != 0 && next1 == 'I' && pos >= st.api_aiza_skip &&
                 pos + 39 <= n && p[pos + 2] == 'z' && p[pos + 3] == 'a') {
        return tryPrefixedKeyAt(p, n, pos, 4, 35, 35, false, kDlpApiSecretKey, st.api_aiza_skip,
                                emit);
      }
      return true;
    }

    case 'L': {
      if (pos >= st.ali_skip && pos + 16 <= n && p[pos + 1] == 'T' && p[pos + 2] == 'A' &&
          p[pos + 3] == 'I') {
        return tryPrefixedKeyAt(p, n, pos, 4, 12, 24, false, kDlpAlibabaKey, st.ali_skip, emit);
      }
      return true;
    }

    case 'J': {
      // JWT Token (`eyJ... . eyJ... . ...`)
      if (pos < 2 || p[pos - 1] != 'y' || p[pos - 2] != 'e') return true;
      const size_t start = pos - 2;
      if (start < st.jwt_skip) return true;
      size_t end = start;
      int dots = 0;
      size_t first_dot = std::string_view::npos;
      while (end < n) {
        const char bc = p[end];
        if ((kCharClass[static_cast<uint8_t>(bc)] & kCcKeyTail) != 0) {
          ++end;
        } else if (bc == '.') {
          ++dots;
          if (dots == 1) {
            first_dot = end;
          } else if (dots == 3) {
            // Every `eyJ` before first_dot belongs to the same contiguous run and also sees >= 3
            // dots; breaking here and advancing jwt_skip to first_dot + 1 visits each segment at
            // most 3 times across the entire input (strictly O(n)) while preserving valid 2-dot
            // JWTs starting in later segments (e.g. "eyJjunk.eyJhdr.eyJpay.sig").
            break;
          }
          ++end;
        } else {
          break;
        }
      }
      if (dots == 2 && (end - start) >= 24) {
        st.jwt_skip = end;
        return emit(kDlpJwtToken, start, end, 98, false);
      }
      if (dots >= 3 && first_dot != std::string_view::npos) {
        st.jwt_skip = first_dot + 1;
      } else {
        // dots < 2 (no later start in [start, end) can have 2 dots), or dots == 2 with
        // (end - start) < 24 (any later start in [start, end) is strictly shorter with <= 2 dots).
        st.jwt_skip = end;
      }
      return true;
    }

    case '@': {
      // Email Address
      if (pos == 0 || pos < st.email_skip) return true;
      const size_t min_ls = (pos > 65) ? (pos - 65) : 0;
      size_t ls = pos;
      while (ls > min_ls && (kCharClass[static_cast<uint8_t>(p[ls - 1])] & kCcEmailLoc) != 0) {
        --ls;
      }
      if (ls == pos || (pos - ls) > 64) return true;

      size_t de = pos + 1;
      size_t last_dot = std::string_view::npos;
      const size_t max_de = std::min(n, pos + 256);
      while (de < max_de && (isAlnumFast(p[de]) || p[de] == '.' || p[de] == '-')) {
        if (p[de] == '.') last_dot = de;
        ++de;
      }
      if (last_dot == std::string_view::npos || last_dot <= pos + 1 ||
          (de - last_dot - 1) < 2 || (de - last_dot - 1) > 16) {
        return true;
      }
      const std::string_view tld = input.substr(last_dot + 1, de - last_dot - 1);
      for (char tc : tld) {
        if ((kCharClass[static_cast<uint8_t>(tc)] & (kCcUpper | kCcLower)) == 0) {
          return true;
        }
      }
      if (isAssetFileExt(tld)) {
        return true;
      }
      st.email_skip = de + 1;
      return emit(kDlpEmail, ls, de, 92, false);
    }

    default:
      return true;
    }
  }
};

} // namespace Common
} // namespace Wge
