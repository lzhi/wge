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
#include <limits>
#include <string>
#include <string_view>

#if defined(__SSE2__) && !defined(WGE_FORCE_SWAR_FOR_TEST)
#include <emmintrin.h>
#endif

namespace Wge {
namespace Common {

enum CanonicalizeFlag : uint32_t {
  kCanonicalizeFlagNone = 0,
  kCanonicalizeFlagUrlDecoded = 1u << 0,
  kCanonicalizeFlagUnicodeUrlDecoded = 1u << 1,
  kCanonicalizeFlagHtmlEntityDecoded = 1u << 2,
  kCanonicalizeFlagBackslashDecoded = 1u << 3,
  kCanonicalizeFlagNullStripped = 1u << 4,
  kCanonicalizeFlagMultiLayer = 1u << 5,
  kCanonicalizeFlagDepthLimitHit = 1u << 6,
  kCanonicalizeFlagTruncated = 1u << 7,
  kCanonicalizeFlagOverlongUtf8 = 1u << 8,
};

struct CanonicalizeConfig {
  uint32_t max_depth{5};
  size_t max_output_bytes{65536};
  bool decode_plus_as_space{true};
  bool strip_null_bytes{true};
  bool decode_url{true};
  bool decode_html_entities{true};
  bool decode_backslash_escapes{true};
  bool decode_overlong_utf8{true};
  // Maximum input bytes scanned in pass 0 (0 = automatic bound derived from max_output_bytes:
  // max(cap * 4, min(cap * 8, 65536)) so shrinking transforms like NUL-stripping or leading-zero
  // HTML entities cannot force O(input_size) work on multi-MB bodies).
  size_t max_input_bytes{0};
};

struct CanonicalizeResult {
  std::string_view original_view_;
  std::string owned_;
  bool uses_owned_{false};
  uint32_t layers_decoded_{0};
  bool truncated_{false};
  uint32_t flags_{kCanonicalizeFlagNone};

  // Safe across moves/copies (never holds a string_view into sibling std::string).
  std::string_view view() const noexcept {
    return uses_owned_ ? std::string_view(owned_) : original_view_;
  }
  bool modified() const noexcept { return uses_owned_; }
  bool hasFlag(CanonicalizeFlag f) const noexcept { return (flags_ & static_cast<uint32_t>(f)) != 0; }
};

/**
 * Bounded iterative fixed-point canonicalizer with a zero-allocation fast path.
 * Unwraps nested URL (%XX, %uXXXX), HTML numeric/named entities, JS/CSS backslash/hex/unicode/
 * octal escapes, overlong UTF-8 ASCII encodings (%c0%af, %e0%80%af, ...), full-width ASCII
 * homoglyphs (U+FF01..U+FF5E), and embedded NUL bytes.
 */
class AutoCanonicalize {
public:
  static CanonicalizeResult canonicalize(std::string_view input,
                                         const CanonicalizeConfig& config = {}) {
    CanonicalizeResult res;
    if (input.empty()) {
      res.original_view_ = input;
      return res;
    }

    const size_t cap = config.max_output_bytes == 0 ? 65536 : config.max_output_bytes;
    const uint8_t trig_mask = buildTriggerMask(config);

    if (config.max_depth == 0 || trig_mask == 0) {
      if (input.size() > cap) {
        res.original_view_ = input.substr(0, cap);
        res.truncated_ = true;
        res.flags_ |= kCanonicalizeFlagTruncated;
      } else {
        res.original_view_ = input;
      }
      return res;
    }

    const size_t default_input_cap =
        (cap > std::numeric_limits<size_t>::max() / 8)
            ? std::numeric_limits<size_t>::max()
            : std::max<size_t>(cap * 4, std::min<size_t>(cap * 8, 65536));
    const size_t input_cap =
        config.max_input_bytes == 0 ? default_input_cap : std::max<size_t>(config.max_input_bytes, cap);
    const bool input_capped = input.size() > input_cap;
    const std::string_view bounded_input = input_capped ? input.substr(0, input_cap) : input;

    // Pass 0 decodes directly into res.owned_ with lazy allocation:
    // benign inputs (including query strings with literal '&' or '%') incur ZERO heap allocations.
    uint32_t flags = kCanonicalizeFlagNone;
    bool truncated = input_capped;
    if (input_capped) {
      flags |= kCanonicalizeFlagTruncated;
    }
    {
      uint32_t pass_flags = kCanonicalizeFlagNone;
      bool pass_truncated = false;
      const bool changed =
          decodePass</*ProbeOnly=*/false>(bounded_input, res.owned_, config, trig_mask, cap,
                                          pass_flags, pass_truncated);
      if (!changed) {
        if (input.size() > cap) {
          res.original_view_ = input.substr(0, cap);
          res.truncated_ = true;
          res.flags_ |= kCanonicalizeFlagTruncated;
        } else {
          res.original_view_ = input;
        }
        return res;
      }
      flags |= pass_flags;
      if (pass_truncated) {
        truncated = true;
        flags |= kCanonicalizeFlagTruncated;
      }
    }

    uint32_t layers = 1;
    std::string_view current_view = res.owned_;
    std::string alt_buf;

    for (uint32_t depth = 1; depth < config.max_depth; ++depth) {
      std::string& next = (depth % 2 == 1) ? alt_buf : res.owned_;
      next.clear();

      uint32_t pass_flags = kCanonicalizeFlagNone;
      bool pass_truncated = false;
      const bool changed =
          decodePass</*ProbeOnly=*/false>(current_view, next, config, trig_mask, cap, pass_flags,
                                          pass_truncated);
      flags |= pass_flags;
      if (pass_truncated) {
        truncated = true;
        flags |= kCanonicalizeFlagTruncated;
      }

      if (!changed) {
        break;
      }

      ++layers;
      current_view = next;
    }

    if (layers >= 2) {
      flags |= kCanonicalizeFlagMultiLayer;
    }

    // Check if another pass would still decode (zero-allocation probe).
    if (layers == config.max_depth) {
      uint32_t probe_flags = 0;
      bool probe_trunc = false;
      std::string dummy;
      if (decodePass</*ProbeOnly=*/true>(current_view, dummy, config, trig_mask, cap, probe_flags,
                                         probe_trunc)) {
        flags |= kCanonicalizeFlagDepthLimitHit;
      }
    }

    res.uses_owned_ = true;
    if (layers % 2 == 0) {
      res.owned_ = std::move(alt_buf);
    }
    res.layers_decoded_ = layers;
    res.truncated_ = truncated;
    res.flags_ = flags;
    return res;
  }

private:
  static constexpr uint8_t kTrigNull = 1u << 0;
  static constexpr uint8_t kTrigUrl = 1u << 1;
  static constexpr uint8_t kTrigHtml = 1u << 2;
  static constexpr uint8_t kTrigPlus = 1u << 3;
  static constexpr uint8_t kTrigBs = 1u << 4;
  static constexpr uint8_t kTrigOverlong = 1u << 5;
  static constexpr uint8_t kTrigAll =
      kTrigNull | kTrigUrl | kTrigHtml | kTrigPlus | kTrigBs | kTrigOverlong;

  static constexpr std::array<uint8_t, 256> kTriggerLut = []() constexpr {
    std::array<uint8_t, 256> t{};
    t[0x00] = kTrigNull;
    t[static_cast<uint8_t>('%')] = kTrigUrl;
    t[static_cast<uint8_t>('&')] = kTrigHtml;
    t[static_cast<uint8_t>('+')] = kTrigPlus;
    t[static_cast<uint8_t>('\\')] = kTrigBs;
    t[0xC0] = kTrigOverlong;
    t[0xC1] = kTrigOverlong;
    t[0xC2] = kTrigOverlong;
    t[0xE0] = kTrigOverlong;
    t[0xE2] = kTrigOverlong;
    t[0xEF] = kTrigOverlong;
    t[0xF0] = kTrigOverlong;
    return t;
  }();

  static constexpr std::array<int8_t, 256> kHexTable = []() constexpr {
    std::array<int8_t, 256> t{};
    for (int i = 0; i < 256; ++i) t[i] = -1;
    for (int c = '0'; c <= '9'; ++c) t[c] = static_cast<int8_t>(c - '0');
    for (int c = 'a'; c <= 'f'; ++c) t[c] = static_cast<int8_t>(10 + (c - 'a'));
    for (int c = 'A'; c <= 'F'; ++c) t[c] = static_cast<int8_t>(10 + (c - 'A'));
    return t;
  }();

  static inline uint8_t buildTriggerMask(const CanonicalizeConfig& config) noexcept {
    uint8_t m = 0;
    if (config.strip_null_bytes) m |= kTrigNull;
    if (config.decode_url) m |= kTrigUrl;
    if (config.decode_html_entities) m |= kTrigHtml;
    if (config.decode_plus_as_space) m |= kTrigPlus;
    if (config.decode_backslash_escapes) m |= kTrigBs;
    if (config.decode_overlong_utf8) m |= kTrigOverlong;
    return m;
  }

  static inline int hexVal(char c) noexcept {
    return kHexTable[static_cast<unsigned char>(c)];
  }

  static inline bool isAsciiDigit(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return u >= '0' && u <= '9';
  }

  static inline bool isAsciiAlpha(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return (u >= 'a' && u <= 'z') || (u >= 'A' && u <= 'Z');
  }

  static inline char toLowerAscii(char c) noexcept {
    const unsigned char u = static_cast<unsigned char>(c);
    return (u >= 'A' && u <= 'Z') ? static_cast<char>(u + ('a' - 'A')) : c;
  }

  static inline size_t findNextTrigger(const char* p, size_t pos, size_t limit,
                                       uint8_t trig_mask) noexcept {
    size_t i = pos;
#if defined(__SSE2__) && !defined(WGE_FORCE_SWAR_FOR_TEST)
    if (trig_mask == kTrigAll) [[likely]] {
      const __m128i v_nul = _mm_setzero_si128();
      const __m128i v_pct = _mm_set1_epi8('%');
      const __m128i v_amp = _mm_set1_epi8('&');
      const __m128i v_pls = _mm_set1_epi8('+');
      const __m128i v_bs = _mm_set1_epi8('\\');
      const __m128i v_fe = _mm_set1_epi8(static_cast<char>(0xFE));
      const __m128i v_c0 = _mm_set1_epi8(static_cast<char>(0xC0));
      const __m128i v_ef = _mm_set1_epi8(static_cast<char>(0xEF));
      const __m128i v_e0 = _mm_set1_epi8(static_cast<char>(0xE0));
      const __m128i v_c2 = _mm_set1_epi8(static_cast<char>(0xC2));
      const __m128i v_e2 = _mm_set1_epi8(static_cast<char>(0xE2));
      const __m128i v_bf = _mm_set1_epi8(static_cast<char>(0xEF));

      for (; i + 16 <= limit; i += 16) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
        const __m128i m = _mm_or_si128(
            _mm_or_si128(_mm_cmpeq_epi8(v, v_nul), _mm_cmpeq_epi8(v, v_pct)),
            _mm_or_si128(_mm_cmpeq_epi8(v, v_amp),
                         _mm_or_si128(_mm_cmpeq_epi8(v, v_pls), _mm_cmpeq_epi8(v, v_bs))));
        int mask = _mm_movemask_epi8(_mm_or_si128(m, v));
        if (mask != 0) [[unlikely]] {
          const int ascii_mask = _mm_movemask_epi8(m);
          if (ascii_mask != mask) {
            const __m128i m_c01 = _mm_cmpeq_epi8(_mm_and_si128(v, v_fe), v_c0);
            const __m128i m_ef0 = _mm_cmpeq_epi8(_mm_and_si128(v, v_ef), v_e0);
            const __m128i m_zw = _mm_or_si128(
                _mm_cmpeq_epi8(v, v_e2),
                _mm_or_si128(_mm_cmpeq_epi8(v, v_c2), _mm_cmpeq_epi8(v, v_bf)));
            mask = ascii_mask | _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m_c01, m_ef0), m_zw));
            if (mask == 0) {
              continue;
            }
          }
          return i + static_cast<size_t>(std::countr_zero(static_cast<unsigned>(mask)));
        }
      }
    } else if (i + 16 <= limit) {
      const __m128i v_nul = _mm_setzero_si128();
      const __m128i v_pct = _mm_set1_epi8('%');
      const __m128i v_amp = _mm_set1_epi8('&');
      const __m128i v_pls = _mm_set1_epi8('+');
      const __m128i v_bs = _mm_set1_epi8('\\');
      const __m128i e_nul = _mm_set1_epi8((trig_mask & kTrigNull) ? -1 : 0);
      const __m128i e_pct = _mm_set1_epi8((trig_mask & kTrigUrl) ? -1 : 0);
      const __m128i e_amp = _mm_set1_epi8((trig_mask & kTrigHtml) ? -1 : 0);
      const __m128i e_pls = _mm_set1_epi8((trig_mask & kTrigPlus) ? -1 : 0);
      const __m128i e_bs = _mm_set1_epi8((trig_mask & kTrigBs) ? -1 : 0);
      const bool check_ov = (trig_mask & kTrigOverlong) != 0;
      const __m128i v_fe = _mm_set1_epi8(static_cast<char>(0xFE));
      const __m128i v_c0 = _mm_set1_epi8(static_cast<char>(0xC0));
      const __m128i v_ef = _mm_set1_epi8(static_cast<char>(0xEF));
      const __m128i v_e0 = _mm_set1_epi8(static_cast<char>(0xE0));
      const __m128i v_c2 = _mm_set1_epi8(static_cast<char>(0xC2));
      const __m128i v_e2 = _mm_set1_epi8(static_cast<char>(0xE2));
      const __m128i v_bf = _mm_set1_epi8(static_cast<char>(0xEF));

      for (; i + 16 <= limit; i += 16) {
        const __m128i v = _mm_loadu_si128(reinterpret_cast<const __m128i*>(p + i));
        __m128i m = _mm_or_si128(
            _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_nul), e_nul),
                         _mm_and_si128(_mm_cmpeq_epi8(v, v_pct), e_pct)),
            _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_amp), e_amp),
                         _mm_or_si128(_mm_and_si128(_mm_cmpeq_epi8(v, v_pls), e_pls),
                                      _mm_and_si128(_mm_cmpeq_epi8(v, v_bs), e_bs))));
        int mask = _mm_movemask_epi8(check_ov ? _mm_or_si128(m, v) : m);
        if (mask != 0) [[unlikely]] {
          if (check_ov) {
            const int ascii_mask = _mm_movemask_epi8(m);
            if (ascii_mask != mask) {
              const __m128i m_c01 = _mm_cmpeq_epi8(_mm_and_si128(v, v_fe), v_c0);
              const __m128i m_ef0 = _mm_cmpeq_epi8(_mm_and_si128(v, v_ef), v_e0);
              const __m128i m_zw = _mm_or_si128(
                  _mm_cmpeq_epi8(v, v_e2),
                  _mm_or_si128(_mm_cmpeq_epi8(v, v_c2), _mm_cmpeq_epi8(v, v_bf)));
              mask = ascii_mask | _mm_movemask_epi8(_mm_or_si128(_mm_or_si128(m_c01, m_ef0), m_zw));
              if (mask == 0) {
                continue;
              }
            }
          }
          return i + static_cast<size_t>(std::countr_zero(static_cast<unsigned>(mask)));
        }
      }
    }
#else
    auto hasZeroByte = [](uint64_t x) noexcept -> uint64_t {
      return (x - 0x0101010101010101ULL) & ~x & 0x8080808080808080ULL;
    };
    const bool check_ov = (trig_mask & kTrigOverlong) != 0;
    for (; i + 8 <= limit; i += 8) {
      uint64_t w = 0;
      std::memcpy(&w, p + i, sizeof(w));
      uint64_t hit = 0;
      if (trig_mask & kTrigNull) hit |= hasZeroByte(w);
      if (trig_mask & kTrigUrl) hit |= hasZeroByte(w ^ 0x2525252525252525ULL);
      if (trig_mask & kTrigHtml) hit |= hasZeroByte(w ^ 0x2626262626262626ULL);
      if (trig_mask & kTrigPlus) hit |= hasZeroByte(w ^ 0x2B2B2B2B2B2B2B2BULL);
      if (trig_mask & kTrigBs) hit |= hasZeroByte(w ^ 0x5C5C5C5C5C5C5C5CULL);
      if (check_ov && (w & 0x8080808080808080ULL) != 0) {
        hit |= hasZeroByte((w & 0xFEFEFEFEFEFEFEFEULL) ^ 0xC0C0C0C0C0C0C0C0ULL);
        hit |= hasZeroByte((w & 0xEFEFEFEFEFEFEFEFULL) ^ 0xE0E0E0E0E0E0E0E0ULL);
        hit |= hasZeroByte(w ^ 0xC2C2C2C2C2C2C2C2ULL);
        hit |= hasZeroByte(w ^ 0xE2E2E2E2E2E2E2E2ULL);
        hit |= hasZeroByte(w ^ 0xEFEFEFEFEFEFEFEFULL);
      }
      if (hit != 0) {
        for (size_t k = 0; k < 8; ++k) {
          if ((kTriggerLut[static_cast<uint8_t>(p[i + k])] & trig_mask) != 0) {
            return i + k;
          }
        }
      }
    }
#endif
    for (; i < limit; ++i) {
      if ((kTriggerLut[static_cast<uint8_t>(p[i])] & trig_mask) != 0) {
        return i;
      }
    }
    return limit;
  }

  static bool hasTriggerByte(std::string_view input, const CanonicalizeConfig& config) noexcept {
    const uint8_t trig_mask = buildTriggerMask(config);
    if (trig_mask == 0) {
      return false;
    }
    return findNextTrigger(input.data(), 0, input.size(), trig_mask) < input.size();
  }

  static inline bool appendByte(std::string& out, char b, size_t cap, bool strip_null,
                                uint32_t& flags, bool& truncated) {
    if (b == '\0' && strip_null) {
      flags |= kCanonicalizeFlagNullStripped;
      return true;
    }
    if (out.size() >= cap) {
      truncated = true;
      return false;
    }
    out.push_back(b);
    return true;
  }

  static inline bool appendCodePoint(std::string& out, uint32_t cp, size_t cap, bool strip_null,
                                     uint32_t& flags, bool& truncated) {
    // Fold full-width ASCII homoglyphs (U+FF01..U+FF5E -> '!'..'~', U+3000 -> ' ') and
    // Unicode division/fraction/set-minus slash homoglyphs (%u2215/%u2044 -> '/', %u2216 -> '\\').
    if (cp >= 0xFF01 && cp <= 0xFF5E) {
      cp -= 0xFEE0;
    } else if (cp == 0x3000) {
      cp = ' ';
    } else if (cp == 0x2215 || cp == 0x2044) {
      cp = '/';
    } else if (cp == 0x2216) {
      cp = '\\';
    }

    if (cp == 0) {
      if (strip_null) {
        flags |= kCanonicalizeFlagNullStripped;
        return true;
      }
      return appendByte(out, '\0', cap, false, flags, truncated);
    }
    if (cp <= 0x7F) {
      return appendByte(out, static_cast<char>(cp), cap, strip_null, flags, truncated);
    }
    if (cp <= 0x7FF) {
      if (out.size() + 2 > cap) {
        truncated = true;
        return false;
      }
      out.push_back(static_cast<char>(0xC0 | (cp >> 6)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      return true;
    }
    if (cp <= 0xFFFF) {
      if (cp >= 0xD800 && cp <= 0xDFFF) {
        // Replace lone UTF-16 surrogates with U+FFFD replacement char.
        cp = 0xFFFD;
      }
      if (out.size() + 3 > cap) {
        truncated = true;
        return false;
      }
      out.push_back(static_cast<char>(0xE0 | (cp >> 12)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      return true;
    }
    if (cp <= 0x10FFFF) {
      if (out.size() + 4 > cap) {
        truncated = true;
        return false;
      }
      out.push_back(static_cast<char>(0xF0 | (cp >> 18)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 12) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | ((cp >> 6) & 0x3F)));
      out.push_back(static_cast<char>(0x80 | (cp & 0x3F)));
      return true;
    }
    return appendByte(out, '?', cap, strip_null, flags, truncated);
  }

  static bool lookupNamedHtmlEntity(std::string_view name, bool has_semicolon, char& out_char) {
    // Normalize lowercase into a tiny stack buffer (all supported entity names are 2..7 chars).
    const size_t len = name.size();
    if (len < 2 || len > 7) {
      return false;
    }
    char lower_buf[8];
    for (size_t i = 0; i < len; ++i) {
      lower_buf[i] = toLowerAscii(name[i]);
    }
    const std::string_view lower(lower_buf, len);

    switch (len) {
    case 2:
      if (lower == "lt") { out_char = '<'; return true; }
      if (lower == "gt") { out_char = '>'; return true; }
      return false;
    case 3:
      if (lower == "amp") { out_char = '&'; return true; }
      if (!has_semicolon) return false;
      if (lower == "tab") { out_char = '\t'; return true; }
      if (lower == "sol") { out_char = '/'; return true; }
      if (lower == "num") { out_char = '#'; return true; }
      if (lower == "ast") { out_char = '*'; return true; }
      return false;
    case 4:
      if (lower == "quot") { out_char = '"'; return true; }
      if (lower == "apos") { out_char = '\''; return true; }
      if (!has_semicolon) return false;
      if (lower == "nbsp") { out_char = ' '; return true; }
      if (lower == "semi") { out_char = ';'; return true; }
      if (lower == "bsol") { out_char = '\\'; return true; }
      if (lower == "lpar") { out_char = '('; return true; }
      if (lower == "rpar") { out_char = ')'; return true; }
      if (lower == "lsqb") { out_char = '['; return true; }
      if (lower == "rsqb") { out_char = ']'; return true; }
      if (lower == "lcub") { out_char = '{'; return true; }
      if (lower == "rcub") { out_char = '}'; return true; }
      if (lower == "plus") { out_char = '+'; return true; }
      if (lower == "excl") { out_char = '!'; return true; }
      return false;
    case 5:
      if (!has_semicolon) return false;
      if (lower == "colon") { out_char = ':'; return true; }
      if (lower == "comma") { out_char = ','; return true; }
      if (lower == "quest") { out_char = '?'; return true; }
      if (lower == "grave") { out_char = '`'; return true; }
      return false;
    case 6:
      if (!has_semicolon) return false;
      if (lower == "equals") { out_char = '='; return true; }
      if (lower == "period") { out_char = '.'; return true; }
      if (lower == "percnt") { out_char = '%'; return true; }
      if (lower == "dollar") { out_char = '$'; return true; }
      if (lower == "verbar") { out_char = '|'; return true; }
      if (lower == "lowbar") { out_char = '_'; return true; }
      return false;
    case 7:
      if (has_semicolon && lower == "newline") { out_char = '\n'; return true; }
      return false;
    default:
      return false;
    }
  }

  template <bool ProbeOnly>
  static bool decodePass(std::string_view in, std::string& out, const CanonicalizeConfig& config,
                         uint8_t trig_mask, size_t cap, uint32_t& flags, bool& truncated) {
    bool changed = false;
    const char* const data = in.data();
    const size_t n = in.size();
    const size_t pre_limit = std::min(n, cap);
    size_t i = 0;
    size_t chunk_start = 0;

    auto ensureStarted = [&]() {
      if (!changed) {
        out.reserve(std::min(n, cap));
        if (i > 0) {
          out.append(data, i);
        }
        changed = true;
      }
    };

    while (i < n) {
      if (!changed) {
        const size_t next_trig = findNextTrigger(data, i, pre_limit, trig_mask);
        if (next_trig >= pre_limit) {
          if (n > cap) {
            truncated = true;
          }
          return false;
        }
        i = next_trig;
      } else {
        if (out.size() >= cap) {
          truncated = true;
          break;
        }
        const size_t avail = cap - out.size();
        // Bound literal trigger scanning to at most `avail` bytes from chunk_start: if no trigger
        // appears before max_copy_end, copying [chunk_start, max_copy_end) already fills `out`.
        const size_t max_copy_end = (avail <= n - chunk_start) ? (chunk_start + avail) : n;
        if (i >= max_copy_end) {
          out.append(data + chunk_start, avail);
          truncated = (max_copy_end < n);
          return true;
        }
        const size_t next_trig = findNextTrigger(data, i, max_copy_end, trig_mask);
        if (next_trig > chunk_start) {
          out.append(data + chunk_start, next_trig - chunk_start);
        }
        i = next_trig;
        chunk_start = i;
        if (i >= n) {
          break;
        }
        if (out.size() >= cap) {
          truncated = true;
          break;
        }
      }

      const char c = data[i];
      const uint8_t u = static_cast<uint8_t>(c);

      // 1. Raw NUL byte stripping (skip contiguous NUL runs in one tight loop).
      if (c == '\0' && config.strip_null_bytes) {
        if constexpr (ProbeOnly) return true;
        ensureStarted();
        flags |= kCanonicalizeFlagNullStripped;
        do {
          ++i;
        } while (i < n && data[i] == '\0');
        chunk_start = i;
        continue;
      }

      // 2. '+' -> ' ' (application/x-www-form-urlencoded).
      if (c == '+' && config.decode_plus_as_space) {
        if constexpr (ProbeOnly) return true;
        ensureStarted();
        if (!appendByte(out, ' ', cap, config.strip_null_bytes, flags, truncated)) {
          break;
        }
        flags |= kCanonicalizeFlagUrlDecoded;
        ++i;
        chunk_start = i;
        continue;
      }

      // 3. URL & IIS %uXXXX decoding.
      if (c == '%' && config.decode_url) {
        if (i + 5 < n && (data[i + 1] == 'u' || data[i + 1] == 'U')) {
          const int h0 = hexVal(data[i + 2]);
          const int h1 = hexVal(data[i + 3]);
          const int h2 = hexVal(data[i + 4]);
          const int h3 = hexVal(data[i + 5]);
          if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            const uint32_t cp = (static_cast<uint32_t>(h0) << 12) |
                                (static_cast<uint32_t>(h1) << 8) |
                                (static_cast<uint32_t>(h2) << 4) | static_cast<uint32_t>(h3);
            if (!appendCodePoint(out, cp, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagUnicodeUrlDecoded;
            i += 6;
            chunk_start = i;
            continue;
          }
        }
        if (i + 2 < n) {
          const int h0 = hexVal(data[i + 1]);
          const int h1 = hexVal(data[i + 2]);
          if (h0 >= 0 && h1 >= 0) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            const char byte_val = static_cast<char>((h0 << 4) | h1);
            if (!appendByte(out, byte_val, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagUrlDecoded;
            i += 3;
            chunk_start = i;
            continue;
          }
        }
      }

      // 4. HTML numeric & named entity decoding.
      if (c == '&' && config.decode_html_entities && i + 2 < n) {
        if (data[i + 1] == '#') {
          size_t j = i + 2;
          bool is_hex = false;
          if (j < n && (data[j] == 'x' || data[j] == 'X')) {
            is_hex = true;
            ++j;
          }
          // Skip leading zeros so "&#0000060;" decodes just like browsers do.
          const size_t digits_start = j;
          while (j < n && data[j] == '0') {
            ++j;
          }
          uint32_t cp = 0;
          size_t sig_digits = 0;
          bool overflow = false;
          while (j < n) {
            int d = is_hex ? hexVal(data[j]) : (isAsciiDigit(data[j]) ? (data[j] - '0') : -1);
            if (d < 0) {
              break;
            }
            ++sig_digits;
            if (sig_digits <= 8) {
              cp = cp * (is_hex ? 16u : 10u) + static_cast<uint32_t>(d);
              if (cp > 0x10FFFF) {
                overflow = true;
              }
            } else {
              overflow = true;
            }
            ++j;
          }
          if (j > digits_start && !overflow) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            if (j < n && data[j] == ';') {
              ++j;
            }
            if (!appendCodePoint(out, cp, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagHtmlEntityDecoded;
            i = j;
            chunk_start = i;
            continue;
          }
        } else if (isAsciiAlpha(data[i + 1])) {
          size_t j = i + 1;
          while (j < n && isAsciiAlpha(data[j]) && (j - (i + 1)) < 13) {
            ++j;
          }
          const bool has_semi = (j < n && data[j] == ';');
          char decoded_char = 0;
          if (lookupNamedHtmlEntity(in.substr(i + 1, j - (i + 1)), has_semi, decoded_char)) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            if (!appendByte(out, decoded_char, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagHtmlEntityDecoded;
            i = has_semi ? (j + 1) : j;
            chunk_start = i;
            continue;
          }
        }
      }

      // 5. Backslash / JS / hex / unicode / CSS-zero-padded / octal escapes.
      if (c == '\\' && config.decode_backslash_escapes && i + 1 < n) {
        const char next_c = data[i + 1];
        if ((next_c == 'x' || next_c == 'X') && i + 3 < n) {
          const int h0 = hexVal(data[i + 2]);
          const int h1 = hexVal(data[i + 3]);
          if (h0 >= 0 && h1 >= 0) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            const char byte_val = static_cast<char>((h0 << 4) | h1);
            if (!appendByte(out, byte_val, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagBackslashDecoded;
            i += 4;
            chunk_start = i;
            continue;
          }
        } else if (next_c == 'u' || next_c == 'U') {
          if (i + 2 < n && data[i + 2] == '{') {
            // ES6 \u{000...H..H} (allow bounded leading zeros, e.g. \u{00000000000061})
            size_t j = i + 3;
            uint32_t cp = 0;
            size_t leading_zeros = 0;
            while (j < n && data[j] == '0' && leading_zeros < 32) {
              ++leading_zeros;
              ++j;
            }
            size_t digits = 0;
            bool valid = true;
            while (j < n && data[j] != '}' && digits < 6) {
              int d = hexVal(data[j]);
              if (d < 0) {
                valid = false;
                break;
              }
              cp = (cp << 4) | static_cast<uint32_t>(d);
              ++digits;
              ++j;
            }
            if (valid && (digits >= 1 || leading_zeros >= 1) && j < n && data[j] == '}' &&
                cp <= 0x10FFFF) {
              if constexpr (ProbeOnly) return true;
              ensureStarted();
              if (!appendCodePoint(out, cp, cap, config.strip_null_bytes, flags, truncated)) {
                break;
              }
              flags |= kCanonicalizeFlagBackslashDecoded;
              i = j + 1;
              chunk_start = i;
              continue;
            }
          } else if (i + 5 < n) {
            const int h0 = hexVal(data[i + 2]);
            const int h1 = hexVal(data[i + 3]);
            const int h2 = hexVal(data[i + 4]);
            const int h3 = hexVal(data[i + 5]);
            if (h0 >= 0 && h1 >= 0 && h2 >= 0 && h3 >= 0) {
              if constexpr (ProbeOnly) return true;
              ensureStarted();
              const uint32_t cp = (static_cast<uint32_t>(h0) << 12) |
                                  (static_cast<uint32_t>(h1) << 8) |
                                  (static_cast<uint32_t>(h2) << 4) | static_cast<uint32_t>(h3);
              if (!appendCodePoint(out, cp, cap, config.strip_null_bytes, flags, truncated)) {
                break;
              }
              flags |= kCanonicalizeFlagBackslashDecoded;
              i += 6;
              chunk_start = i;
              continue;
            }
          }
        } else if (next_c == '0' && i + 3 < n && data[i + 2] == '0' && hexVal(data[i + 3]) >= 0) {
          // Zero-padded CSS hex escape like \00003c or \00ff21 (up to 6 hex digits + optional ws).
          if constexpr (ProbeOnly) return true;
          ensureStarted();
          size_t j = i + 1;
          uint32_t cp = 0;
          size_t digits = 0;
          while (j < n && digits < 6) {
            int d = hexVal(data[j]);
            if (d < 0) {
              break;
            }
            cp = (cp << 4) | static_cast<uint32_t>(d);
            ++digits;
            ++j;
          }
          if (j < n && (data[j] == ' ' || data[j] == '\t' || data[j] == '\n' || data[j] == '\r')) {
            ++j;
          }
          if (!appendCodePoint(out, cp, cap, config.strip_null_bytes, flags, truncated)) {
            break;
          }
          flags |= kCanonicalizeFlagBackslashDecoded;
          i = j;
          chunk_start = i;
          continue;
        } else if (next_c >= '0' && next_c <= '7') {
          // Octal escape \0..\377 (1..3 octal digits).
          if constexpr (ProbeOnly) return true;
          ensureStarted();
          size_t j = i + 1;
          uint32_t val = 0;
          size_t digits = 0;
          while (j < n && digits < 3 && data[j] >= '0' && data[j] <= '7') {
            uint32_t next_val = (val << 3) | static_cast<uint32_t>(data[j] - '0');
            if (next_val > 255) {
              break;
            }
            val = next_val;
            ++digits;
            ++j;
          }
          if (!appendByte(out, static_cast<char>(val), cap, config.strip_null_bytes, flags,
                          truncated)) {
            break;
          }
          flags |= kCanonicalizeFlagBackslashDecoded;
          i = j;
          chunk_start = i;
          continue;
        } else {
          char mapped = 0;
          bool is_escape = true;
          switch (next_c) {
          case 'n':
            mapped = '\n';
            break;
          case 'r':
            mapped = '\r';
            break;
          case 't':
            mapped = '\t';
            break;
          case 'b':
            mapped = '\b';
            break;
          case 'f':
            mapped = '\f';
            break;
          case 'v':
            mapped = '\v';
            break;
          case '\\':
            mapped = '\\';
            break;
          case '\'':
            mapped = '\'';
            break;
          case '"':
            mapped = '"';
            break;
          case '/':
            mapped = '/';
            break;
          default:
            is_escape = false;
            break;
          }
          if (is_escape) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            if (!appendByte(out, mapped, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagBackslashDecoded;
            i += 2;
            chunk_start = i;
            continue;
          }
        }
      }

      // 6. Overlong UTF-8 ASCII encodings (strictly invalid RFC 3629 UTF-8; never matches valid
      //    UTF-8 text such as CJK, European diacritics, Indic/Thai, or Emoji):
      //    - 2-byte: 0xC0..0xC1 + 0x80..0xBF  (e.g. %c0%af -> '/', %c1%9c -> '\', %c0%ae -> '.')
      //    - 3-byte: 0xE0 + 0x80..0x81 + 0x80..0xBF (e.g. %e0%80%af -> '/')
      //    - 4-byte: 0xF0 + 0x80 + 0x80..0x81 + 0x80..0xBF (e.g. %f0%80%80%af -> '/')
      if (u >= 0xC0u && config.decode_overlong_utf8) {
        if ((u == 0xC0u || u == 0xC1u) && i + 1 < n) {
          const uint8_t b1 = static_cast<uint8_t>(data[i + 1]);
          if ((b1 & 0xC0u) == 0x80u || b1 == '.' || b1 == '/' || b1 == '\\') {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            const char out_ch =
                ((b1 & 0xC0u) == 0x80u)
                    ? static_cast<char>((static_cast<uint32_t>(u & 0x1Fu) << 6) |
                                        static_cast<uint32_t>(b1 & 0x3Fu))
                    : static_cast<char>(b1);
            if (!appendByte(out, out_ch, cap, config.strip_null_bytes, flags, truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagOverlongUtf8;
            i += 2;
            chunk_start = i;
            continue;
          }
        } else if (u == 0xE0u && i + 2 < n) {
          const uint8_t b1 = static_cast<uint8_t>(data[i + 1]);
          const uint8_t b2 = static_cast<uint8_t>(data[i + 2]);
          if ((b1 == 0x80u || b1 == 0x81u) && (b2 & 0xC0u) == 0x80u) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            const uint32_t cp =
                (static_cast<uint32_t>(b1 & 0x3Fu) << 6) | static_cast<uint32_t>(b2 & 0x3Fu);
            if (!appendByte(out, static_cast<char>(cp), cap, config.strip_null_bytes, flags,
                            truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagOverlongUtf8;
            i += 3;
            chunk_start = i;
            continue;
          }
        } else if (u == 0xC2u && i + 1 < n && static_cast<uint8_t>(data[i + 1]) == 0xADu) {
          // Soft hyphen U+00AD (`%c2%ad`) used to split attack keywords.
          if constexpr (ProbeOnly) return true;
          ensureStarted();
          flags |= kCanonicalizeFlagOverlongUtf8;
          i += 2;
          chunk_start = i;
          continue;
        } else if (u == 0xE2u && i + 2 < n) {
          const uint8_t b1 = static_cast<uint8_t>(data[i + 1]);
          const uint8_t b2 = static_cast<uint8_t>(data[i + 2]);
          // Invisible zero-width chars: U+200B..U+200D (ZWSP/ZWNJ/ZWJ) and U+2060 (Word Joiner).
          if ((b1 == 0x80u && b2 >= 0x8Bu && b2 <= 0x8Du) || (b1 == 0x81u && b2 == 0xA0u)) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            flags |= kCanonicalizeFlagOverlongUtf8;
            i += 3;
            chunk_start = i;
            continue;
          }
        } else if (u == 0xEFu && i + 2 < n && static_cast<uint8_t>(data[i + 1]) == 0xBBu &&
                   static_cast<uint8_t>(data[i + 2]) == 0xBFu) {
          // UTF-8 BOM / ZWNBSP U+FEFF (`%ef%bb%bf`).
          if constexpr (ProbeOnly) return true;
          ensureStarted();
          flags |= kCanonicalizeFlagOverlongUtf8;
          i += 3;
          chunk_start = i;
          continue;
        } else if (u == 0xF0u && i + 3 < n) {
          const uint8_t b1 = static_cast<uint8_t>(data[i + 1]);
          const uint8_t b2 = static_cast<uint8_t>(data[i + 2]);
          const uint8_t b3 = static_cast<uint8_t>(data[i + 3]);
          if (b1 == 0x80u && (b2 == 0x80u || b2 == 0x81u) && (b3 & 0xC0u) == 0x80u) {
            if constexpr (ProbeOnly) return true;
            ensureStarted();
            const uint32_t cp =
                (static_cast<uint32_t>(b2 & 0x3Fu) << 6) | static_cast<uint32_t>(b3 & 0x3Fu);
            if (!appendByte(out, static_cast<char>(cp), cap, config.strip_null_bytes, flags,
                            truncated)) {
              break;
            }
            flags |= kCanonicalizeFlagOverlongUtf8;
            i += 4;
            chunk_start = i;
            continue;
          }
        }
      }

      // Literal trigger byte did not decode; leave chunk_start intact so it bulk-copies later.
      ++i;
    }

    if constexpr (!ProbeOnly) {
      if (changed && !truncated && chunk_start < n) {
        const size_t avail = cap - out.size();
        const size_t rem = n - chunk_start;
        if (rem > avail) {
          out.append(data + chunk_start, avail);
          truncated = true;
        } else {
          out.append(data + chunk_start, rem);
        }
      }
    }

    return changed;
  }
};

} // namespace Common
} // namespace Wge
