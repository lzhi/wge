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
 * Zero-heap-allocation HTML5 Tokenizer State Machine + Lightweight JS Breakout/Sink Analyzer.
 *
 * Eliminates classic regex/libinjection XSS blind spots and false positives by verifying real
 * HTML/Attribute/URI/JS execution context transitions:
 * - Executable HTML5/SVG/MathML tags (`<script>`, `<svg>`, `<math>`, `<iframe>`, `<object>`, ...)
 *   while ignoring C++/Java generics (`std::vector<int>`, `Map<K,V>`) and math (`a < b && c > d`).
 * - Event handler attributes (`on[a-z]+=`) strictly inside tag or attribute-breakout contexts.
 * - WHATWG control-byte stripped dangerous URI schemes (`java\tscript:`, `vbscript:`,
 *   `data:text/html`, `data:image/svg+xml`).
 * - JS context breakout + sink execution (`';alert(1)//`, `${fetch(...)}`, `constructor.constructor`).
 */
class XssSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::HtmlJs;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;
    const size_t orig_input_n = input.size();

    // Bounded O(N) XML `<![CDATA[ ... ]]>` unwrapping into stack buffer so CDATA-split tags/URIs
    // (`<![CDATA[<]]>script<![CDATA[>]]>`, `<![CDATA[<IMG SRC="javas]]><![CDATA[cript:...">]]>`)
    // are tokenized identically to their post-XML-parser DOM text.
    std::array<char, 2048> cdata_buf;
    bool had_cdata_unwrap = false;
    if (input.size() >= 12 && input.find("<!") != std::string_view::npos &&
        detail::icontains(input, "<![cdata[")) {
      size_t out_len = 0;
      for (size_t i = 0; i < input.size() && out_len < cdata_buf.size();) {
        if (i + 9 <= input.size() && input[i] == '<' && input[i + 1] == '!' &&
            input[i + 2] == '[' && detail::istartsWith(input.substr(i, 9), "<![cdata[")) {
          had_cdata_unwrap = true;
          i += 9;
          continue;
        }
        if (had_cdata_unwrap && i + 3 <= input.size() && input[i] == ']' && input[i + 1] == ']' &&
            input[i + 2] == '>') {
          i += 3;
          continue;
        }
        cdata_buf[out_len++] = input[i++];
      }
      if (had_cdata_unwrap && out_len > 0) {
        input = std::string_view(cdata_buf.data(), out_len);
      }
    }

    // Single-pass trigger classification: enables sound pass-skipping on benign payloads.
    bool has_lt = false;
    bool has_quote = false;
    bool has_colon = false;
    bool has_eq = false;
    bool has_js_sink_char = false;
    bool has_js_break_char = false;
    bool has_bracket = false;
    bool has_backtick = false;
    bool has_block_comment = false;
    bool has_non_ascii = false;
    bool has_adw_hint = false;
    const size_t in_n = input.size();
    for (size_t i = 0; i < in_n; ++i) {
      const char c = input[i];
      const unsigned char u = static_cast<unsigned char>(c);
      if (u >= 0x80) {
        has_non_ascii = true;
        continue;
      }
      switch (c) {
      case '<':
        has_lt = true;
        break;
      case '"':
      case '\'':
        has_quote = true;
        has_js_break_char = true;
        break;
      case ':':
        has_colon = true;
        break;
      case '=':
        has_eq = true;
        break;
      case '(':
      case '.':
        has_js_sink_char = true;
        break;
      case '`':
        has_js_sink_char = true;
        has_js_break_char = true;
        has_backtick = true;
        break;
      case '$':
        has_js_break_char = true;
        break;
      case '[':
        has_bracket = true;
        break;
      case '/':
        if (i + 1 < in_n && input[i + 1] == '*') {
          has_block_comment = true;
        }
        break;
      case 'A':
      case 'a':
        if (i + 3 < in_n && (input[i + 1] == 'D' || input[i + 1] == 'd') &&
            (input[i + 2] == 'w' || input[i + 2] == 'W') && input[i + 3] == '-') {
          has_adw_hint = true;
        }
        break;
      default:
        break;
      }
    }
    if (!has_lt && !has_quote && !has_colon && !has_js_break_char && !has_bracket &&
        !has_block_comment && !has_non_ascii && !has_adw_hint) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // Pass 1: Bounded HTML5 Tokenizer State Machine (tags, attributes, event handlers, URI attrs).
    if (has_lt) {
      scanHtml5(input, cfg, verdict, score, confirmed);
    }

    // Pass 1b: Full-width UTF-8 `＜script＞` (\xEF\xBC\x9C) & 7-bit-stripped `\xBCscript\xBE`,
    //          plus generic UTF-7 `+ADw-<exec_tag>` (`ADw-<exec_tag>` after `+`->space).
    if (!confirmed && has_non_ascii) {
      scanEncodedAngleTag(input, verdict, score, confirmed);
    }
    if (!confirmed && has_adw_hint) {
      for (size_t pos = 0; pos + 6 < input.size(); ++pos) {
        if (detail::istartsWith(input.substr(pos), "adw-")) {
          size_t tstart = pos + 4;
          if (tstart < input.size() && input[tstart] == '/') ++tstart;
          size_t tend = tstart;
          while (tend < input.size() && detail::isAsciiAlpha(input[tend]) && (tend - tstart) < 16) {
            ++tend;
          }
          const std::string_view tag = input.substr(tstart, tend - tstart);
          if (!tag.empty() && isExecutableHtmlTag(tag)) {
            verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
            verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(pos),
                            static_cast<uint32_t>(tend - pos));
            if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
            break;
          }
        }
      }
    }

    auto ifindAscii = [](std::string_view hay, std::string_view needle) noexcept -> size_t {
      if (needle.empty() || needle.size() > hay.size()) return std::string_view::npos;
      for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
        if (detail::istartsWith(hay.substr(i), needle)) return i;
      }
      return std::string_view::npos;
    };

    // Pass 2: Attribute-context breakout (payload injected inside an existing HTML attribute,
    // e.g. `" onmouseover=alert(1)`, `"onerror=alert(1)`, `' autofocus onfocus=fetch(1)`).
    if (has_quote) {
      scanAttrBreakout(input, verdict, score, confirmed);
    }

    // Pass 3: Standalone, query-param, or JSON-quoted dangerous URI scheme (e.g.
    // `java\tscript:alert(1)`, `data: text/html;base64,...`, `{"url":"javascript&#10:alert(7)"}`).
    if (has_colon) {
      bool uri_hit = checkDangerousUri(input, verdict, 0);
      if (!uri_hit && (has_eq || has_quote)) {
        int tries = 0;
        for (size_t i = 0; i + 5 < input.size() && tries < 12; ++i) {
          const char c = input[i];
          if (c == '=' || c == '"' || c == '\'' || c == '?') {
            // Quick lead-byte prefilter: dangerous URI starts with j/v/d, ws/ctrl, or non-ASCII lead.
            const unsigned char nx = static_cast<unsigned char>(input[i + 1]);
            const char nl = detail::toLowerAscii(static_cast<char>(nx));
            if (nx <= 0x20 || nx >= 0x80 || nl == 'j' || nl == 'v' || nl == 'd') {
              ++tries;
              if (checkDangerousUri(input.substr(i + 1), verdict, static_cast<uint32_t>(i + 1))) {
                uri_hit = true;
                break;
              }
            }
          }
        }
      }
      if (!uri_hit && has_js_sink_char) {
        const size_t upos = ifindAscii(input, "url(javascript");
        if (upos != std::string_view::npos) {
          verdict.addFlag(kXssAstDangerousUri, static_cast<uint32_t>(upos), 14u);
          uri_hit = true;
        }
      }
      if (uri_hit) {
        verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
    }

    // Pass 3b: Standalone CSS attribute injection (`style=xss:expression(alert(1))`)
    if (!confirmed && has_eq && has_colon && has_js_sink_char) {
      const size_t spos = ifindAscii(input, "style=");
      if (spos != std::string_view::npos &&
          (spos == 0 || !detail::isAsciiAlnum(input[spos - 1])) &&
          checkDangerousCss(input.substr(spos + 6))) {
        verdict.dialect_mask |= kDialectHtml5;
        verdict.addFlag(kXssAstMetaStyleVector, static_cast<uint32_t>(spos),
                        static_cast<uint32_t>(input.size() - spos));
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
      }
    }

    // Pass 4: JS string/template-literal breakout + executable JS sink.
    if (has_js_break_char && has_js_sink_char) {
      scanJsBreakout(input, verdict, score, confirmed);
    }

    // Pass 5: Obfuscated DOM/JS vectors, Angular/Vue sandbox escapes, and standalone JS sinks.
    if (!confirmed &&
        (has_bracket || has_backtick || has_block_comment || has_js_sink_char)) {
      scanObfuscatedJsDom(input, has_bracket, has_block_comment, has_backtick, verdict, score,
                          confirmed);
    }

    if (had_cdata_unwrap && confirmed) {
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      // Since `cdata_buf` is shorter than `orig_input_n`, all offsets/lengths are already <= orig_input_n.
      (void)orig_input_n;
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

  [[nodiscard]] static std::string_view localTagName(std::string_view tag) noexcept {
    const size_t colon = tag.find(':');
    if (colon != std::string_view::npos && colon + 1 < tag.size()) {
      return tag.substr(colon + 1);
    }
    return tag;
  }

  [[nodiscard]] static bool isExecutableHtmlTag(std::string_view tag) noexcept {
    tag = localTagName(tag);
    switch (tag.size()) {
    case 3:
      return detail::iequals(tag, "svg");
    case 4:
      return detail::iequals(tag, "math") || detail::iequals(tag, "base") ||
             detail::iequals(tag, "form") || detail::iequals(tag, "meta") ||
             detail::iequals(tag, "link");
    case 5:
      return detail::iequals(tag, "embed") || detail::iequals(tag, "style") ||
             detail::iequals(tag, "frame");
    case 6:
      return detail::iequals(tag, "script") || detail::iequals(tag, "iframe") ||
             detail::iequals(tag, "object") || detail::iequals(tag, "applet");
    case 7:
      return detail::iequals(tag, "marquee");
    case 8:
      return detail::iequals(tag, "template") || detail::iequals(tag, "frameset") ||
             detail::iequals(tag, "vmlframe");
    default:
      return false;
    }
  }

  [[nodiscard]] static bool isKnownHtmlTag(std::string_view tag) noexcept {
    tag = localTagName(tag);
    if (isExecutableHtmlTag(tag)) return true;
    switch (tag.size()) {
    case 1:
      return detail::iequals(tag, "a") || detail::iequals(tag, "p") || detail::iequals(tag, "b") ||
             detail::iequals(tag, "i");
    case 2:
      return detail::iequals(tag, "br") || detail::iequals(tag, "hr") ||
             detail::iequals(tag, "h1") || detail::iequals(tag, "h2") ||
             detail::iequals(tag, "h3") || detail::iequals(tag, "li") ||
             detail::iequals(tag, "td") || detail::iequals(tag, "tr");
    case 3:
      return detail::iequals(tag, "img") || detail::iequals(tag, "div") ||
             detail::iequals(tag, "pre") || detail::iequals(tag, "var");
    case 4:
      return detail::iequals(tag, "body") || detail::iequals(tag, "span") ||
             detail::iequals(tag, "html") || detail::iequals(tag, "head") ||
             detail::iequals(tag, "area") || detail::iequals(tag, "code");
    case 5:
      return detail::iequals(tag, "input") || detail::iequals(tag, "video") ||
             detail::iequals(tag, "audio") || detail::iequals(tag, "table") ||
             detail::iequals(tag, "title");
    case 6:
      return detail::iequals(tag, "button") || detail::iequals(tag, "select") ||
             detail::iequals(tag, "source") || detail::iequals(tag, "keygen") ||
             detail::iequals(tag, "option");
    case 7:
      return detail::iequals(tag, "details") || detail::iequals(tag, "animate") ||
             detail::iequals(tag, "summary");
    case 8:
      return detail::iequals(tag, "textarea") || detail::iequals(tag, "isindex");
    default:
      return false;
    }
  }

  [[nodiscard]] static bool isEventHandlerName(std::string_view attr) noexcept {
    if (attr.size() < 5 || attr.size() > 40) {
      return false;
    }
    if (detail::toLowerAscii(attr[0]) != 'o' || detail::toLowerAscii(attr[1]) != 'n') {
      return false;
    }
    for (size_t i = 2; i < attr.size(); ++i) {
      if (!detail::isAsciiAlpha(attr[i])) {
        return false;
      }
    }
    // High-confidence DOM event handlers (including media, marquee, form, focus, animation, SVG, IE)
    static constexpr std::array<std::string_view, 92> kEvents = {
        "onload",       "onerror",      "onmouseover",  "onmouseenter", "onmousemove",
        "onfocus",      "onfocusin",    "onfocusout",   "onblur",       "onclick",
        "ondblclick",   "onauxclick",   "oncontextmenu", "oninput",     "onchange",
        "onsubmit",     "onreset",      "oninvalid",    "onsearch",     "onselect",
        "onkeydown",    "onkeyup",      "onkeypress",   "ontoggle",     "onbeforetoggle",
        "onanimationstart", "onanimationend", "onanimationiteration", "ontransitionend",
        "ontransitionstart", "onpointerenter", "onpointerover", "onpointerdown",
        "onpointermove", "onpointerup", "onpageshow",   "onpagehide",   "onhashchange",
        "onpopstate",   "onmessage",    "onstorage",    "onbegin",      "onend",
        "onrepeat",     "onwheel",      "onscroll",     "onresize",     "onunload",
        "onbeforeunload", "onafterprint", "onbeforeprint", "onstart",   "onfinish",
        "onbounce",     "oncanplay",    "oncanplaythrough", "onloadeddata", "onloadedmetadata",
        "onplay",       "onplaying",    "oncut",        "oncopy",       "onpaste",
        "ondrag",       "ondragstart",  "ondrop",       "oncontentvisibilityautostatechange",
        "onzoom",       "onbeforecopy", "onbeforecut",  "onbeforepaste", "onbeforeinput",
        "onbeforematch", "onformdata",  "oncancel",     "onclose",      "oncuechange",
        "onwaiting",    "onratechange", "ontimeupdate", "onseeked",     "onstalled",
        "onvolumechange", "onshow",     "onactivate",   "ondeactivate", "onreadystatechange",
        "onpropertychange", "onmousewheel", "onselectionchange", "onselectstart",
        "onwebkitanimationstart",
    };
    for (std::string_view ev : kEvents) {
      if (detail::iequals(attr, ev)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool isOnAlphaEventCandidate(std::string_view attr) noexcept {
    if (attr.size() < 5 || attr.size() > 40) {
      return false;
    }
    if (detail::toLowerAscii(attr[0]) != 'o' || detail::toLowerAscii(attr[1]) != 'n') {
      return false;
    }
    for (size_t i = 2; i < attr.size(); ++i) {
      if (!detail::isAsciiAlpha(attr[i])) {
        return false;
      }
    }
    return true;
  }

  [[nodiscard]] static bool isUriAttr(std::string_view attr) noexcept {
    return detail::iequals(attr, "href") || detail::iequals(attr, "src") ||
           detail::iequals(attr, "action") || detail::iequals(attr, "formaction") ||
           detail::iequals(attr, "xlink:href") || detail::iequals(attr, "data") ||
           detail::iequals(attr, "srcdoc") || detail::iequals(attr, "poster") ||
           detail::iequals(attr, "background");
  }

  /**
   * WHATWG URL spec strips ASCII tabs, newlines, CR, leading C0 controls, and HTML5 semicolon-less
   * numeric control entities (`&#9`, `&#10`, `&#13`, `&#x0a`, `&#x0d`) before matching schemes
   * (`java\tscript:`, `jav&#13ascript:` -> `javascript:`). Zero heap allocation via stack buffer.
   */
  [[nodiscard]] static bool checkDangerousUri(std::string_view raw, SyntaxVerdict& verdict,
                                              uint32_t base_offset = 0) noexcept {
    std::array<char, 40> norm{};
    size_t len = 0;
    bool had_ctrl_obfuscation = false;
    bool started = false;
    size_t scheme_start_in_raw = 0;
    bool after_data_colon = false;

    for (size_t i = 0; i < raw.size() && len < norm.size(); ++i) {
      const unsigned char u = static_cast<unsigned char>(raw[i]);
      if (!started) {
        if (u <= 0x20 || u >= 0x80) {
          // Leading C0 controls, Unicode whitespace, or legacy-encoding (EUC-JP/Shift-JIS) lead
          // bytes before a dangerous URI scheme.
          if (u != ' ') had_ctrl_obfuscation = true;
          continue;
        }
        started = true;
        scheme_start_in_raw = i;
      }
      if (u < 0x20) {
        had_ctrl_obfuscation = true;
        continue;
      }
      // Strip HTML comments embedded inside obfuscated URI schemes (`javas<!-- -->cript:`)
      if (u == '<' && i + 3 < raw.size() && raw[i + 1] == '!' && raw[i + 2] == '-' &&
          raw[i + 3] == '-') {
        const size_t cend = raw.find("-->", i + 4);
        if (cend != std::string_view::npos) {
          had_ctrl_obfuscation = true;
          i = cend + 2;
          continue;
        }
      }
      // HTML5 numeric character references for tab/LF/CR (with or without trailing `;`):
      // e.g. `javascript&#10:alert(7)`, `jav&#13ascript:alert(7)`, `java&#x09;script:`
      if (u == '&' && i + 2 < raw.size() && raw[i + 1] == '#') {
        size_t p = i + 2;
        uint32_t cp = 0;
        bool valid_ent = false;
        if (p < raw.size() && (raw[p] == 'x' || raw[p] == 'X')) {
          ++p;
          size_t digits = 0;
          while (p < raw.size() && detail::isAsciiHex(raw[p]) && digits < 6) {
            const char h = raw[p++];
            const uint32_t d = detail::isAsciiDigit(h)
                                   ? static_cast<uint32_t>(h - '0')
                                   : static_cast<uint32_t>(detail::toLowerAscii(h) - 'a' + 10);
            cp = (cp << 4) | d;
            ++digits;
          }
          valid_ent = (digits > 0);
        } else {
          size_t digits = 0;
          while (p < raw.size() && detail::isAsciiDigit(raw[p]) && digits < 7) {
            cp = cp * 10u + static_cast<uint32_t>(raw[p++] - '0');
            ++digits;
          }
          valid_ent = (digits > 0);
        }
        if (valid_ent && (cp == 9 || cp == 10 || cp == 13 || cp == 0)) {
          if (p < raw.size() && raw[p] == ';') ++p;
          had_ctrl_obfuscation = true;
          i = p - 1;
          continue;
        }
      }
      if (after_data_colon && u == ' ') {
        // Browsers accept `data: text/html,...` (ASCII space after `data:` before MIME type)
        continue;
      }
      after_data_colon = false;
      norm[len++] = detail::toLowerAscii(static_cast<char>(u));
      if (u == ':' && len >= 5) {
        // Keep reading a bit after `data:` to inspect MIME type.
        const std::string_view prefix(norm.data(), len);
        if (prefix == "javascript:" || prefix == "vbscript:") {
          // Guard against plain natural-language titles like `JavaScript: Basics of JavaScript`
          // when appearing as bare top-level prose (outside an HTML attribute/param context) with
          // no obfuscation and no JS syntax metacharacters (`(`, `=`, `;`, `` ` ``, `/`, `%`, `\`,
          // `'`, `"`, `{`, `[`).
          if (base_offset == 0 && !had_ctrl_obfuscation && i + 2 < raw.size() &&
              raw[i + 1] == ' ' && detail::isAsciiAlpha(raw[i + 2])) {
            bool has_js_syntax = false;
            const std::string_view after = raw.substr(i + 2);
            for (char ac : after) {
              if (ac == '(' || ac == ')' || ac == '=' || ac == ';' || ac == '`' || ac == '/' ||
                  ac == '%' || ac == '\\' || ac == '\'' || ac == '"' || ac == '{' || ac == '}' ||
                  ac == '[' || ac == ']' || ac == '<' || ac == '>' || ac == '$') {
                has_js_syntax = true;
                break;
              }
            }
            if (!has_js_syntax) {
              return false;
            }
          }
          const uint32_t off = base_offset + static_cast<uint32_t>(scheme_start_in_raw);
          const uint32_t span = static_cast<uint32_t>(i + 1 - scheme_start_in_raw);
          verdict.addFlag(kXssAstDangerousUri, off, span);
          if (had_ctrl_obfuscation) {
            verdict.addFlag(kXssAstSchemeObfuscation, off, span);
            if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
          }
          return true;
        }
        if (prefix == "data:") {
          after_data_colon = true;
        }
      }
    }

    const std::string_view s(norm.data(), len);
    if (s.starts_with("data:text/html") || s.starts_with("data:image/svg+xml") ||
        s.starts_with("data:application/xhtml") ||
        ((s.starts_with("data:,") || s.starts_with("data:text/css")) && checkDangerousCss(raw))) {
      const uint32_t off = base_offset + static_cast<uint32_t>(scheme_start_in_raw);
      const uint32_t span = static_cast<uint32_t>(raw.size() - scheme_start_in_raw);
      verdict.addFlag(kXssAstDangerousUri, off, span);
      if (had_ctrl_obfuscation) {
        verdict.addFlag(kXssAstSchemeObfuscation, off, span);
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      }
      return true;
    }
    return false;
  }

  /**
   * Checks a CSS style attribute value or `<style>` block body after stripping CSS backslash
   * escapes (`\j`, `@im\port`), inline CSS block comments, and ASCII control bytes
   * into a zero-alloc stack buffer.
   */
  [[nodiscard]] static bool checkDangerousCss(std::string_view css) noexcept {
    std::array<char, 256> norm{};
    size_t len = 0;
    for (size_t i = 0; i < css.size() && len < norm.size(); ++i) {
      if (css[i] == '/' && i + 1 < css.size() && css[i + 1] == '*') {
        const size_t cend = css.find("*/", i + 2);
        if (cend == std::string_view::npos) break;
        i = cend + 1;
        continue;
      }
      const unsigned char u = static_cast<unsigned char>(css[i]);
      if (u < 0x20 || u == '\\') {
        continue;
      }
      norm[len++] = detail::toLowerAscii(static_cast<char>(u));
    }
    const std::string_view s(norm.data(), len);
    return detail::icontains(s, "javascript:") || detail::icontains(s, "vbscript:") ||
           detail::icontains(s, "expression(") || detail::icontains(s, "@import") ||
           detail::icontains(s, "-moz-binding") || detail::icontains(s, "behavior:url");
  }

  [[nodiscard]] static bool containsJsExecutionSink(std::string_view s) noexcept {
    static constexpr std::array<std::string_view, 18> kSinks = {
        "alert(",       "confirm(",      "prompt(",        "eval(",
        "function(",    "settimeout(",   "setinterval(",   "document.cookie",
        "document.write", "document.domain", "window.location", "location.href",
        "innerhtml",    "outerhtml",     "fetch(",         "constructor(",
        "import(",      "atob(",
    };
    for (std::string_view sink : kSinks) {
      if (detail::icontains(s, sink)) {
        return true;
      }
    }
    return detail::icontains(s, "alert`") || detail::icontains(s, "eval`") ||
           detail::icontains(s, "constructor.constructor");
  }

  static void scanHtml5(std::string_view input, const SyntaxConfig& cfg, SyntaxVerdict& verdict,
                        uint8_t& score, bool& confirmed) noexcept {
    const size_t n = input.size();
    uint16_t steps = 0;

    for (size_t i = 0; i < n; ++i) {
      if (input[i] != '<') {
        continue;
      }
      if (++steps > cfg.max_tokens) {
        verdict.budget_exhausted = true;
        break;
      }
      verdict.tokens_consumed = steps;

      // HTML comments <!-- ... --> including WHATWG HTML5 13.2.5.42 abrupt empty comments
      // `<!-->` and `<!--->` AND Server-Side Includes (SSI `<!--#exec`, `<!--#set`, `<!--#echo`)
      // AND IE conditional comments `<!--[if...]><script>...`.
      if (i + 3 < n && input[i + 1] == '!' && input[i + 2] == '-' && input[i + 3] == '-') {
        if (i + 4 < n && input[i + 4] == '>') {
          i = i + 4;
          continue;
        }
        if (i + 5 < n && input[i + 4] == '-' && input[i + 5] == '>') {
          i = i + 5;
          continue;
        }
        if (i + 6 < n && input[i + 4] == '[' &&
            detail::istartsWith(input.substr(i + 5), "if")) {
          const size_t cond_end = input.find('>', i + 7);
          if (cond_end != std::string_view::npos) {
            i = cond_end;
            continue;
          }
        }
        if (i + 5 < n && input[i + 4] == '#') {
          const std::string_view ssi = input.substr(i + 5);
          if (detail::istartsWith(ssi, "exec ") || detail::istartsWith(ssi, "include ") ||
              detail::istartsWith(ssi, "set ") || detail::istartsWith(ssi, "echo ") ||
              detail::istartsWith(ssi, "config ")) {
            verdict.dialect_mask |= kDialectHtml5;
            verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(std::min<size_t>(16, n - i)));
            score = std::max<uint8_t>(score, 90);
            confirmed = true;
          }
        }
        const size_t end = input.find("-->", i + 4);
        i = (end == std::string_view::npos) ? n - 1 : end + 2;
        continue;
      }

      // Closing tag `</script>` breakout (followed by `<`, OR preceded by JS breakout `'}}` / `';`,
      // OR legacy `</tag style=expression(...)>`)
      if (i + 1 < n && input[i + 1] == '/') {
        size_t tstart = i + 2;
        size_t tend = tstart;
        while (tend < n &&
               (detail::isAsciiAlnum(input[tend]) || input[tend] == '-' || input[tend] == ':')) {
          ++tend;
        }
        const std::string_view close_tag = localTagName(input.substr(tstart, tend - tstart));
        const bool is_rawtext_close =
            detail::iequals(close_tag, "script") || detail::iequals(close_tag, "textarea") ||
            detail::iequals(close_tag, "title") || detail::iequals(close_tag, "style");
        const bool has_js_prefix_breakout =
            detail::iequals(close_tag, "script") && i > 0 &&
            (input[i - 1] == '}' || input[i - 1] == '\'' || input[i - 1] == '"' ||
             input[i - 1] == ';' || input[i - 1] == ')');
        if (is_rawtext_close &&
            (input.find('<', tend) != std::string_view::npos || has_js_prefix_breakout)) {
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(tend - i));
          score = std::max<uint8_t>(score, 90);
          confirmed = true;
        } else if (tend < n && input[tend] != '>') {
          const size_t cgt = input.find('>', tend);
          const std::string_view close_attrs =
              input.substr(tend, (cgt == std::string_view::npos ? n : cgt) - tend);
          if (detail::icontains(close_attrs, "style=") && checkDangerousCss(close_attrs)) {
            verdict.dialect_mask |= kDialectHtml5;
            verdict.addFlag(kXssAstMetaStyleVector, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(close_attrs.size() + (tend - i)));
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
          }
        }
        continue;
      }

      // HTML5 spec: `<` must be IMMEDIATELY followed by ASCII alpha to enter TagName state.
      // (`a < b`, `< 5` are literal text, NOT tags!)
      if (i + 1 >= n || !detail::isAsciiAlpha(input[i + 1])) {
        continue;
      }

      const size_t tag_start = i + 1;
      size_t p = tag_start;
      while (p < n && (detail::isAsciiAlnum(input[p]) || input[p] == '-' || input[p] == ':')) {
        ++p;
      }
      const std::string_view raw_tag_name = input.substr(tag_start, p - tag_start);
      const std::string_view tag_name = localTagName(raw_tag_name);

      // Anti-FP for C++/Java generics (`vector<int>`, `Map<String, Object>`):
      // Reject if tag is NOT a known HTML/SVG/MathML tag unless it has real `on*=` event attrs.
      const bool exec_tag = isExecutableHtmlTag(tag_name);
      const bool known_tag = isKnownHtmlTag(tag_name);

      // Scan attributes until `>` or EOF
      bool tag_closed = false;
      bool has_any_attr = false;
      bool has_event_handler = false;
      bool has_dangerous_uri = false;
      bool has_dangerous_style = false;
      bool has_refresh_or_utf7_meta = false;
      bool has_base_href = false;
      bool has_link_js = false;
      bool has_object_data = false;
      bool has_srcdoc = false;

      while (p < n) {
        while (p < n && (detail::isAsciiSpace(input[p]) || input[p] == '/')) {
          ++p;
        }
        if (p >= n) break;
        if (input[p] == '>') {
          tag_closed = true;
          ++p;
          break;
        }
        if (input[p] == '<') {
          break; // Nested `<` aborts current tag scan
        }

        // Parse attribute name
        const size_t attr_start = p;
        while (p < n && !detail::isAsciiSpace(input[p]) && input[p] != '=' && input[p] != '>' &&
               input[p] != '/' && input[p] != '<') {
          ++p;
        }
        const std::string_view attr_name = input.substr(attr_start, p - attr_start);

        while (p < n && (detail::isAsciiSpace(input[p]) || input[p] == '/')) ++p;

        std::string_view attr_val;
        size_t attr_val_start = p;
        bool has_equals = false;
        bool attr_unclosed_quote = false;
        if (p < n && input[p] == '=') {
          has_equals = true;
          has_any_attr = true;
          ++p;
          while (p < n && detail::isAsciiSpace(input[p])) ++p;
          if (p < n && (input[p] == '"' || input[p] == '\'')) {
            const char q = input[p++];
            attr_val_start = p;
            while (p < n && input[p] != q && input[p] != '\n' && input[p] != '\r') ++p;
            attr_val = input.substr(attr_val_start, p - attr_val_start);
            if (p < n && input[p] == q) {
              ++p;
            } else {
              attr_unclosed_quote = true;
            }
          } else {
            attr_val_start = p;
            while (p < n && !detail::isAsciiSpace(input[p]) && input[p] != '>' && input[p] != '<') {
              ++p;
            }
            attr_val = input.substr(attr_val_start, p - attr_val_start);
          }
        }

        // Consuming-tag rawtext breakout inside an attribute value:
        // e.g. `<noembed><img title="</noembed><img src onerror=alert(1)>"></noembed>`
        if (has_equals && attr_val.find("</") != std::string_view::npos &&
            (detail::icontains(attr_val, "</noembed>") ||
             detail::icontains(attr_val, "</noscript>") ||
             detail::icontains(attr_val, "</style>") ||
             detail::icontains(attr_val, "</xmp>") ||
             detail::icontains(attr_val, "</textarea>") ||
             detail::icontains(attr_val, "</noframes>") ||
             detail::icontains(attr_val, "</title>")) &&
            (detail::icontains(attr_val, "on") || detail::icontains(attr_val, "<script") ||
             detail::icontains(attr_val, "javascript:"))) {
          has_event_handler = true;
          verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
          verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(attr_val_start),
                          static_cast<uint32_t>(attr_val.size()));
        }

        // Event handler attribute: known DOM event (including quirky punctuation suffix like
        // `onload!...=alert(1)`), OR any `on[a-z]+=` inside `<tag ...>` whose value invokes JS,
        // OR Vue/AngularJS executable directives (`v-html=`, `ng-focus=`, `@submit="alert(`, etc.).
        size_t alpha_len = 0;
        while (alpha_len < attr_name.size() && detail::isAsciiAlpha(attr_name[alpha_len])) {
          ++alpha_len;
        }
        const bool val_invokes_js = (attr_val.find('(') != std::string_view::npos ||
                                     attr_val.find('`') != std::string_view::npos);
        const bool is_fw_directive =
            has_equals && !attr_val.empty() &&
            ((detail::iequals(attr_name, "v-html") &&
              (detail::icontains(attr_val, "<img") || detail::icontains(attr_val, "<script") ||
               detail::icontains(attr_val, "<svg") || detail::icontains(attr_val, "onerror"))) ||
             ((detail::istartsWith(attr_name, "ng-") || detail::istartsWith(attr_name, "v-") ||
               (!attr_name.empty() && (attr_name[0] == '@' || attr_name[0] == ':'))) &&
              (containsJsExecutionSink(attr_val) ||
               detail::icontains(attr_val, "$event.view.") ||
               detail::icontains(attr_val, ".constructor("))));
        const bool is_ev =
            has_equals &&
            (isEventHandlerName(attr_name) ||
             (alpha_len >= 5 && alpha_len < attr_name.size() && val_invokes_js &&
              isEventHandlerName(attr_name.substr(0, alpha_len))) ||
             (isOnAlphaEventCandidate(attr_name) && val_invokes_js) ||
             is_fw_directive);
        if (is_ev) {
          has_event_handler = true;
          verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
          verdict.addFlag(kXssAstEventHandler, static_cast<uint32_t>(attr_start),
                          static_cast<uint32_t>(attr_name.size()));
          if (containsJsExecutionSink(attr_val)) {
            verdict.addFlag(kXssAstJsSink, static_cast<uint32_t>(attr_start),
                            static_cast<uint32_t>(attr_name.size()));
          }
        }

        const bool is_dangling_uri_attr =
            isUriAttr(attr_name) || detail::iequals(attr_name, "background") ||
            detail::iequals(attr_name, "poster");
        if (has_equals && is_dangling_uri_attr && !attr_val.empty()) {
          if (detail::iequals(attr_name, "srcdoc")) {
            has_srcdoc = true;
          }
          if (checkDangerousUri(attr_val, verdict, static_cast<uint32_t>(attr_val_start))) {
            has_dangerous_uri = true;
          }
          // Dangling-markup exfiltration: unclosed quote pointing to external `//...` / `http...`
          // with `?`, or `<button ... formaction=...>` / `<isindex ... formaction=...>`.
          if ((attr_unclosed_quote &&
               (attr_val.starts_with("//") || detail::istartsWith(attr_val, "http://") ||
                detail::istartsWith(attr_val, "https://")) &&
               attr_val.find('?') != std::string_view::npos) ||
              (detail::iequals(attr_name, "formaction") &&
               (detail::iequals(tag_name, "button") || detail::iequals(tag_name, "input") ||
                detail::iequals(tag_name, "isindex")))) {
            has_dangerous_uri = true;
            verdict.dialect_mask |= kDialectHtml5;
            verdict.addFlag(kXssAstDangerousUri, static_cast<uint32_t>(attr_start),
                            static_cast<uint32_t>(attr_name.size()));
          }
          if (detail::iequals(tag_name, "base") && detail::iequals(attr_name, "href")) {
            has_base_href = true;
          }
          if (detail::iequals(tag_name, "link") && detail::iequals(attr_name, "href") &&
              detail::icontains(attr_val, ".js")) {
            has_link_js = true;
          }
          if ((detail::iequals(tag_name, "object") && detail::iequals(attr_name, "data")) ||
              (detail::iequals(tag_name, "embed") && detail::iequals(attr_name, "src"))) {
            has_object_data = true;
          }
        } else if (has_equals && detail::iequals(tag_name, "object") &&
                   detail::iequals(attr_name, "data")) {
          has_object_data = true;
        }

        if (has_equals && detail::iequals(attr_name, "style") && !attr_val.empty() &&
            checkDangerousCss(attr_val)) {
          has_dangerous_style = true;
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstMetaStyleVector, static_cast<uint32_t>(attr_start),
                          static_cast<uint32_t>(attr_name.size()));
        }

        if (has_equals && detail::iequals(tag_name, "meta") &&
            ((detail::iequals(attr_name, "http-equiv") && detail::iequals(attr_val, "refresh")) ||
             (detail::iequals(attr_name, "charset") && detail::iequals(attr_val, "utf-7")))) {
          has_refresh_or_utf7_meta = true;
        }
        if (has_equals && detail::iequals(tag_name, "link") &&
            ((detail::iequals(attr_name, "type") && detail::icontains(attr_val, "javascript")) ||
             (detail::iequals(attr_name, "rel") && detail::iequals(attr_val, "import")))) {
          has_link_js = true;
        }
      }

      // Decision for this HTML tag AST node
      if (has_event_handler) {
        score = std::max<uint8_t>(score, 95);
        confirmed = true;
      }
      if (has_dangerous_uri || has_srcdoc || has_dangerous_style) {
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
      if (has_refresh_or_utf7_meta || has_base_href || has_link_js || has_object_data) {
        verdict.dialect_mask |= kDialectHtml5;
        verdict.addFlag(has_object_data ? kXssAstExecutableTag : kXssAstMetaStyleVector,
                        static_cast<uint32_t>(i), static_cast<uint32_t>(raw_tag_name.size() + 2));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
      }
      const bool unclosed_script_pair =
          detail::iequals(tag_name, "script") && p < n && input[p] == '<' &&
          detail::istartsWith(input.substr(p), "</script");
      if (exec_tag && (tag_closed || (has_any_attr && p < n && input[p] == '<') ||
                       unclosed_script_pair)) {
        if (detail::iequals(tag_name, "script")) {
          verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
          verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(raw_tag_name.size() + 2));
          score = std::max<uint8_t>(score, 96);
          confirmed = true;
        } else if (detail::iequals(tag_name, "svg") || detail::iequals(tag_name, "math")) {
          // Only flag SVG/MathML when it carries an actual XSS vector (event handler, dangerous
          // URI, <script>, <animate>/<set>/<foreignObject>, or external `<use href="//`).
          const std::string_view tail = input.substr(i);
          const bool dangerous_svg_child =
              detail::icontains(tail, "<script") || detail::icontains(tail, "javascript:") ||
              detail::icontains(tail, "<animate") || detail::icontains(tail, "<set") ||
              detail::icontains(tail, "<foreignobject") ||
              (detail::icontains(tail, "<use") &&
               (detail::icontains(tail, "href=\"//") || detail::icontains(tail, "href='//") ||
                detail::icontains(tail, "href=\"http") || detail::icontains(tail, "href=\"data:")));
          if (has_event_handler || has_dangerous_uri || dangerous_svg_child) {
            verdict.dialect_mask |= kDialectHtml5;
            verdict.addFlag(kXssAstSvgMathVector, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(raw_tag_name.size() + 2));
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
          }
        } else if (detail::iequals(tag_name, "iframe") || detail::iequals(tag_name, "object") ||
                   detail::iequals(tag_name, "embed") || detail::iequals(tag_name, "applet") ||
                   detail::iequals(tag_name, "vmlframe")) {
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(raw_tag_name.size() + 2));
          score = std::max<uint8_t>(score, 88);
          confirmed = true;
        } else if (detail::iequals(tag_name, "style") && checkDangerousCss(input.substr(p))) {
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstMetaStyleVector, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(raw_tag_name.size() + 2));
          score = std::max<uint8_t>(score, 88);
          confirmed = true;
        }
      } else if (!known_tag && !has_event_handler && !has_dangerous_uri) {
        // Non-HTML tag (e.g. `<int>`, `<T>`) with no event handler: ignore cleanly.
      }

      if (p > i + 1) {
        i = p - 1;
      }
    }
  }

  /**
   * Detect full-width UTF-8 (`＜script＞` EF BC 9C) and 7-bit-stripped (`\xBCscript\xBE`)
   * obfuscated script/svg/iframe tags. Zero heap allocation.
   */
  static void scanEncodedAngleTag(std::string_view input, SyntaxVerdict& verdict, uint8_t& score,
                                  bool& confirmed) noexcept {
    const size_t n = input.size();
    for (size_t i = 0; i + 6 < n; ++i) {
      const unsigned char b0 = static_cast<unsigned char>(input[i]);
      size_t tag_pos = 0;
      if (b0 == 0xEF && i + 2 < n && static_cast<unsigned char>(input[i + 1]) == 0xBC &&
          static_cast<unsigned char>(input[i + 2]) == 0x9C) {
        tag_pos = i + 3;
      } else if (b0 == 0xBC) {
        tag_pos = i + 1;
      } else {
        continue;
      }
      const std::string_view rest = input.substr(tag_pos);
      if (detail::istartsWith(rest, "script") || detail::istartsWith(rest, "iframe") ||
          detail::istartsWith(rest, "svg") || detail::istartsWith(rest, "img")) {
        verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
        verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                        static_cast<uint32_t>(std::min<size_t>(16, n - i)));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
        return;
      }
    }
  }

  /**
   * Detect HTML attribute context breakout without a leading `<`:
   * e.g. `" onmouseover=alert(1)`, `' autofocus onfocus=fetch('//evil')`, `"onzoom=`
   */
  static void scanAttrBreakout(std::string_view input, SyntaxVerdict& verdict, uint8_t& score,
                               bool& confirmed) noexcept {
    const size_t n = input.size();
    for (size_t i = 0; i < n; ++i) {
      if (input[i] != '"' && input[i] != '\'') {
        continue;
      }
      // HTML5 after-attribute-value-quoted state allows whitespace, `/`, OR immediate next
      // attribute name (`"onerror=alert(1)`). When immediately alpha, only accept an event handler.
      size_t p = i + 1;
      if (p >= n) {
        continue;
      }
      const bool immediate_attr = detail::isAsciiAlpha(input[p]);
      if (!immediate_attr && !detail::isAsciiSpace(input[p]) && input[p] != '/') {
        continue;
      }
      // Scan up to 4 injected attributes after the quote breakout (including decoy first attr
      // like `a"Onx=() onMouseOver=prompt(1)>`).
      constexpr int max_attrs = 4;
      for (int attr_idx = 0; attr_idx < max_attrs && p < n; ++attr_idx) {
        while (p < n && (detail::isAsciiSpace(input[p]) || input[p] == '/')) ++p;
        if (p >= n || !detail::isAsciiAlpha(input[p])) break;
        const size_t astart = p;
        while (p < n && (detail::isAsciiAlnum(input[p]) || input[p] == '-' || input[p] == ':')) {
          ++p;
        }
        const std::string_view aname = input.substr(astart, p - astart);
        while (p < n && detail::isAsciiSpace(input[p])) ++p;
        if (p < n && input[p] == '=') {
          ++p;
          while (p < n && detail::isAsciiSpace(input[p])) ++p;
          size_t vstart = p;
          if (p < n && (input[p] == '"' || input[p] == '\'')) {
            const char q = input[p++];
            vstart = p;
            while (p < n && input[p] != q) ++p;
            const std::string_view aval = input.substr(vstart, p - vstart);
            if (p < n) ++p;
            if (isEventHandlerName(aname) && !aval.empty()) {
              verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
              verdict.addFlag(kXssAstAttrBreakout, static_cast<uint32_t>(i),
                              static_cast<uint32_t>(p - i));
              verdict.addFlag(kXssAstEventHandler, static_cast<uint32_t>(astart),
                              static_cast<uint32_t>(aname.size()));
              score = std::max<uint8_t>(score, 93);
              confirmed = true;
              return;
            }
          } else {
            while (p < n && !detail::isAsciiSpace(input[p]) && input[p] != '>') ++p;
            const std::string_view aval = input.substr(vstart, p - vstart);
            if (isEventHandlerName(aname) && (!aval.empty() || p == n)) {
              verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
              verdict.addFlag(kXssAstAttrBreakout, static_cast<uint32_t>(i),
                              static_cast<uint32_t>(p - i));
              verdict.addFlag(kXssAstEventHandler, static_cast<uint32_t>(astart),
                              static_cast<uint32_t>(aname.size()));
              score = std::max<uint8_t>(score, 93);
              confirmed = true;
              return;
            }
          }
        }
      }
    }
  }

  /**
   * Detect JS string/template-literal breakout combined with a real JS execution sink:
   * e.g. `';alert(1)//`, `"-alert(1)-"`, `${alert(1)}`, `\";fetch('https://evil')//`
   */
  static void scanJsBreakout(std::string_view input, SyntaxVerdict& verdict, uint8_t& score,
                             bool& confirmed) noexcept {
    if (!containsJsExecutionSink(input)) {
      return;
    }

    // Template literal interpolation `${ ... sink ... }` — scan up to 8 occurrences
    // so benign prefix interpolations (`hello ${user} ${alert(1)}`) cannot hide a trailing sink.
    size_t tpl_pos = 0;
    for (int expr_idx = 0; expr_idx < 8 && tpl_pos < input.size(); ++expr_idx) {
      const size_t tpl = input.find("${", tpl_pos);
      if (tpl == std::string_view::npos) {
        break;
      }
      const size_t close = input.find('}', tpl + 2);
      if (close == std::string_view::npos) {
        break;
      }
      if (containsJsExecutionSink(input.substr(tpl + 2, close - tpl - 2))) {
        verdict.dialect_mask |= kDialectJs;
        verdict.addFlag(kXssAstTemplateLiteralExec, static_cast<uint32_t>(tpl),
                        static_cast<uint32_t>(close - tpl + 1));
        verdict.addFlag(kXssAstJsSink, static_cast<uint32_t>(tpl + 2),
                        static_cast<uint32_t>(close - tpl - 2));
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
        return;
      }
      tpl_pos = close + 1;
    }

    // Quote + statement/operator breakout + JS sink: `';alert(1)`, `"-alert(1)-"`, `');eval(...)`,
    // OR quote + space + IIFE `(function(){...}())` / `eval(compile(...))` (when `+` became space).
    for (size_t i = 0; i + 2 < input.size(); ++i) {
      if (input[i] == '\'' || input[i] == '"' || input[i] == '`') {
        size_t p = i + 1;
        bool saw_space = false;
        while (p < input.size() && (detail::isAsciiSpace(input[p]) || input[p] == ')')) {
          if (detail::isAsciiSpace(input[p])) saw_space = true;
          ++p;
        }
        if (p < input.size() &&
            (input[p] == ';' || input[p] == '-' || input[p] == '+' || input[p] == ',' ||
             input[p] == '|' || input[p] == '&')) {
          if (containsJsExecutionSink(input.substr(p + 1))) {
            verdict.dialect_mask |= kDialectJs;
            verdict.addFlag(kXssAstJsBreakout, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(input.size() - i));
            verdict.addFlag(kXssAstJsSink, static_cast<uint32_t>(p + 1),
                            static_cast<uint32_t>(input.size() - (p + 1)));
            score = std::max<uint8_t>(score, 91);
            confirmed = true;
            return;
          }
        } else if (saw_space && p < input.size()) {
          const std::string_view tail = input.substr(p);
          if (detail::istartsWith(tail, "(function(") ||
              detail::istartsWith(tail, "eval(compile(")) {
            verdict.dialect_mask |= kDialectJs;
            verdict.addFlag(kXssAstJsBreakout, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(input.size() - i));
            verdict.addFlag(kXssAstJsSink, static_cast<uint32_t>(p),
                            static_cast<uint32_t>(tail.size()));
            score = std::max<uint8_t>(score, 91);
            confirmed = true;
            return;
          }
        }
      }
    }
  }

  /**
   * Detect obfuscated DOM/JS XSS vectors with 0% FP on normal prose/JSON/C++:
   * - Bracket-indexed DOM/global sinks (`window["alert"]`, `window['al'+'ert']`,
   *   `top[8680439..toString(30)](1)`, `self["eval"]`, `document["cookie"]`,
   *   `self["$"]["globalEval"]`) including inline block-comment & string-concat evasion
   * - Comment-obfuscated DOM access (`document` + block comment + `. cookie`)
   * - ES6 tagged template `.call` invocation (`[].sort.call`${alert}``, `Reflect.apply.call`...``)
   * - JSFuck array-coercion primitives (`(![]+[])`, `[+!+[]]`)
   */
  static void scanObfuscatedJsDom(std::string_view input, bool has_bracket, bool has_block_comment,
                                  bool has_backtick, SyntaxVerdict& verdict, uint8_t& score,
                                  bool& confirmed) noexcept {
    // 0. AngularJS / Vue template sandbox escape (`{{...constructor('alert(1)')()}}`) and
    //    standalone JS DOM execution (`eval(location.hash...)`, `eval(url.slice...)`,
    //    `onload=function(){$.getScript(...)}`, `onload=x=>$.getScript(...)`, `$(location.hash)`).
    if ((input.find("{{") != std::string_view::npos &&
         detail::icontains(input, ".constructor(") &&
         (detail::icontains(input, "alert(") || detail::icontains(input, "prompt(") ||
          detail::icontains(input, "confirm(") || detail::icontains(input, "eval(") ||
          input.find(")()") != std::string_view::npos)) ||
        detail::icontains(input, "eval(location.") ||
        detail::icontains(input, "eval(document.") ||
        detail::icontains(input, "eval(url.") ||
        detail::icontains(input, "$(location.hash)") ||
        ((detail::icontains(input, "onload=") || detail::icontains(input, "onerror=")) &&
         (detail::icontains(input, "function(") || input.find("=>") != std::string_view::npos) &&
         (detail::icontains(input, "getscript") || containsJsExecutionSink(input)))) {
      verdict.dialect_mask |= kDialectJs;
      verdict.addFlag(kXssAstJsSink, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
      return;
    }

    // 1. JSFuck primitives (note AutoCanonicalize may turn `+` into `' '`)
    if (has_bracket &&
        (input.find("(![]+[])") != std::string_view::npos ||
         input.find("(![] [])") != std::string_view::npos ||
         input.find("[+!+[]]") != std::string_view::npos ||
         input.find("[ ! []]") != std::string_view::npos ||
         input.find("[!+[]+!+[]]") != std::string_view::npos)) {
      verdict.dialect_mask |= kDialectJs;
      verdict.addFlag(kXssAstJsBreakout, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
      return;
    }

    if (!has_block_comment && !has_backtick &&
        !(has_bracket && (input.find('"') != std::string_view::npos ||
                          input.find('\'') != std::string_view::npos ||
                          detail::icontains(input, "tostring(")))) {
      return;
    }

    std::array<char, 512> compact_buf;
    size_t clen = 0;
    bool stripped_comment = false;
    bool folded_concat = false;
    char in_quote = 0;
    int bracket_depth = 0;
    bool saw_ws = false;
    for (size_t i = 0; i < input.size() && clen < compact_buf.size(); ++i) {
      const char ch = input[i];
      if (in_quote == 0 && ch == '/' && i + 1 < input.size() && input[i + 1] == '*') {
        const size_t close = input.find("*/", i + 2);
        stripped_comment = true;
        if (close == std::string_view::npos) break;
        i = close + 1;
        continue;
      }
      if (in_quote == 0 && detail::isAsciiSpace(ch)) {
        saw_ws = true;
        continue;
      }
      if (in_quote != 0) {
        // Inside `[`...`]`, strip JS `${` and nested `` ` `` / `}` template interpolation
        // wrappers so `self[`${`a`}lert`]` folds cleanly to `self['alert']`.
        if (in_quote == '`' && ch == '$' && i + 1 < input.size() && input[i + 1] == '{') {
          size_t j = i + 2;
          while (j < input.size() && input[j] != '}' && clen < compact_buf.size()) {
            const char ic = input[j++];
            if (ic != '`' && ic != '\'' && ic != '"' && ic != '+' && !detail::isAsciiSpace(ic)) {
              compact_buf[clen++] = detail::toLowerAscii(ic);
            }
          }
          if (j < input.size() && input[j] == '}') {
            folded_concat = true;
            i = j;
            continue;
          }
        }
        if (ch == '\\' && i + 1 < input.size()) {
          compact_buf[clen++] = detail::toLowerAscii(input[++i]);
          folded_concat = true;
          continue;
        }
        if (ch == in_quote) {
          in_quote = 0;
          compact_buf[clen++] = '\'';
          saw_ws = false;
          continue;
        }
        compact_buf[clen++] = detail::toLowerAscii(ch);
        saw_ws = false;
        continue;
      }
      // Track bracket depth and ONLY fold string quotes inside `[...]` so leading string-breakout
      // quotes like `';window['ale'+'rt']...` or `'-window['a'+'lert'](1)-'` never invert parity.
      if (bracket_depth > 0 && (ch == '\'' || ch == '"' || ch == '`')) {
        // Fold adjacent string concatenation `'al'+'ert'`, `` `a`+'lert' ``, or `['al' 'ert']`.
        if (clen >= 2 && compact_buf[clen - 1] == '+' && compact_buf[clen - 2] == '\'') {
          clen -= 2;
          in_quote = ch;
          folded_concat = true;
          saw_ws = false;
          continue;
        }
        if (saw_ws && clen >= 1 && compact_buf[clen - 1] == '\'') {
          clen -= 1;
          in_quote = ch;
          folded_concat = true;
          saw_ws = false;
          continue;
        }
        in_quote = ch;
        saw_ws = false;
        compact_buf[clen++] = '\'';
        continue;
      } else if (ch == '[') {
        ++bracket_depth;
      } else if (ch == ']' && bracket_depth > 0) {
        --bracket_depth;
      }
      saw_ws = false;
      compact_buf[clen++] = detail::toLowerAscii(ch);
    }
    const std::string_view compact(compact_buf.data(), clen);

    // 2. Comment-obfuscated DOM sink (`document/*foo*/./*bar*/cookie`, `window/*x*/.location`)
    if (stripped_comment &&
        (compact.find("document.cookie") != std::string_view::npos ||
         compact.find("document.domain") != std::string_view::npos ||
         compact.find("document.write") != std::string_view::npos ||
         compact.find("window.location") != std::string_view::npos)) {
      verdict.dialect_mask |= kDialectJs;
      verdict.addFlag(kXssAstJsSink, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
      return;
    }

    // 3. Structural bracket-indexed DOM / global execution sinks:
    //    `<global_obj>["<sink>"]`, `window['al'+'ert'](1)`, `top[8680439..toString(30)](1)`,
    //    `self["eval"]`, `this['ale'+'rt']`, `(document)['cookie']`, `self["$"]["globalEval"]`
    if (has_bracket) {
      bool bracket_sink =
          compact.find("[\"globaleval\"]") != std::string_view::npos ||
          compact.find("['globaleval']") != std::string_view::npos;
      for (size_t bp = 0; !bracket_sink && (bp = compact.find('[', bp)) != std::string_view::npos;
           ++bp) {
        if (bp == 0 || bp + 4 >= compact.size()) continue;

        // Extract preceding object identifier (unwrapping optional enclosing `(...)`).
        size_t oend = bp;
        if (oend > 0 && compact[oend - 1] == ')') --oend;
        size_t ostart = oend;
        while (ostart > 0 && detail::isAsciiAlpha(compact[ostart - 1])) --ostart;
        const std::string_view obj = compact.substr(ostart, oend - ostart);
        const bool is_global = obj == "window" || obj == "self" || obj == "top" ||
                               obj == "parent" || obj == "frames" || obj == "globalthis" ||
                               obj == "this";

        const char q = compact[bp + 1];
        if (q == '"' || q == '\'') {
          const size_t qend = compact.find(q, bp + 2);
          if (qend != std::string_view::npos && qend + 1 < compact.size() &&
              compact[qend + 1] == ']') {
            const std::string_view prop = compact.substr(bp + 2, qend - (bp + 2));
            const bool is_exec_prop =
                prop == "alert" || prop == "confirm" || prop == "prompt" || prop == "eval" ||
                prop == "function" || prop == "settimeout" || prop == "setinterval" ||
                prop == "execscript" || prop == "globaleval";
            const bool is_doc_prop =
                prop == "cookie" || prop == "domain" || prop == "write" || prop == "writeln" ||
                prop == "location";
            if ((is_global && (is_exec_prop || prop == "location")) ||
                (obj == "document" && is_doc_prop)) {
              bracket_sink = true;
            }
          }
        } else if (is_global) {
          // Radix `.toString(base)` obfuscated global call: `top[8680439..toString(30)](1)`
          const size_t rb = compact.find(']', bp + 1);
          if (rb != std::string_view::npos && rb + 1 < compact.size() && compact[rb + 1] == '(' &&
              compact.substr(bp + 1, rb - (bp + 1)).find(".tostring(") != std::string_view::npos) {
            bracket_sink = true;
            folded_concat = true;
          }
        }
      }
      if (bracket_sink) {
        verdict.dialect_mask |= kDialectJs;
        verdict.addFlag(kXssAstJsSink, 0, static_cast<uint32_t>(input.size()));
        if ((stripped_comment || folded_concat) && verdict.evasion_depth < 16) {
          ++verdict.evasion_depth;
        }
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
        return;
      }
    }

    // 4. ES6 tagged template `.call` execution (`[].sort.call`${alert}``, `Reflect.apply.call`...``)
    if (has_backtick) {
      const size_t cpos = compact.find(".call`");
      if (cpos != std::string_view::npos && cpos >= 2) {
        const bool is_member_call =
            compact.find(".call`${") != std::string_view::npos ||
            compact.rfind('.', cpos - 1) != std::string_view::npos;
        if (is_member_call) {
          verdict.dialect_mask |= kDialectJs;
          verdict.addFlag(kXssAstTemplateLiteralExec, 0, static_cast<uint32_t>(input.size()));
          score = std::max<uint8_t>(score, 92);
          confirmed = true;
        }
      }
    }
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
