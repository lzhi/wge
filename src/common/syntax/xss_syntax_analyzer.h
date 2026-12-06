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
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass trigger classification: enables sound pass-skipping on benign payloads.
    bool has_lt = false;
    bool has_quote = false;
    bool has_colon = false;
    bool has_eq = false;
    bool has_js_sink_char = false;
    bool has_js_break_char = false;
    for (char c : input) {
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
        break;
      case '$':
        has_js_break_char = true;
        break;
      default:
        break;
      }
    }
    if (!has_lt && !has_quote && !has_colon && !has_js_break_char) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // Pass 1: Bounded HTML5 Tokenizer State Machine (tags, attributes, event handlers, URI attrs).
    if (has_lt) {
      scanHtml5(input, cfg, verdict, score, confirmed);
    }

    // Pass 2: Attribute-context breakout (payload injected inside an existing HTML attribute,
    // e.g. `" onmouseover=alert(1)`, `"onerror=alert(1)`, `' autofocus onfocus=fetch(1)`).
    if (has_quote) {
      scanAttrBreakout(input, verdict, score, confirmed);
    }

    // Pass 3: Standalone or query-param dangerous URI scheme (e.g. redirect/href parameter value
    // `java\tscript:alert(1)`, `data: text/html;base64,...`, or `k=v&url=java\tscript:...`).
    if (has_colon) {
      bool uri_hit = checkDangerousUri(input, verdict);
      if (!uri_hit && has_eq) {
        size_t pos = 0;
        for (int tries = 0; tries < 8; ++tries) {
          const size_t eq = input.find('=', pos);
          if (eq == std::string_view::npos || eq + 5 >= input.size()) {
            break;
          }
          if (checkDangerousUri(input.substr(eq + 1), verdict)) {
            uri_hit = true;
            break;
          }
          pos = eq + 1;
        }
      }
      if (uri_hit) {
        verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
    }

    // Pass 4: JS string/template-literal breakout + executable JS sink.
    if (has_js_break_char && has_js_sink_char) {
      scanJsBreakout(input, verdict, score, confirmed);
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

  [[nodiscard]] static bool isExecutableHtmlTag(std::string_view tag) noexcept {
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
      return detail::iequals(tag, "template") || detail::iequals(tag, "frameset");
    default:
      return false;
    }
  }

  [[nodiscard]] static bool isKnownHtmlTag(std::string_view tag) noexcept {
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
    // High-confidence DOM event handlers (including media, marquee, form, focus, animation, etc.)
    static constexpr std::array<std::string_view, 67> kEvents = {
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
    };
    for (std::string_view ev : kEvents) {
      if (detail::iequals(attr, ev)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool isUriAttr(std::string_view attr) noexcept {
    return detail::iequals(attr, "href") || detail::iequals(attr, "src") ||
           detail::iequals(attr, "action") || detail::iequals(attr, "formaction") ||
           detail::iequals(attr, "xlink:href") || detail::iequals(attr, "data") ||
           detail::iequals(attr, "srcdoc") || detail::iequals(attr, "poster") ||
           detail::iequals(attr, "background");
  }

  /**
   * WHATWG URL spec strips ASCII tabs, newlines, CR, and leading C0 controls before matching
   * schemes (`java\tscript:` -> `javascript:`). Zero heap allocation via stack buffer.
   */
  [[nodiscard]] static bool checkDangerousUri(std::string_view raw,
                                              SyntaxVerdict& verdict) noexcept {
    std::array<char, 40> norm{};
    size_t len = 0;
    bool had_ctrl_obfuscation = false;
    bool started = false;
    bool after_data_colon = false;

    for (size_t i = 0; i < raw.size() && len < norm.size(); ++i) {
      const unsigned char u = static_cast<unsigned char>(raw[i]);
      if (!started) {
        if (u <= 0x20) {
          if (u < 0x20 && u != ' ') had_ctrl_obfuscation = true;
          continue;
        }
        started = true;
      }
      if (u == '\t' || u == '\n' || u == '\r' || u == 0x00) {
        had_ctrl_obfuscation = true;
        continue;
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
          verdict.addFlag(kXssAstDangerousUri, 0, static_cast<uint32_t>(i + 1));
          if (had_ctrl_obfuscation) {
            verdict.addFlag(kXssAstSchemeObfuscation, 0, static_cast<uint32_t>(i + 1));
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
        s.starts_with("data:application/xhtml")) {
      verdict.addFlag(kXssAstDangerousUri, 0, static_cast<uint32_t>(raw.size()));
      if (had_ctrl_obfuscation) {
        verdict.addFlag(kXssAstSchemeObfuscation, 0, static_cast<uint32_t>(raw.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      }
      return true;
    }
    return false;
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

      // Skip HTML comments <!-- ... --> including WHATWG HTML5 13.2.5.42 abrupt empty comments
      // `<!-->` and `<!--->` so `<!--><script>alert(1)</script>` cannot swallow the following tag!
      if (i + 3 < n && input[i + 1] == '!' && input[i + 2] == '-' && input[i + 3] == '-') {
        if (i + 4 < n && input[i + 4] == '>') {
          i = i + 4;
          continue;
        }
        if (i + 5 < n && input[i + 4] == '-' && input[i + 5] == '>') {
          i = i + 5;
          continue;
        }
        const size_t end = input.find("-->", i + 4);
        i = (end == std::string_view::npos) ? n - 1 : end + 2;
        continue;
      }

      // Closing tag `</script>` breakout
      if (i + 1 < n && input[i + 1] == '/') {
        size_t tstart = i + 2;
        size_t tend = tstart;
        while (tend < n && (detail::isAsciiAlnum(input[tend]) || input[tend] == '-')) {
          ++tend;
        }
        const std::string_view close_tag = input.substr(tstart, tend - tstart);
        if (detail::iequals(close_tag, "script") || detail::iequals(close_tag, "textarea") ||
            detail::iequals(close_tag, "title") || detail::iequals(close_tag, "style")) {
          // Only flag closing tag if followed by another tag open `<`
          if (input.find('<', tend) != std::string_view::npos) {
            verdict.dialect_mask |= kDialectHtml5;
            verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(tend - i));
            score = std::max<uint8_t>(score, 90);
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
      const std::string_view tag_name = input.substr(tag_start, p - tag_start);

      // Anti-FP for C++/Java generics (`vector<int>`, `Map<String, Object>`):
      // Reject if tag is NOT a known HTML/SVG/MathML tag unless it has real `on*=` event attrs.
      const bool exec_tag = isExecutableHtmlTag(tag_name);
      const bool known_tag = isKnownHtmlTag(tag_name);

      // Scan attributes until `>` or EOF
      bool tag_closed = false;
      bool has_event_handler = false;
      bool has_dangerous_uri = false;
      bool has_refresh_meta = false;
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

        while (p < n && detail::isAsciiSpace(input[p])) ++p;

        std::string_view attr_val;
        bool has_equals = false;
        if (p < n && input[p] == '=') {
          has_equals = true;
          ++p;
          while (p < n && detail::isAsciiSpace(input[p])) ++p;
          if (p < n && (input[p] == '"' || input[p] == '\'')) {
            const char q = input[p++];
            const size_t vstart = p;
            while (p < n && input[p] != q) ++p;
            attr_val = input.substr(vstart, p - vstart);
            if (p < n && input[p] == q) ++p;
          } else {
            const size_t vstart = p;
            while (p < n && !detail::isAsciiSpace(input[p]) && input[p] != '>' && input[p] != '<') {
              ++p;
            }
            attr_val = input.substr(vstart, p - vstart);
          }
        }

        if (has_equals && isEventHandlerName(attr_name) && !attr_val.empty()) {
          has_event_handler = true;
          verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
          verdict.addFlag(kXssAstEventHandler, static_cast<uint32_t>(attr_start),
                          static_cast<uint32_t>(attr_name.size()));
          if (containsJsExecutionSink(attr_val)) {
            verdict.addFlag(kXssAstJsSink, static_cast<uint32_t>(attr_start),
                            static_cast<uint32_t>(attr_name.size()));
          }
        }

        if (has_equals && isUriAttr(attr_name) && !attr_val.empty()) {
          if (detail::iequals(attr_name, "srcdoc")) {
            has_srcdoc = true;
          }
          if (checkDangerousUri(attr_val, verdict)) {
            has_dangerous_uri = true;
          }
        }

        if (has_equals && detail::iequals(tag_name, "meta") &&
            detail::iequals(attr_name, "http-equiv") && detail::iequals(attr_val, "refresh")) {
          has_refresh_meta = true;
        }
      }

      // Decision for this HTML tag AST node
      if (has_event_handler) {
        score = std::max<uint8_t>(score, 95);
        confirmed = true;
      }
      if (has_dangerous_uri || has_srcdoc) {
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
      if (exec_tag && tag_closed) {
        if (detail::iequals(tag_name, "script")) {
          verdict.dialect_mask |= kDialectHtml5 | kDialectJs;
          verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(tag_name.size() + 2));
          score = std::max<uint8_t>(score, 96);
          confirmed = true;
        } else if (detail::iequals(tag_name, "svg") || detail::iequals(tag_name, "math")) {
          // Only flag SVG/MathML when it carries an actual XSS vector (event handler, dangerous
          // URI, <script>, <animate>/<set>/<foreignObject>). Benign icons like
          // `<svg width="24" fill="none"><path .../></svg>` MUST remain PureData!
          const std::string_view tail = input.substr(i);
          const bool dangerous_svg_child =
              detail::icontains(tail, "<script") || detail::icontains(tail, "javascript:") ||
              detail::icontains(tail, "<animate") || detail::icontains(tail, "<set") ||
              detail::icontains(tail, "<foreignobject");
          if (has_event_handler || has_dangerous_uri || dangerous_svg_child) {
            verdict.dialect_mask |= kDialectHtml5;
            verdict.addFlag(kXssAstSvgMathVector, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(tag_name.size() + 2));
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
          }
        } else if (detail::iequals(tag_name, "iframe") || detail::iequals(tag_name, "object") ||
                   detail::iequals(tag_name, "embed") || detail::iequals(tag_name, "applet")) {
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstExecutableTag, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(tag_name.size() + 2));
          score = std::max<uint8_t>(score, 88);
          confirmed = true;
        } else if (has_refresh_meta) {
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstMetaStyleVector, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(tag_name.size() + 2));
          score = std::max<uint8_t>(score, 86);
          confirmed = true;
        } else if (detail::iequals(tag_name, "style") &&
                   (detail::icontains(input.substr(p), "expression(") ||
                    detail::icontains(input.substr(p), "@import") ||
                    detail::icontains(input.substr(p), "javascript:"))) {
          verdict.dialect_mask |= kDialectHtml5;
          verdict.addFlag(kXssAstMetaStyleVector, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(tag_name.size() + 2));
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
   * Detect HTML attribute context breakout without a leading `<`:
   * e.g. `" onmouseover=alert(1)`, `' autofocus onfocus=fetch('//evil')`, `" accesskey=x onclick=eval(...)`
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
      // Scan up to 4 injected attributes after the quote breakout
      const int max_attrs = immediate_attr ? 1 : 4;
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

    // Quote + statement/operator breakout + JS sink: `';alert(1)`, `"-alert(1)-"`, `');eval(...)`
    for (size_t i = 0; i + 2 < input.size(); ++i) {
      if (input[i] == '\'' || input[i] == '"' || input[i] == '`') {
        size_t p = i + 1;
        while (p < input.size() && (detail::isAsciiSpace(input[p]) || input[p] == ')')) ++p;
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
        }
      }
    }
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
