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
 * Zero-heap-allocation Prototype Pollution & Insecure Deserialization Structural Analyzer.
 *
 * Detects:
 * - JS Prototype Pollution (`"__proto__"`, `constructor.prototype`, `constructor["prototype"]`,
 *   `__proto__[isAdmin]=true`, `Object.prototype`)
 * - Java Serialized Stream magic (`rO0AB` Base64, `aced0005` hex) & gadget chains
 *   (`org.apache.commons.collections`, `com.sun.rowset.JdbcRowSetImpl`, `Fastjson @type`)
 * - PHP Object Injection (`O:N:"ClassName":M:{...}`, `C:N:"ClassName":M:{...}`)
 * - Python Pickle / PyYAML unsafe object instantiation (`!!python/object/apply`,
 *   `!!python/object/new`, `cos\nsystem`, `cposix\nsystem`)
 */
class DeserProtoSyntaxAnalyzer final {
private:
  [[nodiscard]] static constexpr uint32_t alphaMaskOf(std::string_view s) noexcept {
    uint32_t m = 0;
    for (char c : s) {
      if (c >= 'a' && c <= 'z') m |= (1u << (c - 'a'));
      else if (c >= 'A' && c <= 'Z') m |= (1u << (c - 'A'));
    }
    return m;
  }

public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::DeserProto;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes =
        (cfg.max_input_bytes > 0 && cfg.max_input_bytes <= 8192) ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass sound byte-presence + 26-bit alpha bitmask + lowercase copy + 1024-bit trigram Bloom.
    std::array<char, 8192> lower_buf;
    detail::TrigramBloom1024 bloom;
    uint8_t tri_run = 0;
    char tri_p2 = 0;
    char tri_p1 = 0;
    bool has_underscore = false;
    bool has_bracket = false;
    bool has_dot = false;
    bool has_quote = false;
    bool has_squote = false;
    bool has_colon = false;
    bool has_eq = false;
    bool has_bang = false;
    bool has_nl = false;
    bool has_at = false;
    bool has_lbrace = false;
    bool has_lt = false;
    bool has_dollar = false;
    bool has_lparen = false;
    bool has_slash = false;
    bool has_non_ascii = false;
    bool has_magic_lead = false;
    uint32_t alpha_mask = 0;
    for (size_t idx = 0; idx < input.size(); ++idx) {
      const char c = input[idx];
      const unsigned char u = static_cast<unsigned char>(c);
      if (u >= 0x80u) {
        has_non_ascii = true;
        lower_buf[idx] = c;
        tri_run = 0;
        continue;
      }
      if (u >= 'a' && u <= 'z') {
        alpha_mask |= (1u << (u - 'a'));
        if (c == 'r' || c == 'a' || c == 'c') has_magic_lead = true;
        lower_buf[idx] = c;
        bloom.feedLowerByte(c, tri_run, tri_p2, tri_p1);
        continue;
      }
      if (u >= 'A' && u <= 'Z') {
        const char lc = static_cast<char>(u + ('a' - 'A'));
        alpha_mask |= (1u << (u - 'A'));
        if (c == 'A' || c == 'K' || c == 'C' || c == 'H' || c == 'B' || c == 'G' || c == 'Y') {
          has_magic_lead = true;
        }
        lower_buf[idx] = lc;
        bloom.feedLowerByte(lc, tri_run, tri_p2, tri_p1);
        continue;
      }
      lower_buf[idx] = c;
      tri_run = 0;
      switch (c) {
      case '_': has_underscore = true; break;
      case '[': has_bracket = true; break;
      case '.': has_dot = true; break;
      case '"': has_quote = true; break;
      case '\'': has_squote = true; break;
      case ':': has_colon = true; break;
      case '=': has_eq = true; break;
      case '!': has_bang = true; break;
      case '\n': has_nl = true; break;
      case '@': has_at = true; break;
      case '{': has_lbrace = true; break;
      case '<': has_lt = true; break;
      case '$': has_dollar = true; break;
      case '(': has_lparen = true; break;
      case '/': has_slash = true; break;
      default: break;
      }
    }
    if (!has_underscore && !has_bracket && !has_dot && !has_quote && !has_squote && !has_colon &&
        !has_eq && !has_bang && !has_nl && !has_lt && !has_dollar && !has_lparen && !has_non_ascii &&
        !has_magic_lead && input.size() < 10) {
      return verdict;
    }

    const std::string_view lower(lower_buf.data(), input.size());
    uint8_t score = 0;
    bool confirmed = false;

    static constexpr detail::FastPhrase kFpProto = detail::makeFastPhrase("__proto__");
    static constexpr detail::FastPhrase kFpPrototype = detail::makeFastPhrase("prototype");
    static constexpr detail::FastPhrase kFpConstructor = detail::makeFastPhrase("constructor");
    static constexpr detail::FastPhrase kFpObject = detail::makeFastPhrase("object");

    // 1. JS Prototype Pollution (`__proto__`, `constructor.prototype`, `[constructor][prototype]`)
    if (has_underscore &&
        (has_quote || has_squote || has_bracket || has_dot || has_colon || has_eq) &&
        bloom.containsInLower(lower, kFpProto)) {
      verdict.dialect_mask |= kDialectJs;
      verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }
    if ((has_dot || has_bracket || has_quote) && bloom.containsInLower(lower, kFpPrototype)) {
      const bool ctor_hit =
          bloom.mayContain(kFpConstructor) &&
          (lower.find("constructor.prototype") != std::string_view::npos ||
           lower.find("constructor[\"prototype\"]") != std::string_view::npos ||
           lower.find("constructor['prototype']") != std::string_view::npos ||
           lower.find("constructor[prototype]") != std::string_view::npos ||
           lower.find("[constructor][prototype]") != std::string_view::npos ||
           lower.find("[\"constructor\"][\"prototype\"]") != std::string_view::npos ||
           lower.find("['constructor']['prototype']") != std::string_view::npos ||
           (has_quote && lower.find("\"constructor\"") != std::string_view::npos &&
            lower.find("\"prototype\"") != std::string_view::npos));
      const bool obj_hit =
          !ctor_hit && bloom.mayContain(kFpObject) &&
          (lower.find("object.prototype.") != std::string_view::npos ||
           lower.find("object.prototype[") != std::string_view::npos ||
           lower.find("object[\"prototype\"]") != std::string_view::npos ||
           lower.find("object['prototype']") != std::string_view::npos);
      if (ctor_hit || obj_hit) {
        verdict.dialect_mask |= kDialectJs;
        verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 93);
        confirmed = true;
      }
    }

    // 2. Java Serialization magic, Spring/Struts ClassLoader binding, Reflection/Runtime & Gadgets
    static constexpr detail::FastPhrase kFpAced = detail::makeFastPhrase("aced0005");
    static constexpr uint32_t kMaskRoab = alphaMaskOf("roab");
    static constexpr uint32_t kMaskKztaau = alphaMaskOf("kztaau");
    static constexpr uint32_t kMaskCs7qaf = alphaMaskOf("csqaf");
    const bool has_raw_aced =
        has_non_ascii && input.find(std::string_view("\xac\xed\x00\x05", 4)) != std::string_view::npos;
    const bool has_java_magic =
        has_raw_aced ||
        (has_magic_lead &&
         (((alpha_mask & kMaskRoab) == kMaskRoab && input.find("rO0AB") != std::string_view::npos) ||
          ((alpha_mask & kMaskKztaau) == kMaskKztaau &&
           input.find("KztAAU") != std::string_view::npos) ||
          ((alpha_mask & kMaskCs7qaf) == kMaskCs7qaf &&
           input.find("Cs7QAF") != std::string_view::npos) ||
          bloom.containsInLower(lower, kFpAced)));

    // 2a. Spring4Shell / Struts ClassLoader property binding (`class.module.classLoader`,
    //     `class.classLoader`, `class['classLoader']`, `class["classLoader"]`)
    static constexpr detail::FastPhrase kFpClassLoader = detail::makeFastPhrase("classloader");
    static constexpr detail::FastPhrase kFpProtDomain =
        detail::makeFastPhrase("class.protectiondomain");
    const bool has_classloader_bind =
        (has_dot || has_bracket) &&
        ((bloom.containsInLower(lower, kFpClassLoader) &&
          (lower.find("class.module.classloader") != std::string_view::npos ||
           lower.find("class.classloader") != std::string_view::npos ||
           lower.find("class[classloader]") != std::string_view::npos ||
           lower.find("class['classloader']") != std::string_view::npos ||
           lower.find("class[\"classloader\"]") != std::string_view::npos)) ||
         bloom.containsInLower(lower, kFpProtDomain));

    // 2b. Java RCE / Reflection / Gadget packages & classes
    const bool has_java_class =
        has_classloader_bind || matchesJavaDangerousPackageOrGadget(lower, bloom, has_dot,
                                                                    has_bang, has_at, has_quote,
                                                                    has_lt);

    // 2c. Multi-alignment stack Base64 Java/Node/PHP gadget stream inspector (catches Base64-encoded
    //     serialized streams & gadget chains inside XML `<string>`, JSON, cookies, or bare tokens)
    const bool has_b64_gadget =
        !has_java_magic && !has_java_class && input.size() >= 10 &&
        matchesBase64EncodedGadget(input);

    if (has_java_magic || has_java_class || has_b64_gadget) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstJavaGadget, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 3. PHP Object Serialization, Stream Wrappers, Open Tags, Superglobals, Variable Functions & INI
    const bool has_php_serial =
        has_colon && has_quote && has_lbrace && matchesPhpSerializedObject(input);
    const bool has_php_code =
        !has_php_serial &&
        matchesPhpInjectionAst(lower, bloom, has_lt, has_bracket, has_colon, has_slash,
                               has_dollar, has_lparen, has_eq, has_underscore);
    if (has_php_serial || has_php_code) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstPhpObject, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 4. Node.js (`_$$ND_FUNC$$_`, `__js_function`, `child_process`) & Ruby (`Process.spawn(`) RCE
    static constexpr detail::FastPhrase kFpNdFunc = detail::makeFastPhrase("_$$nd_func$$_");
    static constexpr detail::FastPhrase kFpJsFunc = detail::makeFastPhrase("__js_function");
    static constexpr detail::FastPhrase kFpChildProc = detail::makeFastPhrase("child_process");
    static constexpr detail::FastPhrase kFpProcSpawn = detail::makeFastPhrase("process.spawn(");
    static constexpr detail::FastPhrase kFpProcMain =
        detail::makeFastPhrase("process.mainmodule.require");
    const bool has_node_or_ruby =
        (has_underscore &&
         (bloom.containsInLower(lower, kFpNdFunc) ||
          bloom.containsInLower(lower, kFpJsFunc) ||
          ((has_lparen || has_quote || has_squote) &&
           bloom.containsInLower(lower, kFpChildProc)))) ||
        (has_dot && has_lparen &&
         (bloom.containsInLower(lower, kFpProcSpawn) || bloom.containsInLower(lower, kFpProcMain)));
    if (has_node_or_ruby) {
      verdict.dialect_mask |= kDialectJs | kDialectDeser;
      verdict.addFlag(kDeserAstProtoPollution, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 5. PyYAML / Ruby YAML / Python Pickle unsafe instantiation
    static constexpr detail::FastPhrase kFpPyYaml = detail::makeFastPhrase("!!python/");
    static constexpr detail::FastPhrase kFpRbYaml = detail::makeFastPhrase("!ruby/");
    const bool has_yaml =
        has_bang &&
        ((bloom.containsInLower(lower, kFpPyYaml) &&
          (lower.find("!!python/object/apply") != std::string_view::npos ||
           lower.find("!!python/object/new") != std::string_view::npos ||
           lower.find("!!python/object:") != std::string_view::npos ||
           lower.find("!!python/name:") != std::string_view::npos ||
           lower.find("!!python/module:") != std::string_view::npos)) ||
         (bloom.containsInLower(lower, kFpRbYaml) &&
          (lower.find("!ruby/object:") != std::string_view::npos ||
           lower.find("!ruby/hash:") != std::string_view::npos ||
           lower.find("!ruby/struct:") != std::string_view::npos)));
    const bool has_pickle =
        has_nl && (lower.find("cos\nsystem") != std::string_view::npos ||
                   lower.find("cos\r\nsystem") != std::string_view::npos ||
                   lower.find("cos\npopen") != std::string_view::npos ||
                   lower.find("cposix\nsystem") != std::string_view::npos ||
                   lower.find("cposix\r\nsystem") != std::string_view::npos ||
                   lower.find("cnt\nsystem") != std::string_view::npos ||
                   lower.find("csubprocess\npopen") != std::string_view::npos ||
                   lower.find("cbuiltins\neval") != std::string_view::npos ||
                   lower.find("cbuiltins\nexec") != std::string_view::npos ||
                   lower.find("c__builtin__\neval") != std::string_view::npos ||
                   lower.find("c__builtin__\nexec") != std::string_view::npos);
    if (has_yaml || has_pickle) {
      verdict.dialect_mask |= kDialectDeser;
      verdict.addFlag(kDeserAstYamlPickle, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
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
  [[nodiscard]] static constexpr bool isIdentByte(char c) noexcept {
    return detail::isAsciiAlnum(c) || c == '_';
  }

  [[nodiscard]] static bool containsWordLower(std::string_view lower_s,
                                              std::string_view lower_w) noexcept {
    size_t pos = 0;
    while ((pos = lower_s.find(lower_w, pos)) != std::string_view::npos) {
      const bool left_ok = (pos == 0 || !isIdentByte(lower_s[pos - 1]));
      const bool right_ok =
          (pos + lower_w.size() >= lower_s.size() || !isIdentByte(lower_s[pos + lower_w.size()]));
      if (left_ok && right_ok) return true;
      pos += 1;
    }
    return false;
  }

  [[nodiscard]] static bool matchesJavaDangerousPackageOrGadget(
      std::string_view lower, const detail::TrigramBloom1024& bloom, bool has_dot, bool has_bang,
      bool has_at, bool has_quote, bool has_lt) noexcept {
    // 1. CommonsCollections / XMLDecoder / Groovy / Xalan / C3P0 / .NET XamlReader gadget identifiers
    static constexpr std::array<detail::FastPhrase, 15> kGadgetNames = {{
        detail::makeFastPhrase("invokertransformer"),
        detail::makeFastPhrase("instantiatetransformer"),
        detail::makeFastPhrase("instantiatefactory"),
        detail::makeFastPhrase("clonetransformer"),
        detail::makeFastPhrase("prototypeclonefactory"),
        detail::makeFastPhrase("prototypeserializationfactory"),
        detail::makeFastPhrase("forclosure"),
        detail::makeFastPhrase("whileclosure"),
        detail::makeFastPhrase("xmldecoder"),
        detail::makeFastPhrase("processbuilder"),
        detail::makeFastPhrase("scriptenginemanager"),
        detail::makeFastPhrase("jdbcrowsetimpl"),
        detail::makeFastPhrase("xamlreader"),
        detail::makeFastPhrase("objectdataprovider"),
        detail::makeFastPhrase("losformatter"),
    }};
    for (const auto& g : kGadgetNames) {
      if (bloom.containsInLower(lower, g)) {
        return true;
      }
    }

    // `runtime` paired with Java process/marshalling indicators (`java.`, `getruntime`, `runtime.exec`, `unmarshaller`, `base64data`)
    static constexpr detail::FastPhrase kFpRuntime = detail::makeFastPhrase("runtime");
    if (bloom.containsInLower(lower, kFpRuntime) &&
        (lower.find("getruntime") != std::string_view::npos ||
         lower.find("runtime.exec") != std::string_view::npos ||
         lower.find("java.") != std::string_view::npos ||
         lower.find("unmarshaller") != std::string_view::npos ||
         lower.find("base64data") != std::string_view::npos ||
         (has_lt && (lower.find("<object") != std::string_view::npos ||
                     lower.find("<void") != std::string_view::npos ||
                     lower.find("<new") != std::string_view::npos)))) {
      return true;
    }
    static constexpr detail::FastPhrase kFpGetProp = detail::makeFastPhrase("getproperty");
    static constexpr detail::FastPhrase kFpFileWriter = detail::makeFastPhrase("filewriter");
    if ((bloom.containsInLower(lower, kFpGetProp) &&
         (lower.find("java.") != std::string_view::npos ||
          lower.find("system.getproperty") != std::string_view::npos || has_lt)) ||
        ((has_dot || has_lt) && bloom.containsInLower(lower, kFpFileWriter))) {
      return true;
    }

    if (!has_dot) {
      return false;
    }

    // 2. Dangerous Java / Struts / Spring / Freemarker / Javassist / CORBA package prefixes
    static constexpr std::array<detail::FastPhrase, 22> kJavaPkgs = {{
        detail::makeFastPhrase("java.lang.runtime"),
        detail::makeFastPhrase("java.lang.process"),
        detail::makeFastPhrase("java.lang.system"),
        detail::makeFastPhrase("java.lang.class"),
        detail::makeFastPhrase("java.lang.reflect"),
        detail::makeFastPhrase("java.beans.xmldecode"),
        detail::makeFastPhrase("java.net.socket"),
        detail::makeFastPhrase("java.net.urlclassloader"),
        detail::makeFastPhrase("java.rmi."),
        detail::makeFastPhrase("javax.naming."),
        detail::makeFastPhrase("javax.script."),
        detail::makeFastPhrase("sun.reflect"),
        detail::makeFastPhrase("sun.misc.unsafe"),
        detail::makeFastPhrase("com.opensymphony.xwork2"),
        detail::makeFastPhrase("com.sun.org.apache"),
        detail::makeFastPhrase("com.mchange.v2.c3p0"),
        detail::makeFastPhrase("org.apache.commons"),
        detail::makeFastPhrase("org.apache.struts"),
        detail::makeFastPhrase("org.apache.bcel"),
        detail::makeFastPhrase("org.omg.corba"),
        detail::makeFastPhrase("freemarker."),
        detail::makeFastPhrase("springframework.context.support.filesystemxmlapplicationcontext"),
    }};
    for (const auto& pkg : kJavaPkgs) {
      if (bloom.containsInLower(lower, pkg)) {
        if (pkg.phrase == "freemarker.") {
          if (lower.find("freemarker.core") != std::string_view::npos ||
              lower.find("freemarker.template") != std::string_view::npos ||
              lower.find("freemarker.ext.rhino") != std::string_view::npos) {
            return true;
          }
          continue;
        }
        return true;
      }
    }

    // `java.io.*` stream/file classes and XMLDecoder `<java`/`<object`/`<void` `java.lang.*` classes
    static constexpr detail::FastPhrase kFpJavaIo = detail::makeFastPhrase("java.io.");
    if (bloom.containsInLower(lower, kFpJavaIo)) {
      return true;
    }
    static constexpr detail::FastPhrase kFpJavaLang = detail::makeFastPhrase("java.lang.");
    if (bloom.containsInLower(lower, kFpJavaLang)) {
      if (has_lt || lower.find("java.lang.object") != std::string_view::npos ||
          lower.find("java.lang.string") != std::string_view::npos ||
          lower.find("java.lang.integer") != std::string_view::npos ||
          lower.find("java.lang.number") != std::string_view::npos ||
          lower.find("java.lang.thread") != std::string_view::npos) {
        return true;
      }
    }
    static constexpr detail::FastPhrase kFpJavassist = detail::makeFastPhrase("javassist");
    if (bloom.containsInLower(lower, kFpJavassist)) {
      return true;
    }

    // SnakeYAML `!!java...` & Fastjson `"@type"`
    static constexpr detail::FastPhrase kFpJava = detail::makeFastPhrase("java");
    static constexpr detail::FastPhrase kFpAtType = detail::makeFastPhrase("\"@type\"");
    if (has_bang && bloom.mayContain(kFpJava) &&
        (lower.find("!!javax.") != std::string_view::npos ||
         lower.find("!!java.") != std::string_view::npos)) {
      return true;
    }
    if (has_at && has_quote && bloom.containsInLower(lower, kFpAtType) &&
        (lower.find("java.") != std::string_view::npos ||
         lower.find("javax.") != std::string_view::npos ||
         lower.find("com.sun.") != std::string_view::npos ||
         lower.find("org.apache.") != std::string_view::npos ||
         lower.find("org.springframework.") != std::string_view::npos ||
         lower.find("ch.qos.logback.") != std::string_view::npos)) {
      return true;
    }
    return false;
  }

  [[nodiscard]] static int b64Val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  }

  struct B64DecodeSummary {
    size_t len{0};
    uint32_t alpha_mask{0};
    bool has_aced0005{false};
    bool has_colon{false};
    bool has_quote{false};
  };

  [[nodiscard]] static B64DecodeSummary decodeB64Shifted(std::string_view span, size_t shift,
                                                         char (&out)[256]) noexcept {
    B64DecodeSummary sum;
    uint32_t acc = 0;
    int bits = static_cast<int>((shift * 6u) & 7u);
    uint32_t rolling4 = 0xFFFFFFFFu;
    for (char c : span) {
      if (c == '=') break;
      const int v = b64Val(c);
      if (v < 0) break;
      acc = (acc << 6) | static_cast<uint32_t>(v);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        if (sum.len >= sizeof(out)) return sum;
        const unsigned char b = static_cast<unsigned char>((acc >> bits) & 0xFFu);
        out[sum.len++] = static_cast<char>(b);
        rolling4 = (rolling4 << 8) | b;
        if (sum.len >= 4 && rolling4 == 0xACED0005u) {
          sum.has_aced0005 = true;
        }
        if (b >= 'a' && b <= 'z') sum.alpha_mask |= (1u << (b - 'a'));
        else if (b >= 'A' && b <= 'Z') sum.alpha_mask |= (1u << (b - 'A'));
        else if (b == ':') sum.has_colon = true;
        else if (b == '"') sum.has_quote = true;
      }
    }
    return sum;
  }

  /**
   * Zero-heap-allocation Base64 inspector: tests up to 4 candidate Base64 tokens of length >= 10
   * across all 4 mod-4 Base64 character alignments (0..3) using in-register bit-shift decoding and
   * 26-bit alpha bitmask pre-gates so benign CamelCase identifiers take nanoseconds.
   */
  [[nodiscard]] static bool matchesBase64EncodedGadget(std::string_view input) noexcept {
    static constexpr std::array<std::pair<std::string_view, uint32_t>, 11> kB64Gadgets = {{
        {"processbuilder", alphaMaskOf("processbuilder")},
        {"invokertransformer", alphaMaskOf("invokertransformer")},
        {"instantiatetransformer", alphaMaskOf("instantiatetransformer")},
        {"instantiatefactory", alphaMaskOf("instantiatefactory")},
        {"clonetransformer", alphaMaskOf("clonetransformer")},
        {"prototypeclonefactory", alphaMaskOf("prototypeclonefactory")},
        {"prototypeserializationfactory", alphaMaskOf("prototypeserializationfactory")},
        {"forclosure", alphaMaskOf("forclosure")},
        {"whileclosure", alphaMaskOf("whileclosure")},
        {"_$$nd_func$$_", alphaMaskOf("ndfunc")},
        {"child_process", alphaMaskOf("childprocess")},
    }};
    static constexpr uint32_t kMaskRuntime = alphaMaskOf("runtime");

    size_t i = 0;
    int checked = 0;
    char dec[256];
    const bool has_url_scheme = (input.find("://") != std::string_view::npos);
    while (i < input.size() && checked < 4) {
      while (i < input.size() && b64Val(input[i]) < 0) ++i;
      const size_t start = i;
      bool has_upper = false;
      bool has_lower = false;
      while (i < input.size() && (b64Val(input[i]) >= 0 || input[i] == '=')) {
        if (input[i] >= 'A' && input[i] <= 'Z') has_upper = true;
        else if (input[i] >= 'a' && input[i] <= 'z') has_lower = true;
        ++i;
      }
      const size_t slen = i - start;
      if (slen < 10 || !has_upper || !has_lower) {
        continue;
      }
      ++checked;
      const std::string_view tok = input.substr(start, std::min<size_t>(slen, 340));
      for (size_t shift = 0; shift < 4 && shift + 8 <= tok.size(); ++shift) {
        const B64DecodeSummary sum = decodeB64Shifted(tok, shift, dec);
        if (sum.len < 6) continue;
        if (sum.has_aced0005) return true;
        const std::string_view dsv(dec, sum.len);
        for (const auto& [g, m] : kB64Gadgets) {
          if ((sum.alpha_mask & m) == m && detail::icontains(dsv, g)) {
            return true;
          }
        }
        if (sum.has_colon && sum.has_quote && matchesPhpSerializedObject(dsv)) {
          return true;
        }
        if (slen <= 64 && !has_url_scheme && (sum.alpha_mask & kMaskRuntime) == kMaskRuntime &&
            detail::icontains(dsv, "runtime")) {
          return true;
        }
      }
    }
    return false;
  }

  struct PhpCommentMemo {
    size_t unclosed_block_from{std::string_view::npos};
    size_t no_nl_from{std::string_view::npos};
  };

  [[nodiscard]] static size_t skipPhpWsAndComments(std::string_view s, size_t pos,
                                                   PhpCommentMemo& memo) noexcept {
    while (pos < s.size()) {
      if (detail::isAsciiSpace(s[pos])) {
        ++pos;
        continue;
      }
      if (pos + 1 < s.size() && s[pos] == '/' && s[pos + 1] == '*') {
        if (pos >= memo.unclosed_block_from) return s.size();
        const size_t end = s.find("*/", pos + 2);
        if (end == std::string_view::npos) {
          memo.unclosed_block_from = std::min(memo.unclosed_block_from, pos);
          return s.size();
        }
        pos = end + 2;
        continue;
      }
      if (pos + 1 < s.size() && s[pos] == '/' && s[pos + 1] == '/') {
        if (pos >= memo.no_nl_from) return s.size();
        const size_t nl = s.find('\n', pos + 2);
        if (nl == std::string_view::npos) {
          memo.no_nl_from = std::min(memo.no_nl_from, pos);
          return s.size();
        }
        pos = nl + 1;
        continue;
      }
      if (s[pos] == '#') {
        if (pos >= memo.no_nl_from) return s.size();
        const size_t nl = s.find('\n', pos + 1);
        if (nl == std::string_view::npos) {
          memo.no_nl_from = std::min(memo.no_nl_from, pos);
          return s.size();
        }
        pos = nl + 1;
        continue;
      }
      break;
    }
    return pos;
  }

  [[nodiscard]] static bool matchesPhpInjectionAst(
      std::string_view input, const detail::TrigramBloom1024& bloom, bool has_lt, bool has_bracket,
      bool has_colon, bool has_slash, bool has_dollar, bool has_lparen, bool has_eq,
      bool has_underscore) noexcept {
    // Note: `input` is already ASCII-lowercased by `DeserProtoSyntaxAnalyzer::analyze`.
    // 1. PHP open tags: `<?php`, `<?=`, non-XML `<? ... ?>`, or BBCode `[/php]` / `[\php]`
    //    (Excludes `<?xml` XML declarations and Markdown `[PHP](https://...)` links!)
    if (has_lt) {
      bool marker_init = false;
      size_t last_php_body_marker = std::string_view::npos;
      auto getLastPhpBodyMarker = [&]() noexcept -> size_t {
        if (!marker_init) {
          marker_init = true;
          auto upd = [&](size_t idx) noexcept {
            if (idx != std::string_view::npos &&
                (last_php_body_marker == std::string_view::npos || idx > last_php_body_marker)) {
              last_php_body_marker = idx;
            }
          };
          upd(input.rfind("?>"));
          upd(input.rfind('$'));
          upd(input.rfind(';'));
          upd(input.rfind('('));
        }
        return last_php_body_marker;
      };
      size_t p = 0;
      while ((p = input.find("<?", p)) != std::string_view::npos) {
        const std::string_view rest = input.substr(p + 2);
        if (rest.starts_with("php") &&
            (rest.size() == 3 || !isIdentByte(rest[3]))) {
          return true;
        }
        if (!rest.empty() && rest[0] == '=') {
          return true;
        }
        if (!rest.starts_with("xml")) {
          const size_t lm = getLastPhpBodyMarker();
          if (lm != std::string_view::npos && lm >= p + 2) {
            return true;
          }
        }
        p += 2;
      }
    }
    static constexpr detail::FastPhrase kFpPhpWord = detail::makeFastPhrase("php");
    if (has_bracket && bloom.mayContain(kFpPhpWord) &&
        (input.find("[/php]") != std::string_view::npos ||
         input.find("[\\php]") != std::string_view::npos)) {
      return true;
    }

    // 2. PHP stream wrappers (`php://...`, `phar://`, `zip://`, `expect://`, `glob://`, `zlib://`,
    //    `bzip2://`, `rar://`, `ssh2*://`, `data://text/...`, `data:text/plain;base64,`)
    if (has_colon) {
      if (has_slash && input.find("://") != std::string_view::npos &&
          (input.find("php://") != std::string_view::npos ||
           input.find("phar://") != std::string_view::npos ||
           input.find("expect://") != std::string_view::npos ||
           input.find("zip://") != std::string_view::npos ||
           input.find("rar://") != std::string_view::npos ||
           input.find("glob://") != std::string_view::npos ||
           input.find("zlib://") != std::string_view::npos ||
           input.find("bzip2://") != std::string_view::npos ||
           input.find("ssh2://") != std::string_view::npos ||
           input.find("ssh2.") != std::string_view::npos ||
           input.find("data://text/") != std::string_view::npos)) {
        return true;
      }
      if (has_slash && input.find("ssh2.") != std::string_view::npos &&
          input.find("://") != std::string_view::npos) {
        return true;
      }
      static constexpr detail::FastPhrase kFpDataText = detail::makeFastPhrase("data:text/");
      if (bloom.containsInLower(input, kFpDataText) &&
          (input.find("base64") != std::string_view::npos ||
           input.find("<?") != std::string_view::npos)) {
        return true;
      }
    }

    const size_t last_rparen = has_lparen ? input.rfind(')') : std::string_view::npos;

    // 3. PHP superglobals (`$_GET`, `$_POST`, `$_REQUEST`, `$_COOKIE`, `$_SERVER`, `$_FILES`,
    //    `$_ENV`, `$_SESSION`, `$GLOBALS`, `$HTTP_RAW_POST_DATA`, `$HTTP_*_VARS`)
    if (has_dollar) {
      PhpCommentMemo php_memo{};
      size_t dp = 0;
      while ((dp = input.find('$', dp)) != std::string_view::npos) {
        const std::string_view tail = input.substr(dp + 1);
        if (has_underscore && !tail.empty() && tail[0] == '_') {
          static constexpr std::array<std::string_view, 8> kSuper = {
              "_get", "_post", "_request", "_cookie", "_server", "_files", "_env", "_session"};
          for (std::string_view sg : kSuper) {
            if (detail::istartsWith(tail, sg) &&
                (tail.size() == sg.size() || !isIdentByte(tail[sg.size()]))) {
              return true;
            }
          }
        } else if (detail::istartsWith(tail, "globals") &&
                   (tail.size() == 7 || !isIdentByte(tail[7]))) {
          return true;
        } else if (has_underscore && detail::istartsWith(tail, "http_") &&
                   (detail::istartsWith(tail, "http_raw_post_data") ||
                    detail::istartsWith(tail, "http_get_vars") ||
                    detail::istartsWith(tail, "http_post_vars") ||
                    detail::istartsWith(tail, "http_cookie_vars") ||
                    detail::istartsWith(tail, "http_server_vars") ||
                    detail::istartsWith(tail, "http_env_vars") ||
                    detail::istartsWith(tail, "http_request_vars"))) {
          return true;
        }
        // PHP variable-function call: `$fn(...)`, `$$fn(...)`, `${'fn'}(...)`, `$a[0](...)`
        // (Excludes POSIX `$(...)` where `$` is immediately followed by `(`!)
        if (last_rparen != std::string_view::npos && last_rparen > dp) {
          size_t vp = dp + 1;
          while (vp < input.size() && input[vp] == '$') ++vp;
          if (vp < input.size() && (detail::isAsciiAlpha(input[vp]) || input[vp] == '_')) {
            while (vp < input.size() && isIdentByte(input[vp])) ++vp;
            while (vp < input.size() && input[vp] == '[') {
              const size_t win = std::min<size_t>(33, input.size() - (vp + 1));
              const size_t rel = input.substr(vp + 1, win).find(']');
              if (rel == std::string_view::npos) break;
              vp = vp + 1 + rel + 1;
            }
            const size_t after_ws = skipPhpWsAndComments(input, vp, php_memo);
            if (after_ws < input.size() && input[after_ws] == '(' && last_rparen > after_ws) {
              return true;
            }
          } else if (vp < input.size() && input[vp] == '{') {
            const size_t win = std::min<size_t>(65, input.size() - (vp + 1));
            const size_t rel = input.substr(vp + 1, win).find('}');
            if (rel != std::string_view::npos) {
              const size_t rb = vp + 1 + rel;
              const size_t after_ws = skipPhpWsAndComments(input, rb + 1, php_memo);
              if (after_ws < input.size() && input[after_ws] == '(' && last_rparen > after_ws) {
                return true;
              }
            }
          }
        }
        ++dp;
      }
    }

    // 4. PHP high-risk function calls & parenthesized/quoted callable evasion (`(system)('id')`,
    //    `'system'('id')`, `system/*...*/('id')`, `phpinfo()`, `base64_decode(...)`)
    if (last_rparen != std::string_view::npos) {
      bool semi_init = false;
      size_t last_semi = std::string_view::npos;
      auto hasSemiAfter = [&](size_t pos) noexcept -> bool {
        if (!semi_init) {
          semi_init = true;
          last_semi = input.rfind(';');
        }
        return last_semi != std::string_view::npos && last_semi > pos;
      };
      int8_t looks_py_js = -1;
      auto isPythonOrJs = [&]() noexcept -> bool {
        if (looks_py_js < 0) {
          const bool hit =
              detail::icontains(input, "def ") || detail::icontains(input, "import ") ||
              detail::icontains(input, "function ") || detail::icontains(input, "=>") ||
              detail::icontains(input, "const ") || detail::icontains(input, "let ");
          looks_py_js = hit ? 1 : 0;
        }
        return looks_py_js != 0;
      };
      size_t bc_cursor = 0;
      size_t last_bc = std::string_view::npos;
      size_t backtrack_budget = input.size();

      size_t lp = 0;
      while ((lp = input.find('(', lp)) != std::string_view::npos) {
        if (lp >= last_rparen) {
          break;
        }
        // Backtrack over whitespace, PHP comments (`/*...*/`), closing quotes/parens/brackets
        if (lp > 0) {
          // Case A: Direct or comment-separated `<ident> [ws|/*...*/]* (`
          size_t fn_end = lp;
          bool had_php_comment_or_quote = false;
          while (fn_end > 0) {
            if (detail::isAsciiSpace(input[fn_end - 1])) {
              --fn_end;
              continue;
            }
            if (fn_end >= 4 && input[fn_end - 2] == '*' && input[fn_end - 1] == '/') {
              while (bc_cursor + 1 < lp) {
                if (input[bc_cursor] == '/' && input[bc_cursor + 1] == '*') {
                  last_bc = bc_cursor;
                }
                ++bc_cursor;
              }
              if (last_bc == std::string_view::npos) {
                break;
              }
              if (last_bc <= fn_end - 2) {
                fn_end = last_bc;
                had_php_comment_or_quote = true;
                continue;
              }
              if (backtrack_budget == 0) {
                break;
              }
              const size_t win_start =
                  (fn_end > backtrack_budget) ? (fn_end - backtrack_budget) : 0;
              const size_t rel = input.substr(win_start, fn_end - win_start).rfind("/*");
              if (rel != std::string_view::npos) {
                const size_t cs = win_start + rel;
                const size_t step = fn_end - cs;
                backtrack_budget = (step < backtrack_budget) ? (backtrack_budget - step) : 0;
                fn_end = cs;
                had_php_comment_or_quote = true;
                continue;
              }
              backtrack_budget = 0;
              break;
            }
            if (input[fn_end - 1] == '"' || input[fn_end - 1] == '\'' || input[fn_end - 1] == ')') {
              --fn_end;
              had_php_comment_or_quote = true;
              continue;
            }
            break;
          }
          size_t fn_start = fn_end;
          while (fn_start > 0 && isIdentByte(input[fn_start - 1])) --fn_start;
          const std::string_view fn = input.substr(fn_start, fn_end - fn_start);
          const bool method_dot = (fn_start > 0 && input[fn_start - 1] == '.');
          if (fn.size() >= 4 && fn.size() <= 26 && !method_dot) {
            const bool is_php_only_fn =
                fn.size() >= 7 &&
                (detail::iequals(fn, "phpinfo") || detail::iequals(fn, "shell_exec") ||
                 detail::iequals(fn, "passthru") || detail::iequals(fn, "proc_open") ||
                 detail::iequals(fn, "pcntl_exec") || detail::iequals(fn, "create_function") ||
                 detail::iequals(fn, "base64_decode") || detail::iequals(fn, "gzinflate") ||
                 detail::iequals(fn, "gzuncompress") || detail::iequals(fn, "gzdecode") ||
                 detail::iequals(fn, "str_rot13") || detail::iequals(fn, "file_get_contents") ||
                 detail::iequals(fn, "file_put_contents") || detail::iequals(fn, "highlight_file") ||
                 detail::iequals(fn, "show_source") || detail::iequals(fn, "readfile") ||
                 detail::iequals(fn, "assert_options") || detail::iequals(fn, "apache_setenv"));
            if (is_php_only_fn) {
              return true;
            }
            // PHP higher-order callback sinks (`call_user_func('system','id')`, `array_map('exec',...)`,
            // `register_shutdown_function('passthru',...)`, `preg_replace('/.*/e',...)`)
            const bool is_callback_fn =
                fn.size() >= 5 &&
                (detail::iequals(fn, "call_user_func") ||
                 detail::iequals(fn, "call_user_func_array") ||
                 detail::iequals(fn, "forward_static_call") ||
                 detail::iequals(fn, "forward_static_call_array") ||
                 detail::iequals(fn, "register_shutdown_function") ||
                 detail::iequals(fn, "register_tick_function") ||
                 detail::iequals(fn, "array_map") || detail::iequals(fn, "array_filter") ||
                 detail::iequals(fn, "array_walk") ||
                 detail::iequals(fn, "array_walk_recursive") || detail::iequals(fn, "usort") ||
                 detail::iequals(fn, "uasort") || detail::iequals(fn, "uksort"));
            if (is_callback_fn) {
              const std::string_view arg_win =
                  input.substr(lp + 1, std::min<size_t>(96, input.size() - (lp + 1)));
              if ((arg_win.find('\'') != std::string_view::npos ||
                   arg_win.find('"') != std::string_view::npos ||
                   arg_win.find('$') != std::string_view::npos) &&
                  (detail::icontains(arg_win, "system") || detail::icontains(arg_win, "exec") ||
                   detail::icontains(arg_win, "passthru") || detail::icontains(arg_win, "popen") ||
                   detail::icontains(arg_win, "proc_open") || detail::icontains(arg_win, "assert") ||
                   detail::icontains(arg_win, "phpinfo") || detail::icontains(arg_win, "eval") ||
                   detail::icontains(arg_win, "$_"))) {
                return true;
              }
            }
            if (fn.size() == 12 && detail::iequals(fn, "preg_replace")) {
              const std::string_view arg_win =
                  input.substr(lp + 1, std::min<size_t>(96, input.size() - (lp + 1)));
              if (detail::icontains(arg_win, "/e'") || detail::icontains(arg_win, "/e\"")) {
                return true;
              }
            }
            const bool is_exec_fn =
                fn.size() <= 6 &&
                (detail::iequals(fn, "system") || detail::iequals(fn, "exec") ||
                 detail::iequals(fn, "popen") || detail::iequals(fn, "eval") ||
                 detail::iequals(fn, "assert"));
            if (is_exec_fn) {
              // Require either PHP obfuscation (`(system)(...)`, `'system'(...)`, `system/**/(...)`)
              // or non-Python/non-JS single-expression context with `;` / `$` / string literal arg.
              if (had_php_comment_or_quote ||
                  (!isPythonOrJs() &&
                   (has_dollar || hasSemiAfter(lp) ||
                    (lp + 1 < input.size() && (input[lp + 1] == '\'' || input[lp + 1] == '"'))))) {
                if (!detail::iequals(fn, "eval") || had_php_comment_or_quote || has_dollar ||
                    hasSemiAfter(lp)) {
                  return true;
                }
              }
            }
          }
          // Case B: PHP array/expression callable evasion `(['system'])[0]('uname')` or `['system'][0]('id')`
          // Must have `[<short_idx>](` immediately preceded by `)` or `]`, never Markdown `[text](url)`.
          if (lp >= 6 && input[lp - 1] == ']') {
            const size_t lb_search_start = (lp - 1 > 17) ? (lp - 1 - 17) : 0;
            const size_t lb_rel =
                input.substr(lb_search_start, (lp - 1) - lb_search_start).rfind('[');
            if (lb_rel != std::string_view::npos) {
              const size_t lb = lb_search_start + lb_rel;
              if (lb > 0 && (lp - 1 - lb) <= 16) {
                size_t pre = lb;
                while (pre > 0 && detail::isAsciiSpace(input[pre - 1])) --pre;
                if (pre > 0 && (input[pre - 1] == ')' || input[pre - 1] == ']')) {
                  const size_t win_start = pre > 64 ? pre - 64 : 0;
                  const std::string_view expr_win = input.substr(win_start, pre - win_start);
                  if ((expr_win.find('\'') != std::string_view::npos ||
                       expr_win.find('"') != std::string_view::npos) &&
                      (detail::icontains(expr_win, "system") ||
                       detail::icontains(expr_win, "exec") ||
                       detail::icontains(expr_win, "passthru") ||
                       detail::icontains(expr_win, "popen"))) {
                    return true;
                  }
                }
              }
            }
          }
        }
        ++lp;
      }
    }

    // 5. PHP `.ini` / CGI `-d` configuration directives (`allow_url_include=1`, `auto_prepend_file=...`)
    static constexpr std::array<detail::FastPhrase, 8> kPhpIni = {{
        detail::makeFastPhrase("allow_url_include"),
        detail::makeFastPhrase("allow_url_fopen"),
        detail::makeFastPhrase("auto_prepend_file"),
        detail::makeFastPhrase("auto_append_file"),
        detail::makeFastPhrase("open_basedir"),
        detail::makeFastPhrase("disable_functions"),
        detail::makeFastPhrase("disable_classes"),
        detail::makeFastPhrase("zend_extension"),
    }};
    if (has_eq && has_underscore) {
      for (const auto& ini : kPhpIni) {
        if (bloom.containsInLower(input, ini)) {
          return true;
        }
      }
    }
    // High-risk standalone PHP function token in parameter (`base64_decode`, `file_get_contents`)
    static constexpr detail::FastPhrase kFpB64Dec = detail::makeFastPhrase("base64_decode");
    static constexpr detail::FastPhrase kFpFileGet = detail::makeFastPhrase("file_get_contents");
    static constexpr detail::FastPhrase kFpFilePut = detail::makeFastPhrase("file_put_contents");
    if (has_underscore &&
        ((bloom.mayContain(kFpB64Dec) && containsWordLower(input, "base64_decode")) ||
         (bloom.mayContain(kFpFileGet) && containsWordLower(input, "file_get_contents")) ||
         (bloom.mayContain(kFpFilePut) && containsWordLower(input, "file_put_contents")))) {
      return true;
    }
    return false;
  }

  /**
   * Strictly checks PHP serialize() object header syntax, including CVE-2016-7124 `+` sign bypass:
   *   `O:[+]<len>:"<classname>":[+]<propcount>:{`  or  `C:[+]<len>:"<classname>":[+]<len>:{`
   */
  [[nodiscard]] static bool matchesPhpSerializedObject(std::string_view s) noexcept {
    for (size_t i = 0; i + 8 < s.size(); ++i) {
      if ((s[i] == 'O' || s[i] == 'o' || s[i] == 'C' || s[i] == 'c') && s[i + 1] == ':') {
        size_t p = i + 2;
        if (p < s.size() && (s[p] == '+' || s[p] == ' ')) ++p;
        if (p >= s.size() || !detail::isAsciiDigit(s[p])) continue;
        while (p < s.size() && detail::isAsciiDigit(s[p])) ++p;
        if (p + 2 < s.size() && s[p] == ':' && s[p + 1] == '"') {
          p += 2;
          const size_t cls_start = p;
          while (p < s.size() && s[p] != '"' && (p - cls_start) < 128) ++p;
          if (p + 3 < s.size() && s[p] == '"' && s[p + 1] == ':') {
            p += 2;
            if (p < s.size() && (s[p] == '+' || s[p] == ' ')) ++p;
            if (p >= s.size() || !detail::isAsciiDigit(s[p])) continue;
            while (p < s.size() && detail::isAsciiDigit(s[p])) ++p;
            if (p + 1 < s.size() && s[p] == ':' && s[p + 1] == '{') {
              return true;
            }
          }
        }
      }
    }
    return false;
  }
};

/**
 * Zero-heap-allocation Protocol Abuse Analyzer:
 *   1. CRLF / HTTP Response Splitting (`\r\nSet-Cookie:`, `\r\nLocation:`, `\r\nHTTP/1.1`)
 *   2. GraphQL Abuse (deep query nesting > 8, alias batching >= 8, `__schema` introspection dump)
 *   3. JWT Security Abuse (`alg: none` raw or Base64URL `eyJhbGciOiJub25lIg`, `jku`/`x5u` remote
 *      key SSRF, `kid` path traversal/SQLi)
 *   4. RFC 4515 LDAP Filter Breakout (`*(|(mail=*))`, `*)(uid=*))(|(uid=*`, `*)(&`, `)(cn=))\x00`)
 */
class ProtocolAbuseSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::ProtocolAbuse;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass sound byte-presence pre-gate
    bool has_crlf = false;
    bool has_lbrace = false;
    bool has_rbrace = false;
    bool has_quote = false;
    bool has_dot = false;
    bool has_paren = false;
    bool has_ldap_op = false;
    bool has_colon = false;
    for (char c : input) {
      const unsigned char uc = static_cast<unsigned char>(c);
      if (c == '\r' || c == '\n' || uc == 0xE5u) has_crlf = true;
      else if (c == '{') has_lbrace = true;
      else if (c == '}') has_rbrace = true;
      else if (c == '"') has_quote = true;
      else if (c == '.') has_dot = true;
      else if (c == '(' || c == ')') has_paren = true;
      else if (c == '*' || c == '|' || c == '&' || c == '=') has_ldap_op = true;
      else if (c == ':') has_colon = true;
    }
    if (!has_crlf && !(has_lbrace && has_rbrace) && !has_quote && !has_dot &&
        !(has_paren && has_ldap_op) && !(has_colon && has_ldap_op)) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // 1. CRLF / HTTP Header Injection & Response Splitting (strictly O(N))
    if (has_crlf) {
      if (const size_t crlf = findCrlfHeaderInjection(input); crlf != std::string_view::npos) {
        verdict.dialect_mask |= kDialectHttpProto;
        verdict.addFlag(kProtoAstCrlfSplitting, static_cast<uint32_t>(crlf),
                        static_cast<uint32_t>(std::min<size_t>(32, input.size() - crlf)));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
    }

    // 2. GraphQL Introspection / Deep Nesting / Alias Batching / Directive / Array Batch DoS
    //    Supports raw (`query { ... }`, `{ a1:login ... }`, `{a{b{c{...}}}}`) AND JSON-wrapped
    //    (`{"query": "{ __schema { ... } }"}`, `[{"query":"..."}, ...]`) while keeping pure
    //    nested JSON objects (`{"query":{"a":...}}`) 0-FP.
    if (has_lbrace && has_rbrace) {
      if (looksLikeGraphQl(input)) {
        inspectGraphQlDocument(input, verdict, score, confirmed);
      } else if (has_quote && input.find("\"query\"") != std::string_view::npos) {
        // Check JSON-wrapped GraphQL `"query": "..."` (only if value is a JSON string, never `{`).
        std::array<char, 2048> gql_buf;
        const size_t gql_len = extractJsonQueryString(input, gql_buf);
        if (gql_len >= 4) {
          const std::string_view gql_doc(gql_buf.data(), gql_len);
          if (looksLikeGraphQl(gql_doc)) {
            inspectGraphQlDocument(gql_doc, verdict, score, confirmed);
          }
        }
        // Check GraphQL JSON array query batching DoS (`[{"query":...}, ...]` >= 10 entries).
        if (countJsonGraphQlBatch(input) >= 10) {
          verdict.dialect_mask |= kDialectGraphQl;
          verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(input.size()));
          score = std::max<uint8_t>(score, 86);
          confirmed = true;
        }
      }
    }

    // 3. JWT Abuse: inspect BOTH raw JSON headers and stack-decoded Base64URL JWT headers (`eyJ*.`)
    //    Requires adjacent `"alg":"none"` key-value (preventing FP on `{"alg":"RS256","compression":"none"}`).
    if (has_quote) {
      inspectJwtHeaderJson(input, verdict, score, confirmed);
    }
    if (has_dot) {
      size_t search = 0;
      for (int jwt_idx = 0; jwt_idx < 4 && search < input.size(); ++jwt_idx) {
        const size_t eyj = input.find("eyJ", search);
        if (eyj == std::string_view::npos) {
          break;
        }
        const size_t dot1 = input.find('.', eyj + 3);
        if (dot1 == std::string_view::npos) {
          break;
        }
        const size_t seg_len = dot1 - eyj;
        if (seg_len >= 8 && seg_len <= 344) {
          std::array<char, 260> decoded{};
          const size_t dlen = decodeBase64Url(input.substr(eyj, seg_len), decoded);
          if (dlen >= 6 && decoded[0] == '{') {
            inspectJwtHeaderJson(std::string_view(decoded.data(), dlen), verdict, score, confirmed);
          }
        }
        search = dot1 + 1;
      }
    }

    // 4. RFC 4515 LDAP Filter Breakout (`*(|(mail=*))`, `*)(uid=*))(|(uid=*`, `*)(&`, `)(cn=))`,
    //    and extensible matching OID `:2.5.13.18:=`)
    if ((has_paren || has_colon) && has_ldap_op) {
      if (const size_t lpos = findLdapFilterBreakout(input); lpos != std::string_view::npos) {
        verdict.dialect_mask |= kDialectHttpProto;
        verdict.addFlag(kProtoAstLdapFilterBreakout, static_cast<uint32_t>(lpos),
                        static_cast<uint32_t>(std::min<size_t>(32, input.size() - lpos)));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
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
  /**
   * Strictly linear O(N) RFC 4515 LDAP filter breakout matcher with 0% FP on C/JS/Python/Regex:
   *  - Form A: Prefix-boolean LDAP filter clause `(|(<attr>=...`, `(&(<attr>=...`, `(!(<attr>=...`,
   *    or malformed `((|<attr>=...` (single `=`, never `==`).
   *  - Form B: Unbalanced closing-paren LDAP probe with NO prior `(`: `^[A-Za-z0-9_@.-]*\*\)`
   *    followed immediately by `(&`, `(|`, `(!`, or `)` at EOF (`*)(&`, `*))` from `*))%00`),
   *    `^\*\(\)\|[&'%|]+$`, or `^\)\([A-Za-z][A-Za-z0-9_-]*=\)\)` (`)(cn=))\x00`).
   */
  [[nodiscard]] static size_t findLdapFilterBreakout(std::string_view s) noexcept {
    const size_t n = s.size();
    // Form A: `(` + (`|` | `&` | `!`) + optional `(` + `<attr_ident>` + single `=`
    for (size_t i = 0; i + 5 < n; ++i) {
      if (s[i] == '(' && (s[i + 1] == '|' || s[i + 1] == '&' || s[i + 1] == '!')) {
        size_t p = i + 2;
        if (p < n && s[p] == '(') ++p;
        if (p < n && detail::isAsciiAlpha(s[p])) {
          const size_t attr_start = p;
          while (p < n && (detail::isAsciiAlnum(s[p]) || s[p] == '-' || s[p] == '_' || s[p] == ';')) {
            ++p;
          }
          if (p > attr_start && p < n && s[p] == '=' && (p + 1 >= n || s[p + 1] != '=')) {
            return i;
          }
        }
      }
      // Also catch `*)(<attr>=*)` followed by `)` (closing outer LDAP filter after wildcard breakout)
      if (s[i] == '*' && i + 5 < n && s[i + 1] == ')' && s[i + 2] == '(' &&
          detail::isAsciiAlpha(s[i + 3])) {
        size_t p = i + 4;
        while (p < n && (detail::isAsciiAlnum(s[p]) || s[p] == '-' || s[p] == '_')) ++p;
        if (p < n && s[p] == '=' && (p + 1 >= n || s[p + 1] != '=')) {
          return i;
        }
      }
    }

    // Form B: Short standalone unbalanced LDAP breakout probes (excludes C++ `void (*)(...)` because
    // zero `(` may precede `*)`!).
    if (n >= 3 && n <= 64) {
      size_t p = 0;
      while (p < n && (detail::isAsciiAlnum(s[p]) || s[p] == '_' || s[p] == '-' || s[p] == '.' ||
                       s[p] == '@')) {
        ++p;
      }
      if (p + 1 < n && s[p] == '*' && s[p + 1] == ')') {
        const std::string_view tail = s.substr(p + 2);
        if (tail == ")" || tail == "))" || tail == "(&" || tail == "(|" || tail == "(!" ||
            tail.starts_with("(&)") || tail.starts_with("(|)")) {
          return p;
        }
      }
      if (s.starts_with("*()|") && (s.find('&') != std::string_view::npos ||
                                    s.find('%') != std::string_view::npos)) {
        return 0;
      }
      if (s.starts_with(")(") && detail::isAsciiAlpha(s[2])) {
        size_t q = 3;
        while (q < n && (detail::isAsciiAlnum(s[q]) || s[q] == '-' || s[q] == '_')) ++q;
        if (q + 2 < n && s[q] == '=' && s[q + 1] == ')' && s[q + 2] == ')') {
          return 0;
        }
      }
    }
    // Form D: RFC 4515 LDAP extensible matching rule OID (e.g. `userPassword:2.5.13.18:=123`)
    const size_t oid_pos = s.find(":2.5.13.");
    if (oid_pos != std::string_view::npos && oid_pos > 0 &&
        detail::isAsciiAlpha(s[oid_pos - 1])) {
      size_t q = oid_pos + 8;
      while (q < n && (detail::isAsciiDigit(s[q]) || s[q] == '.')) ++q;
      if (q + 1 < n && s[q] == ':' && s[q + 1] == '=') {
        return oid_pos;
      }
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static size_t findCrlfHeaderInjection(std::string_view s) noexcept {
    static constexpr std::array<std::string_view, 18> kInjectedHeaders = {
        "set-cookie:",        "location:",       "content-length:",
        "transfer-encoding:", "content-type:",   "content-disposition:",
        "refresh:",           "x-forwarded-",    "access-control-",
        "http/1.",            "http/2",          "rcpt to:",
        "mail from:",         "bcc:",            "v100 capability",
        "quit\r",             "quit\n",          "fetch ",
    };
    for (size_t i = 0; i < s.size(); ++i) {
      const unsigned char b0 = static_cast<unsigned char>(s[i]);
      if (s[i] == '\r' || s[i] == '\n') {
        size_t p = i + 1;
        while (p < s.size() && (s[p] == '\r' || s[p] == '\n')) ++p;
        if (p < s.size()) {
          const std::string_view tail = s.substr(p);
          for (std::string_view hdr : kInjectedHeaders) {
            if (detail::istartsWith(tail, hdr)) {
              return i;
            }
          }
          // Catch obs-fold whitespace or single-digit prefixed Location redirect (`\r\n1Location:https://...`)
          if (tail.size() >= 14 &&
              (tail[0] == ' ' || tail[0] == '\t' || detail::isAsciiDigit(tail[0]))) {
            const std::string_view sub = tail.substr(1);
            if (detail::istartsWith(sub, "location:http") ||
                detail::istartsWith(sub, "location://") ||
                detail::istartsWith(sub, "set-cookie:")) {
              return i;
            }
          }
        }
        // Advance past the entire CRLF run so repeated `\r\n\r\n...` stays strictly O(N).
        i = p - 1;
      } else if (b0 == 0xE5u && i + 3 < s.size() &&
                 static_cast<unsigned char>(s[i + 1]) == 0x98u &&
                 (static_cast<unsigned char>(s[i + 2]) == 0x8Du ||
                  static_cast<unsigned char>(s[i + 2]) == 0x8Au)) {
        // Unicode CRLF low-byte truncation (`U+560D` %e5%98%8d -> '\r', `U+560A` %e5%98%8a -> '\n')
        // ONLY flagged when immediately followed by an HTTP response header (0 FP on CJK text).
        const std::string_view tail = s.substr(i + 3);
        for (size_t h = 0; h < 11; ++h) {
          if (detail::istartsWith(tail, kInjectedHeaders[h])) {
            return i;
          }
        }
      }
    }
    return std::string_view::npos;
  }

  /**
   * Matches `"alg" : "none"` (or `'none'`) as an ADJACENT JSON key-value pair so benign JSON
   * like `{"alg":"RS256","compression":"none"}` never false-positives.
   */
  [[nodiscard]] static bool hasJsonAlgNone(std::string_view s) noexcept {
    size_t pos = 0;
    while (pos + 11 <= s.size()) {
      const size_t q = s.find('"', pos);
      if (q == std::string_view::npos || q + 5 > s.size()) {
        break;
      }
      if (detail::iequals(s.substr(q, 5), "\"alg\"")) {
        size_t p = q + 5;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == ':') {
          ++p;
          while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
          if (p + 6 <= s.size() && (s[p] == '"' || s[p] == '\'')) {
            const char vq = s[p];
            if (detail::iequals(s.substr(p + 1, 4), "none") && s[p + 5] == vq) {
              return true;
            }
          }
        }
      }
      pos = q + 1;
    }
    return false;
  }

  static void inspectJwtHeaderJson(std::string_view json, SyntaxVerdict& verdict, uint8_t& score,
                                   bool& confirmed) noexcept {
    if (hasJsonAlgNone(json)) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtAlgNone, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }
    if ((detail::icontains(json, "\"jku\"") || detail::icontains(json, "\"x5u\"")) &&
        detail::icontains(json, "http")) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }
    // Embedded attacker JWK (`{"alg":"RS256","jwk":{"kty":"RSA",...}}`, CVE-2018-0114) or x5c
    if (detail::icontains(json, "\"alg\"") &&
        ((detail::icontains(json, "\"jwk\"") && detail::icontains(json, "\"kty\"")) ||
         (detail::icontains(json, "\"x5c\"") && json.find('[') != std::string_view::npos))) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }
    if (detail::icontains(json, "\"kid\"") &&
        (detail::icontains(json, "../") || detail::icontains(json, "' union ") ||
         detail::icontains(json, "/dev/null") || detail::icontains(json, "||") ||
         detail::icontains(json, "$(") ||
         (detail::icontains(json, "\"alg\"") &&
          (json.find(';') != std::string_view::npos || json.find('|') != std::string_view::npos ||
           json.find('`') != std::string_view::npos)))) {
      verdict.dialect_mask |= kDialectJwt;
      verdict.addFlag(kProtoAstJwtHeaderAbuse, 0, static_cast<uint32_t>(json.size()));
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }
  }

  static void inspectGraphQlDocument(std::string_view doc, SyntaxVerdict& verdict, uint8_t& score,
                                     bool& confirmed) noexcept {
    bool has_type_intro = false;
    for (size_t tp = 0; tp + 7 <= doc.size(); ++tp) {
      if (doc[tp] == '_' && doc[tp + 1] == '_' && detail::istartsWith(doc.substr(tp), "__type")) {
        size_t q = tp + 6;
        while (q < doc.size() && detail::isAsciiSpace(doc[q])) ++q;
        if (q < doc.size() && doc[q] == '(') {
          has_type_intro = true;
          break;
        }
      }
    }
    if (detail::icontains(doc, "__schema") || has_type_intro) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlIntrospection, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 84);
      confirmed = true;
    }
    const uint32_t max_depth = measureBraceDepth(doc);
    if (max_depth >= 9) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlDeepNest, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }
    const uint32_t alias_count = countGraphQlAliases(doc);
    if (alias_count >= 7) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 88);
      confirmed = true;
    }
    const uint32_t dir_count = countGraphQlDirectives(doc);
    if (dir_count >= 8) {
      verdict.dialect_mask |= kDialectGraphQl;
      verdict.addFlag(kProtoAstGraphqlAliasBatch, 0, static_cast<uint32_t>(doc.size()));
      score = std::max<uint8_t>(score, 86);
      confirmed = true;
    }
  }

  /**
   * Stack-extracts the JSON string value of `"query": "..."` (unescaping `\"`, `\n`, `\t`, `\\`)
   * without heap allocation. Tracks `{`/`}` depth so quotes already unescaped by AutoCanonicalize
   * inside GraphQL arguments (`a1:login(u:"a")`) do not prematurely truncate the query string.
   */
  [[nodiscard]] static size_t extractJsonQueryString(std::string_view s,
                                                     std::array<char, 2048>& out) noexcept {
    size_t pos = 0;
    while ((pos = s.find("\"query\"", pos)) != std::string_view::npos) {
      size_t p = pos + 7;
      while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
      if (p < s.size() && s[p] == ':') {
        ++p;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == '"') {
          ++p;
          size_t out_len = 0;
          int brace_depth = 0;
          while (p < s.size() && out_len < out.size()) {
            if (s[p] == '\\' && p + 1 < s.size()) {
              const char esc = s[p + 1];
              if (esc == 'n' || esc == 'r' || esc == 't') {
                out[out_len++] = ' ';
              } else {
                out[out_len++] = esc;
              }
              p += 2;
              continue;
            }
            if (s[p] == '{') {
              ++brace_depth;
            } else if (s[p] == '}' && brace_depth > 0) {
              --brace_depth;
            } else if (s[p] == '"' && brace_depth == 0) {
              return out_len;
            }
            out[out_len++] = s[p++];
          }
          return out_len;
        }
      }
      pos += 7;
    }
    return 0;
  }

  [[nodiscard]] static uint32_t countJsonGraphQlBatch(std::string_view s) noexcept {
    // Only consider JSON arrays starting with `[` (after optional whitespace).
    size_t start = 0;
    while (start < s.size() && detail::isAsciiSpace(s[start])) ++start;
    if (start >= s.size() || s[start] != '[') {
      return 0;
    }
    uint32_t count = 0;
    size_t pos = start + 1;
    while ((pos = s.find("\"query\"", pos)) != std::string_view::npos) {
      size_t p = pos + 7;
      while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
      if (p < s.size() && s[p] == ':') {
        ++p;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == '"') {
          if (++count >= 10) {
            return count;
          }
        }
      }
      pos += 7;
    }
    return count;
  }

  [[nodiscard]] static uint32_t countGraphQlDirectives(std::string_view s) noexcept {
    uint32_t count = 0;
    bool in_str = false;
    for (size_t i = 0; i + 1 < s.size(); ++i) {
      if (s[i] == '\\' && in_str && i + 1 < s.size()) {
        ++i;
        continue;
      }
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str && s[i] == '@' && detail::isAsciiAlpha(s[i + 1])) {
        if (++count >= 8) {
          return count;
        }
      }
    }
    return count;
  }

  [[nodiscard]] static int base64UrlVal(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '-' || c == '+') return 62;
    if (c == '_' || c == '/') return 63;
    return -1;
  }

  [[nodiscard]] static size_t decodeBase64Url(std::string_view in,
                                              std::array<char, 260>& out) noexcept {
    uint32_t buf = 0;
    int bits = 0;
    size_t out_len = 0;
    for (char c : in) {
      if (c == '=') break;
      const int v = base64UrlVal(c);
      if (v < 0) return 0;
      buf = (buf << 6) | static_cast<uint32_t>(v);
      bits += 6;
      if (bits >= 8) {
        bits -= 8;
        if (out_len >= out.size()) return out_len;
        out[out_len++] = static_cast<char>((buf >> bits) & 0xFFu);
      }
    }
    return out_len;
  }

  [[nodiscard]] static bool looksLikeGraphQl(std::string_view s) noexcept {
    // Distinguish GraphQL (including shorthand `{ a1:login ... }` and `{a{b{c...}}}`) from
    // pure JSON objects (`{"query":{"a":{"b":...}}}`): GraphQL selection sets contain `{`
    // immediately followed (after optional whitespace) by an UNQUOTED identifier `[A-Za-z_]`.
    bool has_unquoted_selection = false;
    bool in_str = false;
    for (size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '\\' && in_str && i + 1 < s.size()) {
        ++i;
        continue;
      }
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str && s[i] == '{') {
        size_t p = i + 1;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && (detail::isAsciiAlpha(s[p]) || s[p] == '_')) {
          has_unquoted_selection = true;
          break;
        }
      }
    }
    return has_unquoted_selection;
  }

  [[nodiscard]] static uint32_t measureBraceDepth(std::string_view s) noexcept {
    uint32_t cur = 0;
    uint32_t max_d = 0;
    bool in_str = false;
    for (size_t i = 0; i < s.size(); ++i) {
      if (s[i] == '\\' && in_str && i + 1 < s.size()) {
        ++i;
        continue;
      }
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str) {
        if (s[i] == '{') {
          ++cur;
          if (cur > max_d) max_d = cur;
        } else if (s[i] == '}' && cur > 0) {
          --cur;
        }
      }
    }
    return max_d;
  }

  [[nodiscard]] static uint32_t countGraphQlAliases(std::string_view s) noexcept {
    // Count GraphQL field aliases `aliasName: fieldName(` or `aliasName: fieldName {`
    uint32_t count = 0;
    bool in_str = false;
    for (size_t i = 1; i + 2 < s.size(); ++i) {
      if (s[i] == '"') {
        in_str = !in_str;
        continue;
      }
      if (!in_str && s[i] == ':' && detail::isAsciiAlnum(s[i - 1])) {
        size_t p = i + 1;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && detail::isAsciiAlpha(s[p])) {
          // Ensure this isn't JSON `"key":` (already excluded by checking s[i-1] != '"')
          ++count;
        }
      }
    }
    return count;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
