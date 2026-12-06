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
 * Zero-heap-allocation POSIX Shell Command Injection & SSTI (Template Injection) AST Analyzer.
 *
 * - ShellCmd: Parses command chains (`;`, `|`, `&&`, `||`, `\n`), command substitution (`$(...)`,
 *   `` `...` ``), `$IFS` / `${IFS}` whitespace bypasses, `/dev/tcp/` reverse shells, and encoded
 *   pipe execution (`base64 -d | sh`, `curl ... | bash`) while rejecting normal prose/URLs with
 *   `;` or `&` or `|`.
 * - Template (SSTI): Parses Jinja2/Twig (`{{...}}`, `{%...%}`), SpEL/EL/OGNL (`${...}`, `#{...}`,
 *   `%{...}`), Freemarker (`<#...>`), ERB (`<%=...%>`) and distinguishes dangerous reflection /
 *   runtime execution AST chains (`__class__`, `__mro__`, `__subclasses__`, `Runtime.getRuntime`,
 *   `ProcessBuilder`) from benign template placeholders (`{{user.name}}`) and gray-zone probes
 *   (`{{7*7}}`).
 */
class CmdSstiSyntaxAnalyzer final {
public:
  [[nodiscard]] static SyntaxVerdict analyzeShell(std::string_view raw,
                                                  const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::ShellCmd;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    if (!hasShellTrigger(input)) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // 1. Reverse shell / /dev/tcp or /dev/udp redirection primitives
    if (detail::icontains(input, "/dev/tcp/") || detail::icontains(input, "/dev/udp/") ||
        detail::icontains(input, "bash -i") || detail::icontains(input, "sh -i >&") ||
        detail::icontains(input, "nc -e ") || detail::icontains(input, "ncat -e ") ||
        detail::icontains(input, "mkfifo /tmp/") || detail::icontains(input, "python -c ") ||
        detail::icontains(input, "python3 -c ") || detail::icontains(input, "perl -e ")) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstReverseShell, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 2. $IFS / ${IFS} whitespace evasion
    const bool has_ifs = detail::icontains(input, "$ifs") || detail::icontains(input, "${ifs}");
    if (has_ifs) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstIfsObfuscation, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
    }

    // 3. Command substitution $(...) or `...`
    const size_t n = input.size();
    uint16_t steps = 0;
    for (size_t i = 0; i < n; ++i) {
      if (++steps > cfg.max_tokens * 8u) {
        verdict.budget_exhausted = true;
        break;
      }

      if (input[i] == '$' && i + 1 < n && input[i + 1] == '(') {
        const size_t close = findMatchingParen(input, i + 2);
        if (close != std::string_view::npos && close > i + 2) {
          const std::string_view inner = input.substr(i + 2, close - i - 2);
          if (startsWithShellCommand(inner) || containsSensitiveShellTarget(inner)) {
            verdict.dialect_mask |= kDialectPosixShell;
            verdict.addFlag(kCmdAstSubshell, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(close - i + 1));
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
          }
        }
      } else if (input[i] == '`') {
        const size_t close = input.find('`', i + 1);
        if (close != std::string_view::npos && close > i + 1) {
          const std::string_view inner = input.substr(i + 1, close - i - 1);
          if (startsWithShellCommand(inner) || containsSensitiveShellTarget(inner)) {
            verdict.dialect_mask |= kDialectPosixShell;
            verdict.addFlag(kCmdAstSubshell, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(close - i + 1));
            score = std::max<uint8_t>(score, 90);
            confirmed = true;
          }
          i = close;
        }
      }

      // 4. Command separators: `;`, `|`, `||`, `&&`, single `&` (Windows cmd.exe / bg), `\n`
      bool is_sep = false;
      bool is_single_amp = false;
      size_t after = i + 1;
      if (input[i] == ';' || input[i] == '\n') {
        is_sep = true;
      } else if (input[i] == '|') {
        is_sep = true;
        if (i + 1 < n && input[i + 1] == '|') after = i + 2;
      } else if (input[i] == '&') {
        if (i + 1 < n && input[i + 1] == '&') {
          is_sep = true;
          after = i + 2;
        } else if (i + 1 < n && detail::isAsciiSpace(input[i + 1])) {
          // Single `&` followed by space (e.g. `& powershell -enc ...`, `& cat /etc/passwd`,
          // `& whoami`). Requires whitespace after `&` so URL query strings (`a=1&id=2`) never FP.
          is_sep = true;
          is_single_amp = true;
          after = i + 1;
        }
      }

      if (is_sep && after < n) {
        const std::string_view tail = trimLeadingShellSep(input.substr(after));
        bool was_obf = false;
        if (startsWithShellCommand(tail, &was_obf, is_single_amp)) {
          verdict.dialect_mask |= kDialectPosixShell;
          verdict.addFlag(kCmdAstChainedExec, static_cast<uint32_t>(i),
                          static_cast<uint32_t>(std::min<size_t>(tail.size() + 2, n - i)));
          if (was_obf && verdict.evasion_depth < 16) {
            ++verdict.evasion_depth;
          }
          uint8_t s = was_obf ? 90 : 84;
          if (has_ifs || containsSensitiveShellTarget(tail)) {
            if (containsSensitiveShellTarget(tail)) {
              verdict.addFlag(kCmdAstSensitiveTarget, static_cast<uint32_t>(i),
                              static_cast<uint32_t>(std::min<size_t>(tail.size() + 2, n - i)));
            }
            s = 94;
          }
          std::array<char, 64> tok_buf{};
          size_t tok_end = 0;
          bool tok_obf = false;
          const std::string_view first_tok =
              extractNormalizedToken(tail, tok_buf, tok_end, tok_obf);
          if (input[i] == '|' && isShellInterpreter(first_tok)) {
            verdict.addFlag(kCmdAstEncodedPipeExec, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(std::min<size_t>(tail.size() + 1, n - i)));
            s = 96;
          }
          score = std::max(score, s);
          confirmed = true;
        }
      }
    }

    // Standalone $IFS + command (e.g. `cat$IFS/etc/passwd` without leading separator)
    if (has_ifs && (startsWithShellCommand(input) || containsSensitiveShellTarget(input))) {
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    verdict.tokens_consumed = static_cast<uint16_t>(std::min<uint32_t>(steps, 65535u));
    verdict.confidence = score;
    if (confirmed && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

  [[nodiscard]] static SyntaxVerdict analyzeTemplate(std::string_view raw,
                                                     const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::Template;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    if (!hasTemplateTrigger(input)) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // Extract expressions inside template delimiters: {{...}}, {%...%}, ${...}, #{...}, %{...},
    // <%=...%>, <#...>
    struct Delim {
      std::string_view open;
      std::string_view close;
      uint32_t dialect;
      bool brace_nested;
    };
    static constexpr std::array<Delim, 7> kDelims = {{
        {"{{", "}}", kDialectJinja2, false},
        {"{%", "%}", kDialectJinja2, false},
        {"${", "}", kDialectSpelOgnl, true},
        {"#{", "}", kDialectSpelOgnl, true},
        {"%{", "}", kDialectSpelOgnl, true},
        {"<%=", "%>", kDialectSpelOgnl, false},
        {"<#", ">", kDialectSpelOgnl, false},
    }};

    uint16_t blocks = 0;
    for (const auto& d : kDelims) {
      size_t pos = 0;
      while ((pos = input.find(d.open, pos)) != std::string_view::npos) {
        if (++blocks > 32) {
          verdict.budget_exhausted = true;
          break;
        }
        const size_t body_start = pos + d.open.size();
        const size_t end = d.brace_nested ? findMatchingBrace(input, body_start)
                                          : input.find(d.close, body_start);
        if (end == std::string_view::npos) {
          break;
        }
        const std::string_view expr = input.substr(body_start, end - body_start);
        verdict.dialect_mask |= d.dialect;

        // 1. Python/Jinja2/Twig reflection & filter-exec chains:
        //    __class__, __mro__, __subclasses__, __globals__, __builtins__, __import__,
        //    Twig `|filter('system')`/`|map('exec')`/`_self.env`, Jinja2 `|attr('__cla'+'ss__')`.
        const bool is_twig_rce =
            ((detail::icontains(expr, "|filter(") || detail::icontains(expr, "|map(") ||
              detail::icontains(expr, "|reduce(") || detail::icontains(expr, "|sort(")) &&
             (detail::icontains(expr, "system") || detail::icontains(expr, "exec") ||
              detail::icontains(expr, "passthru") || detail::icontains(expr, "popen") ||
              detail::icontains(expr, "proc_open"))) ||
            detail::icontains(expr, "_self.env");
        const bool is_jinja_attr_obf =
            detail::icontains(expr, "|attr(") &&
            (detail::icontains(expr, "__") || detail::icontains(expr, "request") ||
             detail::icontains(expr, "lipsum") || detail::icontains(expr, "cycler") ||
             detail::icontains(expr, "namespace") || detail::icontains(expr, "joiner") ||
             expr.find('+') != std::string_view::npos);
        if (detail::icontains(expr, "__class__") || detail::icontains(expr, "__mro__") ||
            detail::icontains(expr, "__subclasses__") || detail::icontains(expr, "__globals__") ||
            detail::icontains(expr, "__builtins__") || detail::icontains(expr, "__import__") ||
            detail::icontains(expr, "__init__") || detail::icontains(expr, "os.popen") ||
            detail::icontains(expr, "subprocess") || detail::icontains(expr, "config.items") ||
            is_twig_rce || is_jinja_attr_obf) {
          verdict.addFlag(kSstiAstReflectionChain, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + d.close.size() - pos));
          if (is_twig_rce) {
            verdict.addFlag(kSstiAstCodeExec, static_cast<uint32_t>(pos),
                            static_cast<uint32_t>(end + d.close.size() - pos));
          }
          if (is_jinja_attr_obf && verdict.evasion_depth < 16) {
            ++verdict.evasion_depth;
          }
          score = std::max<uint8_t>(score, 96);
          confirmed = true;
        }

        // 2. Java SpEL / OGNL / EL / Freemarker / JNDI (including nested Log4Shell
        //    `${${lower:j}ndi:ldap://...}` and `${${::-j}${::-n}${::-d}${::-i}:...}`).
        const bool is_nested_jndi_obf =
            d.brace_nested && expr.find("${") != std::string_view::npos &&
            (detail::icontains(expr, "ldap:") || detail::icontains(expr, "rmi:") ||
             detail::icontains(expr, "dns:") || detail::icontains(expr, "ndi:") ||
             detail::icontains(expr, "lower:") || detail::icontains(expr, "upper:") ||
             detail::icontains(expr, "::-") || detail::icontains(expr, "jndi:"));
        if (detail::icontains(expr, "runtime.getruntime") ||
            detail::icontains(expr, "processbuilder") ||
            detail::icontains(expr, "t(java.lang.") ||
            detail::icontains(expr, "@java.lang.") ||
            detail::icontains(expr, "freemarker.template.utility.execute") ||
            detail::icontains(expr, "jndi:ldap") || detail::icontains(expr, "jndi:rmi") ||
            detail::icontains(expr, "jndi:dns") || detail::icontains(expr, "getclass().forname") ||
            detail::icontains(expr, "system.exec") || detail::icontains(expr, "popen(") ||
            detail::icontains(expr, "eval(") || detail::icontains(expr, "exec(") ||
            is_nested_jndi_obf) {
          verdict.addFlag(kSstiAstJavaRuntime, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + d.close.size() - pos));
          verdict.addFlag(kSstiAstCodeExec, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + d.close.size() - pos));
          if (is_nested_jndi_obf && verdict.evasion_depth < 16) {
            ++verdict.evasion_depth;
          }
          score = std::max<uint8_t>(score, 96);
          confirmed = true;
        }

        // 3. Arithmetic SSTI probe like {{7*7}}, {{7*'7'}}, ${7*7} -> SuspiciousExpr (gray zone!)
        //    whereas benign {{user.name}} or ${env} scores 0.
        if (!confirmed && isArithmeticProbe(expr)) {
          verdict.addFlag(kSstiAstArithmeticProbe, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + d.close.size() - pos));
          score = std::max<uint8_t>(score, 58);
        }

        pos = end + d.close.size();
      }
    }

    verdict.tokens_consumed = blocks;
    verdict.confidence = score;
    if (confirmed && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

private:
  [[nodiscard]] static bool hasShellTrigger(std::string_view s) noexcept {
    bool has_slash = false;
    bool has_dash = false;
    bool has_space = false;
    for (char c : s) {
      switch (c) {
      case ';':
      case '|':
      case '&':
      case '`':
      case '$':
      case '\n':
      case '>':
      case '<':
        return true;
      case '/':
        has_slash = true;
        break;
      case '-':
        has_dash = true;
        break;
      case ' ':
      case '\t':
        has_space = true;
        break;
      default:
        break;
      }
    }
    if (has_slash && detail::icontains(s, "/dev/tcp/")) {
      return true;
    }
    if (has_dash && has_space) {
      return detail::icontains(s, "bash -i") || detail::icontains(s, "nc -e ") ||
             detail::icontains(s, "python -c ") || detail::icontains(s, "python3 -c ");
    }
    return false;
  }

  [[nodiscard]] static size_t findMatchingBrace(std::string_view s, size_t start) noexcept {
    int depth = 1;
    for (size_t i = start; i < s.size(); ++i) {
      if (s[i] == '{') {
        if (++depth > 16) return std::string_view::npos;
      } else if (s[i] == '}') {
        if (--depth == 0) return i;
      }
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static bool hasTemplateTrigger(std::string_view s) noexcept {
    for (size_t i = 0; i + 1 < s.size(); ++i) {
      const char a = s[i];
      const char b = s[i + 1];
      if ((a == '{' && (b == '{' || b == '%')) ||
          ((a == '$' || a == '#' || a == '%') && b == '{') ||
          (a == '<' && (b == '%' || b == '#'))) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static size_t findMatchingParen(std::string_view s, size_t start) noexcept {
    int depth = 1;
    for (size_t i = start; i < s.size(); ++i) {
      if (s[i] == '(') ++depth;
      else if (s[i] == ')') {
        if (--depth == 0) return i;
      }
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static std::string_view trimLeadingShellSep(std::string_view s) noexcept {
    size_t i = 0;
    while (i < s.size() && (detail::isAsciiSpace(s[i]) || s[i] == '\'' || s[i] == '"')) {
      ++i;
    }
    return s.substr(i);
  }

  /**
   * Extract the first command token from `s`, stripping inline shell quote/backslash obfuscation
   * (e.g. `c'a't` -> `cat`, `w"h"oami` -> `whoami`, `/bin/c\at` -> `cat`) into a zero-alloc stack
   * buffer and returning the basename.
   */
  [[nodiscard]] static std::string_view extractNormalizedToken(std::string_view s,
                                                               std::array<char, 64>& buf,
                                                               size_t& out_end_in_s,
                                                               bool& out_was_obfuscated) noexcept {
    size_t start = 0;
    while (start < s.size() && detail::isAsciiSpace(s[start])) {
      ++start;
    }
    size_t end = start;
    size_t out_len = 0;
    out_was_obfuscated = false;
    while (end < s.size() && !detail::isAsciiSpace(s[end]) && s[end] != '$' && s[end] != ';' &&
           s[end] != '|' && s[end] != '&' && s[end] != '>' && s[end] != '<' && s[end] != ')' &&
           s[end] != '`') {
      const char c = s[end];
      if (c == '\'' || c == '"') {
        out_was_obfuscated = true;
        ++end;
        continue;
      }
      if (c == '\\' && end + 1 < s.size()) {
        out_was_obfuscated = true;
        ++end;
        if (out_len < buf.size()) {
          buf[out_len++] = s[end];
        }
        ++end;
        continue;
      }
      if (out_len < buf.size()) {
        buf[out_len++] = c;
      }
      ++end;
    }
    out_end_in_s = end;
    std::string_view tok(buf.data(), out_len);
    const size_t slash = tok.rfind('/');
    if (slash != std::string_view::npos && slash + 1 < tok.size()) {
      tok = tok.substr(slash + 1);
    }
    return tok;
  }

  [[nodiscard]] static bool isShellInterpreter(std::string_view cmd) noexcept {
    return detail::iequals(cmd, "sh") || detail::iequals(cmd, "bash") ||
           detail::iequals(cmd, "dash") || detail::iequals(cmd, "zsh") ||
           detail::iequals(cmd, "ksh") || detail::iequals(cmd, "ash") ||
           detail::iequals(cmd, "powershell") || detail::iequals(cmd, "pwsh") ||
           detail::iequals(cmd, "cmd") || detail::iequals(cmd, "cmd.exe");
  }

  [[nodiscard]] static bool startsWithShellCommand(std::string_view s,
                                                   bool* out_obfuscated = nullptr,
                                                   bool require_strict_single_amp = false) noexcept {
    std::array<char, 64> buf{};
    size_t after = 0;
    bool was_obf = false;
    const std::string_view cmd = extractNormalizedToken(s, buf, after, was_obf);
    if (out_obfuscated != nullptr) {
      *out_obfuscated = was_obf;
    }
    if (cmd.empty()) {
      return false;
    }
    const bool has_valid_delim =
        (after >= s.size()) || detail::isAsciiSpace(s[after]) || s[after] == '$' ||
        s[after] == ';' || s[after] == '|' || s[after] == '&' || s[after] == '>' ||
        s[after] == '<' || s[after] == ')' || s[after] == '`';
    if (!has_valid_delim) {
      return false;
    }
    if (isShellInterpreter(cmd)) {
      return true;
    }
    static constexpr std::array<std::string_view, 32> kCmds = {
        "id",       "whoami",  "uname",   "cat",     "head",     "tail",   "less",    "more",
        "ls",       "pwd",     "env",     "printenv","curl",     "wget",   "nc",      "ncat",
        "netcat",   "socat",   "python",  "python3", "perl",     "ruby",   "php",     "node",
        "awk",      "sed",     "base64",  "chmod",   "chown",    "rm",     "cp",      "mv",
    };
    for (std::string_view c : kCmds) {
      if (detail::iequals(cmd, c)) {
        if (after >= s.size()) {
          if (require_strict_single_amp) {
            return detail::iequals(cmd, "whoami") || detail::iequals(cmd, "uname") ||
                   detail::iequals(cmd, "printenv") || was_obf;
          }
          // Single-word recon commands like `id`, `whoami`, `uname`, `env`, `pwd`, `ls`
          return detail::iequals(cmd, "id") || detail::iequals(cmd, "whoami") ||
                 detail::iequals(cmd, "uname") || detail::iequals(cmd, "env") ||
                 detail::iequals(cmd, "pwd") || detail::iequals(cmd, "ls");
        }
        return true;
      }
    }
    // Check explicit system binary path `/bin/...`, `/usr/bin/...`
    const std::string_view trimmed = trimLeadingShellSep(s);
    return detail::istartsWith(trimmed, "/bin/") || detail::istartsWith(trimmed, "/usr/bin/") ||
           detail::istartsWith(trimmed, "/sbin/") || detail::istartsWith(trimmed, "/usr/sbin/");
  }

  [[nodiscard]] static bool containsSensitiveShellTarget(std::string_view s) noexcept {
    return detail::icontains(s, "/etc/passwd") || detail::icontains(s, "/etc/shadow") ||
           detail::icontains(s, "/proc/self/") || detail::icontains(s, "/.ssh/") ||
           detail::icontains(s, "id_rsa") || detail::icontains(s, "win.ini") ||
           detail::icontains(s, "system32");
  }

  [[nodiscard]] static bool isArithmeticProbe(std::string_view expr) noexcept {
    // Trim spaces
    size_t a = 0;
    size_t b = expr.size();
    while (a < b && detail::isAsciiSpace(expr[a])) ++a;
    while (b > a && detail::isAsciiSpace(expr[b - 1])) --b;
    const std::string_view e = expr.substr(a, b - a);
    if (e.size() < 3 || e.size() > 32) return false;
    bool has_digit = false;
    bool has_op = false;
    for (char c : e) {
      if (detail::isAsciiDigit(c)) has_digit = true;
      else if (c == '*' || c == '+' || c == '-' || c == '/') has_op = true;
      else if (c == ' ' || c == '\'' || c == '"' || c == '(' || c == ')') continue;
      else return false;
    }
    return has_digit && has_op;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
