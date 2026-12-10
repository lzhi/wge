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

    ShellTriggerFlags tf{};
    if (!scanShellTriggers(input, tf)) {
      return verdict;
    }

    uint8_t score = 0;
    bool confirmed = false;

    // 1. Reverse shell / /dev/tcp or /dev/udp / PowerShell download-exec primitives
    if ((tf.has_slash && (detail::icontains(input, "/dev/tcp/") ||
                          detail::icontains(input, "/dev/udp/") ||
                          detail::icontains(input, "mkfifo /tmp/"))) ||
        (tf.has_dash && tf.has_space &&
         (detail::icontains(input, "bash -i") || detail::icontains(input, "sh -i >&") ||
          detail::icontains(input, "nc -e ") || detail::icontains(input, "ncat -e ") ||
          detail::icontains(input, "python -c ") || detail::icontains(input, "python3 -c ") ||
          detail::icontains(input, "perl -e ")))) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstReverseShell, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 1b. Explicit PowerShell execution/download cmdlets (zero FP: hyphenated Verb-Noun PS names)
    //     or `powershell[.exe] <WinPath|-flag>` invocation
    if (tf.has_space &&
        ((tf.has_dash &&
          ((tf.has_v_k && (detail::icontains(input, "invoke-webrequest") ||
                           detail::icontains(input, "invoke-expression") ||
                           detail::icontains(input, "invoke-restmethod") ||
                           detail::icontains(input, "invoke-command") ||
                           detail::icontains(input, "invoke-wmimethod") ||
                           detail::icontains(input, "invoke-cimmethod"))) ||
           detail::icontains(input, "start-process ") ||
           detail::icontains(input, "-encodedcommand "))) ||
         ((tf.has_backslash || tf.has_dash) &&
          (detail::icontains(input, "powershell ") ||
           detail::icontains(input, "powershell.exe ")) &&
          (detail::icontains(input, ":\\") || detail::icontains(input, " -"))))) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    // 1c. Unix shell glob-obfuscated critical system paths (`/etc/pa[s]swd`, `/[?]tc/pa[?]swd`,
    //     `/bin/c?t`, `/etc/pass*`, `/???/??t /???/??sswd`) — zero alloc, zero FP.
    if (tf.has_slash && ((tf.has_bracket && tf.has_rbracket) || tf.has_qmark || tf.has_star) &&
        matchesShellGlobSystemPath(input)) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstSensitiveTarget, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    // 1d. POSIX brace expansion command execution (`{cat,/etc/passwd}`, `{/bin/cat,/etc/passwd}`,
    //     `{ls,-la}`, `{uname,-a}`) — zero alloc, zero FP on JSON/C.
    if (!confirmed && tf.has_lbrace && tf.has_rbrace && tf.has_comma &&
        matchesShellBraceExpansion(input)) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    // 1d-2. Bash Shellshock function-definition header injection (`() { :;}; ...`, `() { _; } >_`)
    if (!confirmed && tf.has_paren && tf.rparen_count > 0 && tf.has_lbrace && tf.has_rbrace &&
        matchesShellshockFuncDef(input)) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    }

    // 1e. Windows cmd.exe batch FOR loop & IF conditional command injection AST
    if (!confirmed && (tf.has_space || tf.has_slash) &&
        ((tf.has_pct && tf.has_paren && matchesWinBatchFor(input)) ||
         (tf.has_i_f && (tf.has_pct || tf.has_slash || tf.has_eq || tf.has_paren) &&
          matchesWinBatchIf(input)))) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }

    // 2. $IFS / ${IFS} whitespace evasion
    const bool has_ifs =
        tf.has_dollar && (detail::icontains(input, "$ifs") || detail::icontains(input, "${ifs}"));
    if (has_ifs) {
      verdict.dialect_mask |= kDialectPosixShell;
      verdict.addFlag(kCmdAstIfsObfuscation, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
    }

    // 3. Command substitution $(...) or `...` & 4. Separators (only reachable if tf.has_sep_or_sub)
    const size_t n = input.size();
    uint32_t rem_rparen = tf.rparen_count;
    size_t paren_scan_budget = std::max<size_t>(256, n * 2);
    const size_t step_budget =
        std::max<size_t>(n + 64, static_cast<size_t>(cfg.max_tokens) * 8u);
    size_t steps = 0;
    bool line_only_ws = true;
    bool sens_init = false;
    size_t last_sens_pos = std::string_view::npos;
    auto tailHasSensitiveTarget = [&](std::string_view tail_sv) noexcept -> bool {
      if (!sens_init) {
        sens_init = true;
        static constexpr std::array<std::string_view, 8> kSens = {
            "/etc/passwd", "/etc/shadow", "/etc/hosts", "/proc/self/",
            "/.ssh/",      "id_rsa",      "win.ini",    "system32",
        };
        for (std::string_view kw : kSens) {
          if (n < kw.size()) continue;
          for (size_t p = n - kw.size() + 1; p-- > 0;) {
            if (detail::istartsWith(input.substr(p, kw.size()), kw)) {
              if (last_sens_pos == std::string_view::npos || p > last_sens_pos) {
                last_sens_pos = p;
              }
              break;
            }
          }
        }
      }
      if (last_sens_pos == std::string_view::npos) return false;
      const size_t tail_off = static_cast<size_t>(tail_sv.data() - input.data());
      return last_sens_pos >= tail_off;
    };
    for (size_t i = 0; tf.has_sep_or_sub && i < n; ++i) {
      if (line_only_ws && input[i] == '#') {
        // POSIX shell comment line (`# ...` to end of line) is non-executable; skip to `\n`/`\r`.
        while (i < n && input[i] != '\n' && input[i] != '\r') {
          if (input[i] == ')' && rem_rparen > 0) --rem_rparen;
          ++i;
        }
        if (i >= n) break;
      }
      if (input[i] == '\n' || input[i] == '\r') {
        line_only_ws = true;
      } else if (input[i] != ' ' && input[i] != '\t') {
        line_only_ws = false;
      }
      if (input[i] == ')' && rem_rparen > 0) {
        --rem_rparen;
      }
      if (++steps > step_budget) {
        verdict.budget_exhausted = true;
        break;
      }

      if (input[i] == '$' && i + 1 < n && input[i + 1] == '(' && rem_rparen > 0 &&
          paren_scan_budget > 0) {
        const size_t close = findMatchingParenBounded(input, i + 2, rem_rparen, paren_scan_budget);
        if (close != std::string_view::npos && close > i + 2) {
          std::string_view inner = input.substr(i + 2, close - i - 2);
          // Unwrap nested backtick subshell inside `$(...)`, e.g. `$(`id`)` / `$(`dir`)`
          if (inner.size() >= 3 && inner.front() == '`' && inner.back() == '`') {
            inner = inner.substr(1, inner.size() - 2);
          }
          if (startsWithShellCommand(inner, nullptr, false, /*allow_subshell_cmds=*/true) ||
              containsSensitiveShellTarget(inner) ||
              ((detail::istartsWith(inner, "printf ") || detail::istartsWith(inner, "echo ")) &&
               (detail::icontains(inner, "|rev") || detail::icontains(inner, "| rev") ||
                detail::icontains(inner, "|base64") || detail::icontains(inner, "| base64") ||
                detail::icontains(inner, "|sh") || detail::icontains(inner, "| sh") ||
                detail::icontains(inner, "|bash") || detail::icontains(inner, "| bash")))) {
            verdict.dialect_mask |= kDialectPosixShell;
            verdict.addFlag(kCmdAstSubshell, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(close - i + 1));
            score = std::max<uint8_t>(score, 92);
            confirmed = true;
          }
        }
      } else if (input[i] == '`') {
        // Skip Markdown triple-backtick fenced code blocks (```` ```lang\n...\n``` ````) and
        // RST/Markdown double-backtick inline code spans (```` ``code`` ````) so documentation
        // like ```` ``run`` id, such as ``plugin_cache`` ```` is never mis-parsed as a POSIX
        // single-backtick subshell (in POSIX shell, adjacent `` is an empty substitution!).
        if (i + 2 < n && input[i + 1] == '`' && input[i + 2] == '`') {
          const size_t fence_close = input.find("```", i + 3);
          if (fence_close != std::string_view::npos) {
            i = fence_close + 2;
          } else {
            i += 2;
          }
          continue;
        }
        if (i + 1 < n && input[i + 1] == '`') {
          const size_t dbl_close = input.find("``", i + 2);
          if (dbl_close != std::string_view::npos) {
            i = dbl_close + 1;
          } else {
            i += 1;
          }
          continue;
        }
        const size_t close = input.find('`', i + 1);
        if (close != std::string_view::npos && close > i + 1) {
          const std::string_view inner = input.substr(i + 1, close - i - 1);
          if (startsWithShellCommand(inner, nullptr, false, /*allow_subshell_cmds=*/true) ||
              containsSensitiveShellTarget(inner)) {
            verdict.dialect_mask |= kDialectPosixShell;
            verdict.addFlag(kCmdAstSubshell, static_cast<uint32_t>(i),
                            static_cast<uint32_t>(close - i + 1));
            score = std::max<uint8_t>(score, 90);
            confirmed = true;
          }
          i = close;
        }
      }

      // 3b. Obfuscated Bash ANSI-C here-string (`$0<<<$'\\...'`), Perl `@{[system ...]}`,
      //     Ruby `Kernel.exec(...)`/`Kernel.system(...)`, Python `__import__('os'|'subprocess')`
      //     and `eval(compile(...))` code execution primitives.
      if (!confirmed && i == 0 &&
          (input.find("<<<$'") != std::string_view::npos ||
           input.find("<<<$\\'") != std::string_view::npos ||
           (input.find("@{[") != std::string_view::npos &&
            (detail::icontains(input, "system") || detail::icontains(input, "exec") ||
             input.find('`') != std::string_view::npos)) ||
           detail::icontains(input, "kernel.exec(") ||
           detail::icontains(input, "kernel.system(") ||
           (detail::icontains(input, "__import__(") &&
            (detail::icontains(input, "'os'") || detail::icontains(input, "\"os\"") ||
             detail::icontains(input, "subprocess"))) ||
           (detail::icontains(input, "eval(compile(") &&
            (detail::icontains(input, "popen") || detail::icontains(input, "system") ||
             detail::icontains(input, "import os"))))) {
        verdict.dialect_mask |= kDialectPosixShell;
        verdict.addFlag(kCmdAstSubshell, 0, static_cast<uint32_t>(n));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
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
          const bool tail_sens = tailHasSensitiveTarget(tail);
          if (has_ifs || tail_sens) {
            if (tail_sens) {
              verdict.addFlag(kCmdAstSensitiveTarget, static_cast<uint32_t>(i),
                              static_cast<uint32_t>(std::min<size_t>(tail.size() + 2, n - i)));
            }
            s = 94;
          }
          if (input[i] == '|') {
            std::array<char, 64> tok_buf{};
            size_t tok_end = 0;
            bool tok_obf = false;
            const std::string_view first_tok =
                extractNormalizedToken(tail, tok_buf, tok_end, tok_obf);
            if (isShellInterpreter(first_tok)) {
              verdict.addFlag(kCmdAstEncodedPipeExec, static_cast<uint32_t>(i),
                              static_cast<uint32_t>(std::min<size_t>(tail.size() + 1, n - i)));
              s = 96;
            }
          }
          score = std::max(score, s);
          confirmed = true;
        }
      }
    }

    // 5. Standalone / parameter-value shell execution without `;`/`|` prefix:
    //    - `$IFS` + command (`cat$IFS/etc/passwd`, `id$IFS`)
    //    - Inline quote/backslash/empty-var obfuscated command (`c'a't /etc/passwd`, `w$@hoami`)
    //    - Explicit `/bin/...` or `/usr/bin/...` path execution (`foo=/bin/cat /etc/passwd`)
    //    - Redirection-attached command (`cat</etc/passwd`, `head</etc/shadow`)
    //    - Single-line high-signal standalone OS command (`nohup <cmd>`, `strace <cmd>`, `perl -e`,
    //      `ipconfig /all`, `net user`, `reg query`, `wmic process`, `schtasks /`, `eval('whoami')`)
    if (!confirmed) {
      std::string_view val = input;
      const size_t eq = val.find('=');
      if (eq != std::string_view::npos && eq > 0 && eq <= 32) {
        bool clean_key = true;
        for (size_t k = 0; k < eq; ++k) {
          if (!detail::isAsciiAlnum(val[k]) && val[k] != '_' && val[k] != '-' && val[k] != '.') {
            clean_key = false;
            break;
          }
        }
        if (clean_key) {
          val = val.substr(eq + 1);
        }
      }
      const std::string_view trimmed_val = trimLeadingShellSep(val);
      bool was_obf = false;
      const bool starts_cmd =
          startsWithShellCommand(trimmed_val, &was_obf, false, /*allow_subshell_cmds=*/has_ifs);
      if (has_ifs && (starts_cmd || containsSensitiveShellTarget(trimmed_val))) {
        verdict.dialect_mask |= kDialectPosixShell;
        score = std::max<uint8_t>(score, 92);
        confirmed = true;
      } else if (starts_cmd && was_obf &&
                 (trimmed_val.find(' ') != std::string_view::npos ||
                  trimmed_val.find('/') != std::string_view::npos ||
                  trimmed_val.find('<') != std::string_view::npos || trimmed_val.size() <= 24)) {
        verdict.dialect_mask |= kDialectPosixShell;
        verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      } else if (starts_cmd &&
                 (detail::istartsWith(trimmed_val, "/bin/") ||
                  detail::istartsWith(trimmed_val, "/usr/bin/") ||
                  detail::istartsWith(trimmed_val, "/sbin/") ||
                  detail::istartsWith(trimmed_val, "/usr/sbin/"))) {
        verdict.dialect_mask |= kDialectPosixShell;
        verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
      } else if (starts_cmd &&
                 (trimmed_val.find('<') != std::string_view::npos ||
                  trimmed_val.find('>') != std::string_view::npos) &&
                 containsSensitiveShellTarget(trimmed_val)) {
        verdict.dialect_mask |= kDialectPosixShell;
        verdict.addFlag(kCmdAstSensitiveTarget, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      } else if (matchesStandaloneSingleLineCmd(trimmed_val) ||
                 (tf.has_paren && tf.rparen_count > 0 && tf.has_quote &&
                  matchesQuotedEvalShellCmd(trimmed_val))) {
        verdict.dialect_mask |= kDialectPosixShell;
        verdict.addFlag(kCmdAstChainedExec, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 86);
        confirmed = true;
      }
    }

    verdict.tokens_consumed = static_cast<uint16_t>(std::min<size_t>(steps, 65535u));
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

    // 0. Unbraced Struts OGNL context/memberAccess execution (`#_memberAccess`, `#context[`,
    //    `@ognl.OgnlContext@`) & unclosed / HTML-entity Log4Shell JNDI (`${jndi:...`,
    //    `&dollar;&lbrace;jndi:...`)
    if (input.find('#') != std::string_view::npos &&
        (detail::icontains(input, "#_memberaccess") || detail::icontains(input, "#context[") ||
         detail::icontains(input, "#context.") || detail::icontains(input, "@ognl.ognlcontext@"))) {
      verdict.dialect_mask |= kDialectSpelOgnl;
      verdict.addFlag(kSstiAstJavaRuntime, 0, static_cast<uint32_t>(input.size()));
      verdict.addFlag(kSstiAstCodeExec, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
    }
    if ((detail::icontains(input, "${jndi:") || detail::icontains(input, "${ctx:") ||
         ((detail::icontains(input, "&dollar;") || input.find('$') != std::string_view::npos) &&
          (detail::icontains(input, "&lbrace;") || detail::icontains(input, "&lcub;") ||
           input.find('{') != std::string_view::npos) &&
          (detail::icontains(input, "jndi") || detail::icontains(input, "lower:") ||
           detail::icontains(input, "::-"))))) {
      verdict.dialect_mask |= kDialectSpelOgnl;
      verdict.addFlag(kSstiAstJavaRuntime, 0, static_cast<uint32_t>(input.size()));
      verdict.addFlag(kSstiAstCodeExec, 0, static_cast<uint32_t>(input.size()));
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
    }

    // 0b. Multi-engine unbraced / engine-specific directives:
    //     - Apache Velocity `#set($...` and `$<ident>.in("org.apache.velocity...` / `$class.inspect(` / `$context.TOOLS_VERSION`
    //     - Smarty `{php}...{/php}` and `{$smarty....}`
    //     - Twig filter probes `_context|...` / `_self|...`
    //     - Razor `@(1+2)` arithmetic probe (gray zone 58)
    if (input.find('{') != std::string_view::npos) {
      if (detail::icontains(input, "{php}") && detail::icontains(input, "{/php}")) {
        verdict.dialect_mask |= kDialectJinja2;
        verdict.addFlag(kSstiAstCodeExec, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      } else if (detail::icontains(input, "{$smarty.")) {
        verdict.dialect_mask |= kDialectJinja2;
        verdict.addFlag(kSstiAstReflectionChain, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 84);
        confirmed = true;
      }
    }
    if (input.find('$') != std::string_view::npos) {
      if (detail::icontains(input, "org.apache.velocity.") ||
          detail::icontains(input, "$class.inspect(") ||
          detail::icontains(input, "$class.type") ||
          detail::icontains(input, "$inetaddress.") ||
          detail::icontains(input, ".getlocalhost(") ||
          detail::icontains(input, ".getclassloader(") ||
          detail::icontains(input, ".listfiles()") ||
          (detail::icontains(input, "#set(") &&
           (detail::icontains(input, ".forname") || detail::icontains(input, ".getruntime") ||
            detail::icontains(input, ".exec(") || detail::icontains(input, ".class")))) {
        verdict.dialect_mask |= kDialectSpelOgnl;
        verdict.addFlag(kSstiAstJavaRuntime, 0, static_cast<uint32_t>(input.size()));
        verdict.addFlag(kSstiAstCodeExec, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      } else if (detail::icontains(input, "$context.tools_version") ||
                 (detail::icontains(input, "#set(") && input.find('=') != std::string_view::npos)) {
        verdict.dialect_mask |= kDialectSpelOgnl;
        verdict.addFlag(kSstiAstArithmeticProbe, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 58);
      }
    }
    if (!confirmed && input.find('|') != std::string_view::npos &&
        (detail::icontains(input, "_context|") || detail::icontains(input, "_self|"))) {
      verdict.dialect_mask |= kDialectJinja2;
      verdict.addFlag(kSstiAstArithmeticProbe, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 58);
    }
    if (!confirmed && input.find("@(") != std::string_view::npos) {
      const size_t atp = input.find("@(");
      const size_t rcp = input.find(')', atp + 2);
      if (rcp != std::string_view::npos && (atp == 0 || !detail::isAsciiAlnum(input[atp - 1])) &&
          isArithmeticProbe(input.substr(atp + 2, rcp - (atp + 2)))) {
        verdict.dialect_mask |= kDialectSpelOgnl;
        verdict.addFlag(kSstiAstArithmeticProbe, static_cast<uint32_t>(atp),
                        static_cast<uint32_t>(rcp + 1 - atp));
        score = std::max<uint8_t>(score, 58);
      }
    }

    // Extract expressions inside template delimiters: {{...}}, {%...%}, ${...}, #{...}, %{...},
    // *{...}, !{...} (Pug/Jade), <%=...%>, <%-...%>, <%...%>, <#...>, [#...]
    struct Delim {
      std::string_view open;
      std::string_view close;
      uint32_t dialect;
      bool brace_nested;
    };
    static constexpr std::array<Delim, 12> kDelims = {{
        {"{{", "}}", kDialectJinja2, false},
        {"{%", "%}", kDialectJinja2, false},
        {"${", "}", kDialectSpelOgnl, true},
        {"#{", "}", kDialectSpelOgnl, true},
        {"%{", "}", kDialectSpelOgnl, true},
        {"*{", "}", kDialectSpelOgnl, true},
        {"!{", "}", kDialectJinja2, true},
        {"<%=", "%>", kDialectSpelOgnl, false},
        {"<%-", "%>", kDialectSpelOgnl, false},
        {"<%", "%>", kDialectSpelOgnl, false},
        {"<#", ">", kDialectSpelOgnl, false},
        {"[#", "]", kDialectSpelOgnl, false},
    }};

    uint16_t blocks = 0;
    for (const auto& d : kDelims) {
      size_t pos = 0;
      while ((pos = input.find(d.open, pos)) != std::string_view::npos) {
        if (d.open == "<%" && pos + 2 < input.size() &&
            (input[pos + 2] == '=' || input[pos + 2] == '-')) {
          pos += 3;
          continue;
        }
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
        std::string_view expr = input.substr(body_start, end - body_start);
        size_t close_len = d.close.size();
        // Unwrap Mustache/Handlebars triple-brace `{{{...}}}` and DoT.js `{{=...}}`
        if (d.open == "{{") {
          if (!expr.empty() && expr.front() == '{' && end + 2 < input.size() &&
              input[end + 2] == '}') {
            expr.remove_prefix(1);
            close_len = 3;
          } else if (!expr.empty() && expr.front() == '=') {
            expr.remove_prefix(1);
          }
        }
        verdict.dialect_mask |= d.dialect;

        // 1. Python/Jinja2/Twig/AngularJS reflection & filter-exec chains:
        //    __class__, __mro__, __subclasses__, __globals__, __builtins__, __import__,
        //    constructor.constructor, Twig `|filter('system')`/`|map('exec')`/`_self.env`/`app.request.`,
        //    Jinja2 `|attr('__cla'+'ss__')`, statement tags `{% import os %}`/`{% debug %}`.
        const bool is_twig_rce =
            ((detail::icontains(expr, "|filter(") || detail::icontains(expr, "|map(") ||
              detail::icontains(expr, "|reduce(") || detail::icontains(expr, "|sort(")) &&
             (detail::icontains(expr, "system") || detail::icontains(expr, "exec") ||
              detail::icontains(expr, "passthru") || detail::icontains(expr, "popen") ||
              detail::icontains(expr, "proc_open"))) ||
            detail::icontains(expr, "_self.env") ||
            (detail::icontains(expr, "app.request.") &&
             (detail::icontains(expr, "filter(") || detail::icontains(expr, "system") ||
              detail::icontains(expr, "exec") || detail::icontains(expr, "server") ||
              detail::icontains(expr, "files")));
        const bool is_jinja_attr_obf =
            detail::icontains(expr, "|attr(") &&
            (detail::icontains(expr, "__") || detail::icontains(expr, "request") ||
              detail::icontains(expr, "lipsum") || detail::icontains(expr, "cycler") ||
              detail::icontains(expr, "namespace") || detail::icontains(expr, "joiner") ||
              expr.find('+') != std::string_view::npos);
        const bool is_stmt_tag_breakout =
            d.open == "{%" &&
            (detail::icontains(expr, "import ") || detail::icontains(expr, "include ") ||
             detail::icontains(expr, " debug") || detail::icontains(expr, " in config"));
        if (detail::icontains(expr, "__class__") || detail::icontains(expr, "__mro__") ||
            detail::icontains(expr, "__subclasses__") || detail::icontains(expr, "__globals__") ||
            detail::icontains(expr, "__builtins__") || detail::icontains(expr, "__import__") ||
            detail::icontains(expr, "__init__") || detail::icontains(expr, "os.popen") ||
            detail::icontains(expr, "subprocess") || detail::icontains(expr, "config.items") ||
            detail::icontains(expr, "config.iteritems") ||
            detail::icontains(expr, ".class.base.") || detail::icontains(expr, ".class.mro") ||
            detail::icontains(expr, ".subclasses(") || detail::icontains(expr, "app.request.server") ||
            detail::icontains(expr, "dump(app)") || detail::icontains(expr, "request.application") ||
            detail::icontains(expr, "request.environ") || detail::icontains(expr, "settings.secret_key") ||
            detail::icontains(expr, "constructor.constructor") ||
            is_twig_rce || is_jinja_attr_obf || is_stmt_tag_breakout) {
          verdict.addFlag(kSstiAstReflectionChain, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + close_len - pos));
          if (is_twig_rce || detail::icontains(expr, "constructor.constructor")) {
            verdict.addFlag(kSstiAstCodeExec, static_cast<uint32_t>(pos),
                            static_cast<uint32_t>(end + close_len - pos));
          }
          if (is_jinja_attr_obf && verdict.evasion_depth < 16) {
            ++verdict.evasion_depth;
          }
          score = std::max<uint8_t>(score, 96);
          confirmed = true;
        }

        // 2. Java SpEL / OGNL / EL / Freemarker / Thymeleaf / Mako / JNDI / PHP / Ruby ERB / EJS
        const bool is_nested_jndi_obf =
            d.brace_nested &&
            ((expr.find("${") != std::string_view::npos &&
              (detail::icontains(expr, "ldap") || detail::icontains(expr, "rmi:") ||
               detail::icontains(expr, "dns:") || detail::icontains(expr, "iiop:") ||
               detail::icontains(expr, "corba:") || detail::icontains(expr, "ndi:") ||
               detail::icontains(expr, "lower:") || detail::icontains(expr, "upper:") ||
               detail::icontains(expr, "::-") || detail::icontains(expr, "jndi:") ||
               detail::icontains(expr, "env:") || detail::icontains(expr, "sys:"))) ||
             detail::istartsWith(expr, "lower:") || detail::istartsWith(expr, "upper:") ||
             detail::istartsWith(expr, "::-") || detail::istartsWith(expr, "jndi:") ||
             (detail::istartsWith(expr, "env:") && expr.find(":-") != std::string_view::npos));
        const bool is_ognl_ctx =
            d.brace_nested &&
            (detail::icontains(expr, "#context") || detail::icontains(expr, "#_memberaccess") ||
             detail::icontains(expr, "#request") || detail::icontains(expr, "#response") ||
             detail::icontains(expr, "#servletcontext") ||
             detail::icontains(expr, "#httpservletrequest") ||
             detail::icontains(expr, "#ctx.") ||
             detail::icontains(expr, "ognlcontext"));
        const bool is_php_complex_exec =
            d.open == "${" &&
            (detail::icontains(expr, "@print(") || detail::icontains(expr, "system(") ||
             detail::icontains(expr, "passthru(") || detail::icontains(expr, "shell_exec("));
        const bool is_erb_ejs_mako_exec =
            (d.open == "<%=" || d.open == "<%-" || d.open == "<%" || d.open == "!{") &&
            (detail::icontains(expr, "file.open") || detail::icontains(expr, "file.read") ||
             detail::icontains(expr, "io.popen") || detail::icontains(expr, "io.read") ||
             detail::icontains(expr, "open3.") || detail::icontains(expr, "dir.") ||
             detail::icontains(expr, "%x{") || detail::icontains(expr, "%x(") ||
             detail::icontains(expr, "%x[") ||
             detail::icontains(expr, "kernel.") || detail::icontains(expr, "system(") ||
             detail::icontains(expr, "import os") || detail::icontains(expr, "import subprocess") ||
             detail::icontains(expr, "os.popen") || detail::icontains(expr, "os.system") ||
             detail::icontains(expr, "open('|") || expr.find('`') != std::string_view::npos ||
             detail::icontains(expr, "global.process") || detail::icontains(expr, "mainmodule") ||
             detail::icontains(expr, "child_process") || detail::icontains(expr, "require(") ||
             detail::icontains(expr, "fs.readfile") ||
             ((d.open == "<%=" || d.open == "<%-") &&
              (detail::icontains(expr, "process") || detail::icontains(expr, "global"))));
        const bool is_freemarker_new =
            (detail::icontains(expr, "?new()") &&
             (detail::icontains(expr, "execute") || detail::icontains(expr, "objectconstructor") ||
              detail::icontains(expr, "jythonruntime"))) ||
            ((d.open == "<#" || d.open == "[#") && detail::istartsWith(expr, "assign") &&
             (detail::icontains(expr, "default_wrapper") || detail::icontains(expr, "getfield(") ||
              detail::icontains(expr, "newinstance") || detail::icontains(expr, "execute") ||
              detail::icontains(expr, "command=") || detail::icontains(expr, "cmd="))) ||
            detail::icontains(expr, ".newinstance(");
        const bool is_thymeleaf_inline_ctx =
            d.open == "${" && pos >= 2 && end + 2 < input.size() &&
            ((input[pos - 2] == '[' && (input[pos - 1] == '[' || input[pos - 1] == '(')) &&
             ((input[end + 1] == ']' || input[end + 1] == ')') && input[end + 2] == ']')) &&
            (detail::iequals(expr, "session") || detail::iequals(expr, "application") ||
             detail::iequals(expr, "request") || detail::iequals(expr, "response") ||
             detail::icontains(expr, "servletcontext") || detail::icontains(expr, "environment"));
        if (detail::icontains(expr, "runtime.getruntime") ||
            detail::icontains(expr, "processbuilder") ||
            detail::icontains(expr, "t(java.lang.") ||
            detail::icontains(expr, "t(org.springframework.") ||
            detail::icontains(expr, "@java.lang.") ||
            detail::icontains(expr, "freemarker.template.utility.") ||
            detail::icontains(expr, "jndi:ldap") || detail::icontains(expr, "jndi:rmi") ||
            detail::icontains(expr, "jndi:dns") || detail::icontains(expr, "jndi:iiop") ||
            detail::icontains(expr, "getclass().forname") ||
            detail::icontains(expr, ".getclass()") ||
            detail::icontains(expr, ".getclassloader(") ||
            detail::icontains(expr, "system.exec") || detail::icontains(expr, "popen(") ||
            detail::icontains(expr, "eval(") || detail::icontains(expr, "exec(") ||
            is_nested_jndi_obf || is_ognl_ctx || is_php_complex_exec || is_erb_ejs_mako_exec ||
            is_freemarker_new || is_thymeleaf_inline_ctx) {
          verdict.addFlag(kSstiAstJavaRuntime, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + close_len - pos));
          verdict.addFlag(kSstiAstCodeExec, static_cast<uint32_t>(pos),
                          static_cast<uint32_t>(end + close_len - pos));
          if (is_nested_jndi_obf && verdict.evasion_depth < 16) {
            ++verdict.evasion_depth;
          }
          score = std::max<uint8_t>(score, 96);
          confirmed = true;
        }

        // 3. Arithmetic / template-engine probe like {{7*7}}, {{7*'7'}}, ${7*7}, {{'a'.toUpperCase()}},
        //    {% comment %} -> SuspiciousExpr (gray zone 58!) whereas benign {{user.name}} or ${env} scores 0.
        if (!confirmed) {
          const bool is_tpl_probe =
              isArithmeticProbe(expr) ||
              (d.open == "{%" && detail::icontains(expr, "comment")) ||
              (d.open == "{{" &&
               (detail::icontains(expr, ".touppercase()") ||
                detail::icontains(expr, ".tolowercase()") ||
                detail::icontains(expr, ".concat("))) ||
              (d.open == "${" && expr.find('|') != std::string_view::npos &&
               isArithmeticProbe(expr.substr(expr.find('|') + 1)));
          if (is_tpl_probe) {
            verdict.addFlag(kSstiAstArithmeticProbe, static_cast<uint32_t>(pos),
                            static_cast<uint32_t>(end + close_len - pos));
            score = std::max<uint8_t>(score, 58);
          }
        }

        pos = end + close_len;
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
  struct ShellTriggerFlags {
    bool has_sep_or_sub{false};
    bool has_slash{false};
    bool has_backslash{false};
    bool has_dash{false};
    bool has_space{false};
    bool has_bracket{false};
    bool has_rbracket{false};
    bool has_qmark{false};
    bool has_star{false};
    bool has_lbrace{false};
    bool has_rbrace{false};
    bool has_comma{false};
    bool has_quote{false};
    bool has_pct{false};
    bool has_paren{false};
    bool has_dollar{false};
    bool has_eq{false};
    bool has_v_k{false};
    bool has_i_f{false};
    uint32_t rparen_count{0};
  };

  [[nodiscard]] static bool scanShellTriggers(std::string_view s,
                                              ShellTriggerFlags& tf) noexcept {
    bool has_v = false, has_k = false, has_i = false, has_f = false;
    for (char c : s) {
      switch (c) {
      case ';':
      case '|':
      case '&':
      case '`':
      case '\n':
      case '>':
      case '<':
        tf.has_sep_or_sub = true;
        break;
      case '$':
        tf.has_sep_or_sub = true;
        tf.has_dollar = true;
        break;
      case '/':
        tf.has_slash = true;
        break;
      case '\\':
        tf.has_backslash = true;
        break;
      case '\'':
      case '"':
        tf.has_quote = true;
        break;
      case '-':
        tf.has_dash = true;
        break;
      case ' ':
      case '\t':
        tf.has_space = true;
        break;
      case '[':
        tf.has_bracket = true;
        break;
      case ']':
        tf.has_rbracket = true;
        break;
      case '?':
        tf.has_qmark = true;
        break;
      case '*':
        tf.has_star = true;
        break;
      case '{':
        tf.has_lbrace = true;
        break;
      case '}':
        tf.has_rbrace = true;
        break;
      case ',':
        tf.has_comma = true;
        break;
      case '%':
        tf.has_pct = true;
        break;
      case '(':
        tf.has_paren = true;
        break;
      case ')':
        ++tf.rparen_count;
        break;
      case '=':
        tf.has_eq = true;
        break;
      case 'v':
      case 'V':
        has_v = true;
        break;
      case 'k':
      case 'K':
        has_k = true;
        break;
      case 'i':
      case 'I':
        has_i = true;
        break;
      case 'f':
      case 'F':
        has_f = true;
        break;
      default:
        break;
      }
    }
    tf.has_v_k = has_v && has_k;
    tf.has_i_f = has_i && has_f;
    if (tf.has_sep_or_sub) {
      return true;
    }
    if (tf.has_slash &&
        ((tf.has_bracket && tf.has_rbracket) || tf.has_qmark || tf.has_star ||
         tf.has_quote || tf.has_backslash || tf.has_eq || tf.has_space)) {
      return true;
    }
    if (tf.has_lbrace && tf.has_rbrace && tf.has_comma) {
      return true;
    }
    if (tf.has_paren && tf.rparen_count > 0 && tf.has_lbrace && tf.has_rbrace) {
      return true;
    }
    if ((tf.has_quote || tf.has_backslash) && (tf.has_space || tf.has_eq || s.size() <= 24)) {
      return true;
    }
    if ((tf.has_space || tf.has_slash) &&
        ((tf.has_pct && tf.has_paren) ||
         (tf.has_i_f && (tf.has_slash || tf.has_pct || tf.has_eq || tf.has_paren)))) {
      if (detail::icontains(s, "for ") || detail::icontains(s, "if ") ||
          detail::icontains(s, "if/i")) {
        return true;
      }
    }
    if (tf.has_space || tf.has_eq) {
      return true;
    }
    return false;
  }

  /**
   * Matches shell glob pattern (with `[c]`, `[?]`, `[!c]`, `[a-z]`, `?`, `*` wildcards) against a
   * concrete lowercase target string like `etc/passwd` or `bin/bash`. Requires at least 3 literal
   * characters so pure wildcards or URL query `?` never false-positive. Zero heap allocation.
   */
  [[nodiscard]] static bool matchGlobSegment(std::string_view pat,
                                             std::string_view target) noexcept {
    size_t pi = 0;
    size_t ti = 0;
    bool used_glob = false;
    uint8_t literal_matches = 0;
    while (pi < pat.size() && ti < target.size()) {
      if (pat[pi] == '[') {
        const size_t rb = pat.find(']', pi + 1);
        if (rb == std::string_view::npos || rb == pi + 1 || (rb - pi) > 8) {
          return false;
        }
        used_glob = true;
        const std::string_view cls = pat.substr(pi + 1, rb - pi - 1);
        const char tc = target[ti];
        bool ok = false;
        if (cls.size() == 1) {
          ok = (cls[0] == '?' || detail::toLowerAscii(cls[0]) == tc);
        } else if (cls[0] == '!' || cls[0] == '^') {
          ok = true;
          for (size_t k = 1; k < cls.size(); ++k) {
            if (detail::toLowerAscii(cls[k]) == tc) {
              ok = false;
              break;
            }
          }
        } else if (cls.size() == 3 && cls[1] == '-') {
          const char lo = detail::toLowerAscii(cls[0]);
          const char hi = detail::toLowerAscii(cls[2]);
          ok = (tc >= lo && tc <= hi);
        } else {
          for (char c : cls) {
            if (detail::toLowerAscii(c) == tc) {
              ok = true;
              break;
            }
          }
        }
        if (!ok) return false;
        pi = rb + 1;
        ++ti;
      } else if (pat[pi] == '?') {
        if (target[ti] == '/') return false;
        used_glob = true;
        ++pi;
        ++ti;
      } else if (pat[pi] == '*') {
        used_glob = true;
        ++pi;
        // Consume up to end of current path segment in `target` (never crossing `/`)
        if (pi < pat.size() && pat[pi] == '/') {
          while (ti < target.size() && target[ti] != '/') ++ti;
        } else {
          // Match remaining suffix of current segment if empty or terminal
          while (ti < target.size() && target[ti] != '/') {
            if (pi < pat.size() && detail::toLowerAscii(pat[pi]) == target[ti]) break;
            ++ti;
          }
        }
      } else {
        if (detail::toLowerAscii(pat[pi]) != target[ti]) {
          return false;
        }
        if (target[ti] != '/') ++literal_matches;
        ++pi;
        ++ti;
      }
    }
    return used_glob && literal_matches >= 3 && ti == target.size() &&
           (pi == pat.size() || detail::isAsciiSpace(pat[pi]) || pat[pi] == ';' || pat[pi] == '|' ||
            pat[pi] == '&' || pat[pi] == '"' || pat[pi] == '\'' || pat[pi] == ')' ||
            pat[pi] == '`');
  }

  [[nodiscard]] static bool matchesShellGlobSystemPath(std::string_view input) noexcept {
    static constexpr std::array<std::string_view, 18> kTargets = {
        "etc/passwd",   "etc/shadow",    "etc/hosts",     "etc/issue",
        "bin/sh",       "bin/bash",      "bin/cat",       "bin/nc",
        "bin/id",       "bin/ls",        "usr/bin/uname", "usr/bin/id",
        "usr/bin/whoami","usr/bin/curl", "usr/bin/wget",  "usr/bin/python",
        "usr/bin/perl", "usr/bin/env",
    };
    size_t pos = 0;
    while ((pos = input.find('/', pos)) != std::string_view::npos) {
      // Avoid matching `http://...` URL query strings (`http://host/bin/sh?a=1`)
      if (pos > 0 && input[pos - 1] == ':') {
        pos += 2;
        continue;
      }
      const std::string_view tail = input.substr(pos + 1);
      for (std::string_view tgt : kTargets) {
        if (matchGlobSegment(tail, tgt)) {
          return true;
        }
      }
      // Pure `/???/??t` or `/???/????` 2-level `?`-wildcard binary invocation
      if (tail.starts_with("??" "?/") && tail.size() >= 6) {
        size_t j = 4;
        bool has_q = false;
        while (j < tail.size() && (tail[j] == '?' || detail::isAsciiAlpha(tail[j]))) {
          if (tail[j] == '?') has_q = true;
          ++j;
        }
        if (has_q && j >= 6 && j <= 12 &&
            (j == tail.size() || detail::isAsciiSpace(tail[j]) || tail[j] == ';' ||
             tail[j] == '|')) {
          return true;
        }
      }
      ++pos;
    }
    return false;
  }

  /**
   * Matches POSIX brace-expansion command execution (`{cat,/etc/passwd}`, `{/bin/cat,/etc/passwd}`,
   * `{ls,-la}`, `{uname,-a}`). Passes `inner` (`"cat,/etc/passwd"`) to `startsWithShellCommand`
   * so `,` acts as the argument delimiter for non-zero-arg commands like `cat`/`head`/`tail`.
   */
  [[nodiscard]] static bool matchesShellBraceExpansion(std::string_view s) noexcept {
    size_t pos = 0;
    while ((pos = s.find('{', pos)) != std::string_view::npos) {
      const size_t win = std::min<size_t>(128, s.size() - (pos + 1));
      const size_t close_rel = s.substr(pos + 1, win).find('}');
      if (close_rel == std::string_view::npos) {
        ++pos;
        continue;
      }
      const size_t close = pos + 1 + close_rel;
      const std::string_view inner = s.substr(pos + 1, close_rel);
      const size_t comma = inner.find(',');
      if (comma != std::string_view::npos && comma >= 2 &&
          inner.find(':') == std::string_view::npos &&
          inner.find(' ') > comma) {
        const std::string_view second = inner.substr(comma + 1);
        if (!second.empty() &&
            (second[0] == '/' || second[0] == '-' || second[0] == '.' || second[0] == '$') &&
            startsWithShellCommand(inner, nullptr, false, /*allow_subshell_cmds=*/true)) {
          return true;
        }
      }
      pos = close + 1;
    }
    return false;
  }

  /**
   * Matches CVE-2014-6271 / CVE-2014-7169 Bash Shellshock function definitions:
   *   `() { :;}; <cmd>`  or  `() { _; } >_[$($())] { <cmd>; }`
   * Zero false positives on C/C++/JS/Rust lambdas (`() { :; }` uses POSIX `:` null builtin).
   */
  [[nodiscard]] static bool matchesShellshockFuncDef(std::string_view s) noexcept {
    const size_t n = s.size();
    for (size_t i = 0; i + 7 < n; ++i) {
      if (s[i] != '(') continue;
      size_t p = i + 1;
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      if (p >= n || s[p] != ')') continue;
      ++p;
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      if (p >= n || s[p] != '{') continue;
      ++p;
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      if (p < n && (s[p] == ':' || s[p] == '_')) {
        ++p;
        while (p < n && detail::isAsciiSpace(s[p])) ++p;
        if (p < n && s[p] == ';') {
          ++p;
          while (p < n && detail::isAsciiSpace(s[p])) ++p;
          if (p < n && s[p] == '}') {
            return true;
          }
        }
      }
    }
    return false;
  }

  /**
   * Matches standalone script/shell `eval('<shell_cmd>')` / `eval("<shell_cmd>")` injection probes
   * (e.g. `eval('whoami')`, `eval('sleep 5')`, `eval('echo ...')`) without matching JS/Python
   * arithmetic/identifier expressions (`eval('1 + 2')`).
   */
  [[nodiscard]] static bool matchesQuotedEvalShellCmd(std::string_view s) noexcept {
    if (!detail::istartsWith(s, "eval")) return false;
    size_t p = 4;
    while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
    if (p + 3 >= s.size() || s[p] != '(') return false;
    ++p;
    while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
    if (p + 2 >= s.size() || (s[p] != '\'' && s[p] != '"')) return false;
    const char q = s[p++];
    const size_t qend = s.find(q, p);
    if (qend == std::string_view::npos || qend == p) return false;
    const std::string_view inner = s.substr(p, qend - p);
    return startsWithShellCommand(inner, nullptr, false, /*allow_subshell_cmds=*/true);
  }

  [[nodiscard]] static bool matchesStandaloneSingleLineCmd(std::string_view s) noexcept {
    if (s.empty() || s.size() > 256 || s.find('\n') != std::string_view::npos ||
        s.find('\r') != std::string_view::npos) {
      return false;
    }
    std::array<char, 64> buf{};
    size_t after = 0;
    bool obf = false;
    const std::string_view cmd = extractNormalizedToken(s, buf, after, obf);
    if (cmd.empty() || after >= s.size() || !detail::isAsciiSpace(s[after])) {
      return false;
    }
    size_t arg_pos = after;
    while (arg_pos < s.size() && detail::isAsciiSpace(s[arg_pos])) ++arg_pos;
    if (arg_pos >= s.size()) return false;
    const std::string_view arg = s.substr(arg_pos);

    if ((detail::iequals(cmd, "nohup") || detail::iequals(cmd, "strace") ||
         detail::iequals(cmd, "ltrace") || detail::iequals(cmd, "time")) &&
        (startsWithShellCommand(arg, nullptr, false, true) || arg[0] == '/' || arg[0] == '-')) {
      return true;
    }
    if ((detail::iequals(cmd, "perl") || detail::iequals(cmd, "ruby") ||
         detail::iequals(cmd, "php")) &&
        arg.starts_with("-") &&
        (arg.find(';') != std::string_view::npos || arg.find('(') != std::string_view::npos ||
         arg.find('`') != std::string_view::npos || arg.find('$') != std::string_view::npos)) {
      return true;
    }
    if ((detail::iequals(cmd, "ipconfig") || detail::iequals(cmd, "ifconfig") ||
         detail::iequals(cmd, "netstat") || detail::iequals(cmd, "systeminfo") ||
         detail::iequals(cmd, "tasklist")) &&
        (arg[0] == '/' || arg[0] == '-')) {
      return true;
    }
    if (detail::iequals(cmd, "net") &&
        (detail::istartsWith(arg, "user") || detail::istartsWith(arg, "localgroup") ||
         detail::istartsWith(arg, "share") || detail::istartsWith(arg, "view"))) {
      return true;
    }
    if (detail::iequals(cmd, "reg") &&
        (detail::istartsWith(arg, "query") || detail::istartsWith(arg, "save") ||
         detail::istartsWith(arg, "add") || detail::istartsWith(arg, "export"))) {
      return true;
    }
    if (detail::iequals(cmd, "wmic") &&
        (detail::istartsWith(arg, "process") || detail::istartsWith(arg, "os") ||
         detail::istartsWith(arg, "useraccount") || arg[0] == '/')) {
      return true;
    }
    if (detail::iequals(cmd, "schtasks") && arg[0] == '/') {
      return true;
    }
    if (detail::iequals(cmd, "find") &&
        (detail::icontains(arg, "-exec") || detail::icontains(arg, "-ok ") ||
         arg.starts_with("/etc") || containsSensitiveShellTarget(arg))) {
      return true;
    }
    if (detail::iequals(cmd, "which") &&
        startsWithShellCommand(arg, nullptr, false, false) &&
        arg.find(' ') == std::string_view::npos) {
      return true;
    }
    if (detail::iequals(cmd, "sleep") && detail::isAsciiDigit(arg[0]) && arg.size() <= 8) {
      bool all_num = true;
      for (char c : arg) {
        if (!detail::isAsciiDigit(c) && c != '.') {
          all_num = false;
          break;
        }
      }
      return all_num;
    }
    return false;
  }

  /**
   * High-precision structural matcher for Windows cmd.exe `FOR` batch loops:
   *   `FOR [/F|/D|/R|/L] ["options"|path] %var|%%var IN (...) DO <cmd>`
   */
  [[nodiscard]] static bool matchesWinBatchFor(std::string_view s) noexcept {
    if (s.find('%') == std::string_view::npos || s.find('(') == std::string_view::npos ||
        s.find(')') == std::string_view::npos) {
      return false;
    }
    const size_t n = s.size();
    uint32_t rem_rparen = 0;
    for (char c : s) {
      if (c == ')') ++rem_rparen;
    }
    size_t paren_budget = std::max<size_t>(256, n * 2);
    for (size_t i = 0; i + 12 < n && paren_budget > 0; ++i) {
      if ((s[i] != 'f' && s[i] != 'F') || !detail::istartsWith(s.substr(i), "for")) {
        continue;
      }
      if (i > 0 && (detail::isAsciiAlnum(s[i - 1]) || s[i - 1] == '_')) {
        continue;
      }
      if (i + 3 >= n || (!detail::isAsciiSpace(s[i + 3]) && s[i + 3] != '/')) {
        continue;
      }
      size_t p = i + 3;
      // Optional switches /F /D /R /L (possibly repeated) + optional quoted options or /R path
      bool expect_r_path = false;
      for (int sw = 0; sw < 6 && p < n; ++sw) {
        while (p < n && detail::isAsciiSpace(s[p])) ++p;
        if (p + 1 < n && s[p] == '/' &&
            (detail::toLowerAscii(s[p + 1]) == 'f' || detail::toLowerAscii(s[p + 1]) == 'd' ||
             detail::toLowerAscii(s[p + 1]) == 'r' || detail::toLowerAscii(s[p + 1]) == 'l')) {
          if (detail::toLowerAscii(s[p + 1]) == 'r') expect_r_path = true;
          p += 2;
          continue;
        }
        if (p < n && (s[p] == '"' || (s[p] == '\\' && p + 1 < n && s[p + 1] == '"'))) {
          if (s[p] == '\\') ++p;
          ++p;
          while (p < n && s[p] != '"') ++p;
          if (p < n) ++p;
          continue;
        }
        if (expect_r_path && p < n && s[p] != '%') {
          while (p < n && !detail::isAsciiSpace(s[p])) ++p;
          continue;
        }
        break;
      }
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      // Batch loop variable: `%<char>` or `%%<char>`
      if (p + 1 >= n || s[p] != '%') {
        continue;
      }
      ++p;
      if (p < n && s[p] == '%') ++p;
      if (p >= n || detail::isAsciiSpace(s[p])) {
        if (p == n || !detail::isAsciiSpace(s[p])) continue;
      } else {
        while (p < n && !detail::isAsciiSpace(s[p])) ++p;
      }
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      // Keyword `IN` followed by `(...)` followed by `DO`
      if (p + 2 > n || !detail::istartsWith(s.substr(p), "in")) {
        continue;
      }
      p += 2;
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      if (p >= n || s[p] != '(') {
        continue;
      }
      const size_t close = findMatchingParenBounded(s, p + 1, rem_rparen, paren_budget);
      if (close == std::string_view::npos) {
        continue;
      }
      p = close + 1;
      while (p < n && detail::isAsciiSpace(s[p])) ++p;
      if (p + 2 <= n && detail::istartsWith(s.substr(p), "do") &&
          (p + 2 == n || detail::isAsciiSpace(s[p + 2]) || s[p + 2] == '(')) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool hasWinBatchPercentVar(std::string_view line) noexcept {
    for (size_t i = 0; i + 1 < line.size(); ++i) {
      if (line[i] != '%') continue;
      if (detail::isAsciiDigit(line[i + 1])) return true;
      if (detail::isAsciiAlpha(line[i + 1]) || line[i + 1] == '_') {
        size_t j = i + 2;
        while (j < line.size() && (detail::isAsciiAlnum(line[j]) || line[j] == '_')) ++j;
        if (j < line.size() && line[j] == '%') return true;
      }
    }
    return false;
  }

  /**
   * High-precision single-line structural matcher for Windows cmd.exe `IF` batch conditionals:
   *   `IF [/I] [NOT] (EXIST|DEFINED|ERRORLEVEL|CMDEXTVERSION <arg> | <lhs> (EQU|NEQ|LSS|LEQ|GTR|GEQ|==) <rhs>) <batch-action>`
   * Bounded line-by-line (`\n`/`\r`) with O(n) per-line summary so repeated `if` tokens on a single
   * long line never cause quadratic rescans. Rejects Python (`if ...:`), C/JS (`if (...) {`), and
   * POSIX test (`if [ ... ]`).
   */
  [[nodiscard]] static bool matchesWinBatchIf(std::string_view s) noexcept {
    const size_t n = s.size();
    for (size_t line_start = 0; line_start < n;) {
      size_t line_end = line_start;
      while (line_end < n && s[line_end] != '\n' && s[line_end] != '\r') ++line_end;
      const size_t next_line = (line_end < n) ? (line_end + 1) : n;

      size_t trim_end = line_end;
      while (trim_end > line_start && detail::isAsciiSpace(s[trim_end - 1])) --trim_end;
      if (trim_end <= line_start + 6 || s[trim_end - 1] == ':' || s[trim_end - 1] == '{') {
        line_start = next_line;
        continue;
      }
      const std::string_view line_sv = s.substr(line_start, trim_end - line_start);
      if (detail::icontains(line_sv, "; then")) {
        line_start = next_line;
        continue;
      }

      int8_t line_batch_op_cached = -1;
      size_t last_batch_op_pos = std::string_view::npos;
      auto hasBatchOpFrom = [&](size_t abs_p) noexcept -> bool {
        if (line_batch_op_cached < 0) {
          line_batch_op_cached = 0;
          static constexpr std::array<std::string_view, 6> kOps = {
              " equ ", " neq ", " lss ", " leq ", " gtr ", " geq "};
          for (std::string_view op : kOps) {
            if (line_sv.size() < op.size()) continue;
            for (size_t k = line_sv.size() - op.size() + 1; k-- > 0;) {
              if (detail::istartsWith(line_sv.substr(k, op.size()), op)) {
                line_batch_op_cached = 1;
                const size_t abs_hit = line_start + k;
                if (last_batch_op_pos == std::string_view::npos || abs_hit > last_batch_op_pos) {
                  last_batch_op_pos = abs_hit;
                }
                break;
              }
            }
          }
        }
        return line_batch_op_cached > 0 && last_batch_op_pos >= abs_p;
      };

      bool eqeq_init = false;
      size_t eqeq_cur = line_start;
      bool line_pct_cached = false;
      bool line_pct_val = false;

      for (size_t i = line_start; i + 6 < trim_end; ++i) {
        if ((s[i] != 'i' && s[i] != 'I') || !detail::istartsWith(s.substr(i, trim_end - i), "if")) {
          continue;
        }
        if (i > line_start && (detail::isAsciiAlnum(s[i - 1]) || s[i - 1] == '_')) {
          continue;
        }
        if (i + 2 >= trim_end || (!detail::isAsciiSpace(s[i + 2]) && s[i + 2] != '/')) {
          continue;
        }

        size_t p = i + 2;
        while (p < trim_end && detail::isAsciiSpace(s[p])) ++p;
        if (p < trim_end && s[p] == '[') {
          continue;
        }
        bool has_slash_i = false;
        if (p + 2 <= trim_end && s[p] == '/' && detail::toLowerAscii(s[p + 1]) == 'i' &&
            (p + 2 == trim_end || detail::isAsciiSpace(s[p + 2]))) {
          has_slash_i = true;
          p += 2;
          while (p < trim_end && detail::isAsciiSpace(s[p])) ++p;
        }
        if (p + 3 < trim_end && detail::istartsWith(s.substr(p, trim_end - p), "not") &&
            detail::isAsciiSpace(s[p + 3])) {
          p += 3;
          while (p < trim_end && detail::isAsciiSpace(s[p])) ++p;
        }
        const std::string_view rest = s.substr(p, trim_end - p);
        // Form A: `IF [/I] [NOT] (EXIST|DEFINED|ERRORLEVEL|CMDEXTVERSION) <arg> <action>`
        size_t kw_len = 0;
        if (detail::istartsWith(rest, "exist") && rest.size() > 5 &&
            detail::isAsciiSpace(rest[5])) {
          kw_len = 5;
        } else if (detail::istartsWith(rest, "defined") && rest.size() > 7 &&
                   detail::isAsciiSpace(rest[7])) {
          kw_len = 7;
        } else if (detail::istartsWith(rest, "errorlevel") && rest.size() > 10 &&
                   detail::isAsciiSpace(rest[10])) {
          kw_len = 10;
        } else if (detail::istartsWith(rest, "cmdextversion") && rest.size() > 13 &&
                   detail::isAsciiSpace(rest[13])) {
          kw_len = 13;
        }
        if (kw_len > 0) {
          size_t q = p + kw_len;
          while (q < trim_end && detail::isAsciiSpace(s[q])) ++q;
          if (q < trim_end && s[q] == '"') {
            ++q;
            while (q < trim_end && s[q] != '"') ++q;
            if (q < trim_end) ++q;
          } else {
            while (q < trim_end && !detail::isAsciiSpace(s[q])) ++q;
          }
          while (q < trim_end && detail::isAsciiSpace(s[q])) ++q;
          if (q < trim_end && isWinBatchAction(s.substr(q, trim_end - q))) {
            return true;
          }
        }

        // Form B: `IF [/I] [NOT] <lhs> (EQU|NEQ|LSS|LEQ|GTR|GEQ|==) <rhs> <action>`
        if (hasBatchOpFrom(p)) {
          return true;
        }
        if (!eqeq_init || eqeq_cur < p) {
          eqeq_init = true;
          const size_t rel = s.substr(p, trim_end - p).find("==");
          eqeq_cur = (rel == std::string_view::npos) ? trim_end : (p + rel);
        }
        if (eqeq_cur + 2 <= trim_end) {
          const std::string_view after_eq = s.substr(eqeq_cur + 2, trim_end - (eqeq_cur + 2));
          const size_t hash_pos = after_eq.find('#');
          const std::string_view clean_after =
              (hash_pos == std::string_view::npos) ? after_eq : after_eq.substr(0, hash_pos);
          const bool has_batch_action_tail =
              detail::icontains(clean_after, " echo") || detail::icontains(clean_after, " @echo") ||
              detail::icontains(clean_after, "(echo") || detail::icontains(clean_after, " goto ") ||
              detail::icontains(clean_after, " cmd") || detail::icontains(clean_after, "(cmd)") ||
              detail::icontains(clean_after, " exit") || detail::icontains(clean_after, "(exit") ||
              detail::icontains(clean_after, " set ") || detail::icontains(clean_after, "(set ") ||
              detail::icontains(clean_after, " call ") || detail::icontains(clean_after, " dir");
          if (!line_pct_cached) {
            line_pct_cached = true;
            line_pct_val = hasWinBatchPercentVar(line_sv);
          }
          if (has_slash_i || has_batch_action_tail ||
              (line_pct_val && hasWinBatchPercentVar(rest))) {
            return true;
          }
          // Any earlier vs later `if` sharing the exact same `eqeq_cur` has identical `after_eq`;
          // jump `i` to `eqeq_cur` when `!has_slash_i && !line_pct_val` so repeated `if` before a
          // single `==` is strictly O(1)!
          if (!has_slash_i && !line_pct_val) {
            i = eqeq_cur;
          }
        } else {
          // No `==` anywhere in `[p, trim_end)`, and no batch op word in `[p, trim_end)`.
          // Still allow subsequent `IF EXIST ...` Form A checks without re-scanning `find("==")`.
        }
      }
      line_start = next_line;
    }
    return false;
  }

  [[nodiscard]] static bool isWinBatchAction(std::string_view tail) noexcept {
    return tail.starts_with("(") || detail::istartsWith(tail, "cmd") ||
           detail::istartsWith(tail, "echo") || detail::istartsWith(tail, "@echo") ||
           detail::istartsWith(tail, "goto ") || detail::istartsWith(tail, "set ") ||
           detail::istartsWith(tail, "call ") || detail::istartsWith(tail, "exit") ||
           detail::istartsWith(tail, "if ") || detail::istartsWith(tail, "dir") ||
           detail::istartsWith(tail, "type ") || detail::istartsWith(tail, "powershell");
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
    bool saw_dollar = false;
    bool saw_dot = false;
    for (size_t i = 0; i + 1 < s.size(); ++i) {
      const char a = s[i];
      const char b = s[i + 1];
      if (a == '$') saw_dollar = true;
      else if (a == '.') saw_dot = true;
      if ((a == '{' && (b == '{' || b == '%' || b == '$' || b == 'p' || b == 'P')) ||
          ((a == '$' || a == '#' || a == '%' || a == '*') && b == '{') ||
          (a == '<' && (b == '%' || b == '#')) ||
          (a == '[' && (b == '#' || b == '[' || b == '(')) ||
          (a == '#' && (b == '_' || b == 'c' || b == 'C' || b == 's' || b == 'S')) ||
          (a == '@' && (b == 'o' || b == 'O' || b == '(')) ||
          (a == '_' && (b == 'c' || b == 's')) ||
          (a == '&' && (b == 'd' || b == 'D' || b == 'l' || b == 'L'))) {
        return true;
      }
    }
    if (!s.empty() && s.back() == '.') saw_dot = true;
    return saw_dollar && saw_dot;
  }

  [[nodiscard]] static size_t findMatchingParenBounded(std::string_view s, size_t start,
                                                       uint32_t rem_rparen,
                                                       size_t& scan_budget) noexcept {
    uint32_t depth = 1;
    uint32_t rem = rem_rparen;
    for (size_t i = start; i < s.size() && scan_budget > 0; ++i) {
      --scan_budget;
      if (s[i] == '(') {
        if (++depth > rem) {
          return std::string_view::npos;
        }
      } else if (s[i] == ')') {
        if (rem > 0) --rem;
        if (--depth == 0) return i;
      }
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static std::string_view trimLeadingShellSep(std::string_view s) noexcept {
    size_t i = 0;
    while (i < s.size() &&
           (detail::isAsciiSpace(s[i]) || s[i] == '\'' || s[i] == '"' || s[i] == '(')) {
      ++i;
    }
    return s.substr(i);
  }

  /**
   * Slices `s` up to the end of the current single shell command segment (stopping at unquoted
   * `;`, `|`, `&`, `\n`, `\r`, `` ` ``, or `)`), bounded to `max_len` bytes so per-command
   * argument inspection inside a separator chain is strictly O(1) / O(segment) and never O(n^2).
   */
  [[nodiscard]] static std::string_view sliceCurrentShellSegment(
      std::string_view s, size_t max_len = 512) noexcept {
    const size_t limit = std::min(s.size(), max_len);
    char q = 0;
    for (size_t k = 0; k < limit; ++k) {
      const char c = s[k];
      if (c == '\\' && k + 1 < limit) {
        ++k;
        continue;
      }
      if (q == 0 && (c == '\'' || c == '"')) {
        q = c;
      } else if (q != 0 && c == q) {
        q = 0;
      } else if (q == 0 && (c == ';' || c == '|' || c == '&' || c == '\n' || c == '\r' ||
                            c == '`' || c == ')')) {
        return s.substr(0, k);
      }
    }
    return s.substr(0, limit);
  }

  /**
   * Extract the first command token from `s`, stripping inline shell quote/backslash/empty-var
   * obfuscation (`c'a't`, `w"h"oami`, `/bin/c\at`, `w$@hoami`, `c$*at`, `u$()name`, `c${}at`) into
   * a zero-alloc stack buffer and returning the basename. Stops cleanly at `=` (`VAR=/path/socat`
   * env assignments) and JSON/structured closing quotes (`"}` / `",`).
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
    while (end < s.size() && s[end] != ' ' && s[end] != ';' && s[end] != '|' &&
           s[end] != '&' && s[end] != '>' && s[end] != '<' && s[end] != ')' && s[end] != '`' &&
           s[end] != ',' && s[end] != '}' && s[end] != ']' && s[end] != '=') {
      const char c = s[end];
      // If `AutoCanonicalize` decoded `\t`, `\n`, `\r`, `\b`, `\f` inside an already-obfuscated
      // shell command word (e.g. `c\\a\\t` -> `c\a<TAB>`, `\c''\a""\t` -> `\c''\a""<TAB>`),
      // restore the eaten command letter instead of terminating the token.
      if (c == '\t' || c == '\n' || c == '\r' || c == '\b' || c == '\f') {
        if (out_was_obfuscated && out_len >= 1) {
          const char restored = (c == '\t') ? 't' : (c == '\n') ? 'n' : (c == '\r') ? 'r'
                              : (c == '\b') ? 'b' : 'f';
          if (out_len < buf.size()) {
            buf[out_len++] = restored;
          }
          ++end;
          continue;
        }
        break;
      }
      if (detail::isAsciiSpace(c)) {
        break;
      }
      if (c == '$') {
        // Inline POSIX empty parameter/subshell splice inside command token (`w$@hoami`, `c$*at`,
        // `u$()name`, `c${}at`, `c${u}at` when followed immediately by letters of the command!)
        if (end + 1 < s.size() && (s[end + 1] == '@' || s[end + 1] == '*' ||
                                   (detail::isAsciiDigit(s[end + 1]) && s[end + 1] != '0'))) {
          out_was_obfuscated = true;
          end += 2;
          continue;
        }
        if (end + 2 < s.size() && s[end + 1] == '(' && s[end + 2] == ')') {
          out_was_obfuscated = true;
          end += 3;
          continue;
        }
        if (end + 2 < s.size() && s[end + 1] == '{') {
          const size_t win = std::min<size_t>(16, s.size() - (end + 2));
          const size_t rb_rel = s.substr(end + 2, win).find('}');
          if (rb_rel != std::string_view::npos) {
            const size_t rb = end + 2 + rb_rel;
            const std::string_view vname = s.substr(end + 2, rb_rel);
            if (!detail::iequals(vname, "ifs") && rb + 1 < s.size() &&
                detail::isAsciiAlpha(s[rb + 1])) {
              out_was_obfuscated = true;
              end = rb + 1;
              continue;
            }
          }
        }
        break;
      }
      if (c == '\'' || c == '"') {
        // Closing JSON/wrapper quote (followed by EOF, space, or structured delimiter) terminates
        // the command token rather than being treated as inline shell quote obfuscation.
        if (end + 1 >= s.size() || detail::isAsciiSpace(s[end + 1]) || s[end + 1] == '}' ||
            s[end + 1] == ',' || s[end + 1] == ']' || s[end + 1] == ':' || s[end + 1] == ';' ||
            s[end + 1] == '|' || s[end + 1] == '&' || s[end + 1] == ')') {
          break;
        }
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
           detail::iequals(cmd, "powershell") || detail::iequals(cmd, "powershell.exe") ||
           detail::iequals(cmd, "pwsh") || detail::iequals(cmd, "cmd") ||
           detail::iequals(cmd, "cmd.exe");
  }

  [[nodiscard]] static bool startsWithShellCommand(std::string_view s,
                                                   bool* out_obfuscated = nullptr,
                                                   bool require_strict_single_amp = false,
                                                   bool allow_subshell_cmds = false) noexcept {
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
    // Reject `VAR=value` environment/query assignments (`after < s.size() && s[after] == '='`)
    // so `SOCAT=/usr/local/bin/socat` or `a=1&id=2` never triggers as a command execution!
    if (after < s.size() && s[after] == '=') {
      return false;
    }
    const bool has_valid_delim =
        (after >= s.size()) || detail::isAsciiSpace(s[after]) || s[after] == '$' ||
        s[after] == ';' || s[after] == '|' || s[after] == '&' || s[after] == '>' ||
        s[after] == '<' || s[after] == ')' || s[after] == '`' || s[after] == '"' ||
        s[after] == '\'' || s[after] == ',' || s[after] == '}' || s[after] == ']';
    if (!has_valid_delim) {
      return false;
    }
    if (isShellInterpreter(cmd)) {
      return true;
    }
    if (detail::iequals(cmd, "echo") && after < s.size()) {
      if (allow_subshell_cmds) {
        return true;
      }
      // After `;`/`|`/`&&`, accept `echo` only when followed in the SAME command segment by an
      // UNQUOTED `>` file redirection (`echo "..." > shell.php`), never quoted `echo ">>>>>"` or
      // Makefile `>> $tout`.
      const std::string_view rest = sliceCurrentShellSegment(s.substr(after), 256);
      if (rest.find('>') == std::string_view::npos) {
        return false;
      }
      char q = 0;
      for (size_t k = 0; k < rest.size(); ++k) {
        if (rest[k] == '\\' && k + 1 < rest.size()) {
          ++k;
          continue;
        }
        if (q == 0 && (rest[k] == '\'' || rest[k] == '"')) {
          q = rest[k];
        } else if (q != 0 && rest[k] == q) {
          q = 0;
        } else if (q == 0 && rest[k] == '>') {
          size_t fp = k + 1;
          if (fp < rest.size() && rest[fp] == '>') ++fp;
          while (fp < rest.size() && detail::isAsciiSpace(rest[fp])) ++fp;
          if (fp < rest.size() && rest[fp] != '$' && rest[fp] != '&') {
            return true;
          }
        }
      }
      return false;
    }
    if (detail::iequals(cmd, "find")) {
      if (after >= s.size()) return false;
      const std::string_view rest = sliceCurrentShellSegment(s.substr(after));
      if (rest.size() < 4) return false;
      return detail::icontains(rest, "-exec") || detail::icontains(rest, "-ok ") ||
             detail::icontains(rest, " /etc") || containsSensitiveShellTarget(rest);
    }
    // Time-blind `; sleep 5` (require digit/`$`/`'`/`"` argument so English `; sleep on Wednesday` never FPs!)
    if (detail::iequals(cmd, "sleep")) {
      if (after >= s.size()) return false;
      size_t ap = after;
      while (ap < s.size() && detail::isAsciiSpace(s[ap])) ++ap;
      return ap < s.size() &&
             (detail::isAsciiDigit(s[ap]) || s[ap] == '$' || s[ap] == '\'' || s[ap] == '"');
    }
    // Windows `type %SystemDrive%\...` or `type C:\...`
    if (detail::iequals(cmd, "type")) {
      if (after >= s.size()) return false;
      const std::string_view arg = sliceCurrentShellSegment(s.substr(after));
      return arg.find('%') != std::string_view::npos || arg.find('\\') != std::string_view::npos;
    }
    // Windows `net user` / `net localgroup` / `net share` & `reg query` / `reg save`
    if (detail::iequals(cmd, "net")) {
      if (after >= s.size()) return false;
      size_t ap = after;
      while (ap < s.size() && detail::isAsciiSpace(s[ap])) ++ap;
      const std::string_view arg = s.substr(ap);
      return detail::istartsWith(arg, "user") || detail::istartsWith(arg, "localgroup") ||
             detail::istartsWith(arg, "share") || detail::istartsWith(arg, "view") ||
             detail::istartsWith(arg, "start") || detail::istartsWith(arg, "stop");
    }
    if (detail::iequals(cmd, "reg")) {
      if (after >= s.size()) return false;
      size_t ap = after;
      while (ap < s.size() && detail::isAsciiSpace(s[ap])) ++ap;
      const std::string_view arg = s.substr(ap);
      return detail::istartsWith(arg, "query") || detail::istartsWith(arg, "save") ||
             detail::istartsWith(arg, "add") || detail::istartsWith(arg, "export");
    }
    // Prose-safe `more` / `less`: require path/flag/filename argument and reject English prose
    // like `; more than that, she became aware` or `; less likely to fail`.
    if (detail::iequals(cmd, "more") || detail::iequals(cmd, "less")) {
      if (after >= s.size()) return false;
      size_t ap = after;
      while (ap < s.size() && detail::isAsciiSpace(s[ap])) ++ap;
      if (ap >= s.size()) return false;
      if (s[ap] == '/' || s[ap] == '.' || s[ap] == '~' || s[ap] == '-' || s[ap] == '$' ||
          s[ap] == '%' || s[ap] == '\\') {
        return true;
      }
      size_t aw = ap;
      while (aw < s.size() && (detail::isAsciiAlnum(s[aw]) || s[aw] == '_' || s[aw] == '.' ||
                               s[aw] == '-' || s[aw] == '/')) {
        ++aw;
      }
      const std::string_view arg = s.substr(ap, aw - ap);
      if (arg.find('/') != std::string_view::npos || arg.find('.') != std::string_view::npos) {
        return true;
      }
      if (detail::iequals(arg, "than") || detail::iequals(arg, "of") ||
          detail::iequals(arg, "or") || detail::iequals(arg, "and") ||
          detail::iequals(arg, "about") || detail::iequals(arg, "that") ||
          detail::iequals(arg, "then") || detail::iequals(arg, "so") ||
          detail::iequals(arg, "to") || detail::iequals(arg, "for") ||
          detail::iequals(arg, "in") || detail::iequals(arg, "on") ||
          detail::iequals(arg, "likely") || detail::iequals(arg, "importantly") ||
          detail::iequals(arg, "information") || detail::iequals(arg, "details") ||
          detail::iequals(arg, "is") || detail::iequals(arg, "are") ||
          detail::iequals(arg, "was") || detail::iequals(arg, "were")) {
        return false;
      }
      // Require single-word filename or sensitive target rather than multi-word English sentence.
      return aw >= s.size() || s[aw] == ';' || s[aw] == '|' || s[aw] == '&';
    }
    // Windows `set /a <expr>` arithmetic injection (e.g. `| set /a 3482*7301`)
    if (detail::iequals(cmd, "set")) {
      if (after >= s.size()) return false;
      size_t ap = after;
      while (ap < s.size() && detail::isAsciiSpace(s[ap])) ++ap;
      return detail::istartsWith(s.substr(ap), "/a ") || detail::istartsWith(s.substr(ap), "/a\t");
    }
    // `touch /tmp/...` / `touch -...` (require path/flag/file with dot/slash so prose `; touch base` never FPs)
    if (detail::iequals(cmd, "touch")) {
      if (after >= s.size()) return false;
      size_t ap = after;
      while (ap < s.size() && detail::isAsciiSpace(s[ap])) ++ap;
      if (ap >= s.size()) return false;
      const std::string_view arg = sliceCurrentShellSegment(s.substr(ap));
      return s[ap] == '/' || s[ap] == '.' || s[ap] == '-' ||
             arg.find('/') != std::string_view::npos || arg.find('.') != std::string_view::npos;
    }
    bool matched_cmd = false;
    switch (cmd.size()) {
    case 2:
      matched_cmd = detail::iequals(cmd, "id") || detail::iequals(cmd, "ls") ||
                    detail::iequals(cmd, "nc") || detail::iequals(cmd, "rm") ||
                    detail::iequals(cmd, "cp") || detail::iequals(cmd, "mv") ||
                    detail::iequals(cmd, "nl") || detail::iequals(cmd, "od");
      break;
    case 3:
      matched_cmd = detail::iequals(cmd, "cat") || detail::iequals(cmd, "tac") ||
                    detail::iequals(cmd, "pwd") || detail::iequals(cmd, "env") ||
                    detail::iequals(cmd, "php") || detail::iequals(cmd, "awk") ||
                    detail::iequals(cmd, "sed") || detail::iequals(cmd, "tar") ||
                    detail::iequals(cmd, "xxd") || detail::iequals(cmd, "dig") ||
                    detail::iequals(cmd, "dir") || detail::iequals(cmd, "iwr") ||
                    detail::iequals(cmd, "iex");
      break;
    case 4:
      matched_cmd = detail::iequals(cmd, "curl") || detail::iequals(cmd, "wget") ||
                    detail::iequals(cmd, "head") || detail::iequals(cmd, "tail") ||
                    detail::iequals(cmd, "ncat") || detail::iequals(cmd, "perl") ||
                    detail::iequals(cmd, "ruby") || detail::iequals(cmd, "node") ||
                    detail::iequals(cmd, "ping") || detail::iequals(cmd, "wmic") ||
                    detail::iequals(cmd, "iwmi");
      break;
    case 5:
      matched_cmd = detail::iequals(cmd, "uname") || detail::iequals(cmd, "socat") ||
                    detail::iequals(cmd, "chmod") || detail::iequals(cmd, "chown") ||
                    detail::iequals(cmd, "which") || detail::iequals(cmd, "nohup") ||
                    detail::iequals(cmd, "netsh");
      break;
    case 6:
      matched_cmd = detail::iequals(cmd, "whoami") || detail::iequals(cmd, "netcat") ||
                    detail::iequals(cmd, "telnet") || detail::iequals(cmd, "python") ||
                    detail::iequals(cmd, "base64") || detail::iequals(cmd, "strace") ||
                    detail::iequals(cmd, "ltrace") || detail::iequals(cmd, "getent");
      break;
    case 7:
      matched_cmd = detail::iequals(cmd, "strings") || detail::iequals(cmd, "python3") ||
                    detail::iequals(cmd, "netstat") || detail::iequals(cmd, "tracert") ||
                    detail::iequals(cmd, "sysinfo");
      break;
    case 8:
      matched_cmd = detail::iequals(cmd, "printenv") || detail::iequals(cmd, "ifconfig") ||
                    detail::iequals(cmd, "ipconfig") || detail::iequals(cmd, "nslookup") ||
                    detail::iequals(cmd, "tasklist") || detail::iequals(cmd, "schtasks") ||
                    detail::iequals(cmd, "certutil");
      break;
    case 10:
      matched_cmd = detail::iequals(cmd, "traceroute") || detail::iequals(cmd, "systeminfo");
      break;
    default:
      break;
    }
    if (matched_cmd) {
      if (after >= s.size()) {
        if (require_strict_single_amp) {
          return detail::iequals(cmd, "whoami") || detail::iequals(cmd, "uname") ||
                 detail::iequals(cmd, "printenv") || detail::iequals(cmd, "ifconfig") ||
                 detail::iequals(cmd, "ipconfig") || detail::iequals(cmd, "netstat") ||
                 detail::iequals(cmd, "systeminfo") || was_obf;
        }
        return detail::iequals(cmd, "id") || detail::iequals(cmd, "whoami") ||
               detail::iequals(cmd, "uname") || detail::iequals(cmd, "env") ||
               detail::iequals(cmd, "printenv") || detail::iequals(cmd, "pwd") ||
               detail::iequals(cmd, "ls") || detail::iequals(cmd, "dir") ||
               detail::iequals(cmd, "ifconfig") || detail::iequals(cmd, "ipconfig") ||
               detail::iequals(cmd, "netstat") || detail::iequals(cmd, "systeminfo") ||
               detail::iequals(cmd, "sysinfo") || detail::iequals(cmd, "tasklist") || was_obf;
      }
      return true;
    }
    // Check explicit system binary path `/bin/...`, `/usr/bin/...`
    const std::string_view trimmed = trimLeadingShellSep(s);
    return detail::istartsWith(trimmed, "/bin/") || detail::istartsWith(trimmed, "/usr/bin/") ||
           detail::istartsWith(trimmed, "/sbin/") || detail::istartsWith(trimmed, "/usr/sbin/");
  }

  [[nodiscard]] static bool containsSensitiveShellTarget(std::string_view s) noexcept {
    return detail::icontains(s, "/etc/passwd") || detail::icontains(s, "/etc/shadow") ||
           detail::icontains(s, "/etc/hosts") || detail::icontains(s, "/proc/self/") ||
           detail::icontains(s, "/.ssh/") || detail::icontains(s, "id_rsa") ||
           detail::icontains(s, "win.ini") || detail::icontains(s, "system32");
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
