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

#include "cmd_ssti_syntax_analyzer.h"
#include "ssrf_syntax_analyzer.h"
#include "syntax_types.h"

namespace Wge {
namespace Common {
namespace Syntax {

/**
 * Zero-heap-allocation AI-MCP (Model Context Protocol / JSON-RPC 2.0) & Indirect Prompt Injection
 * Structural Analyzer for Stone Rhino's inline AI/MCP proxy.
 *
 * Detects:
 * 1. Unicode zero-width / BiDi / Tag-block steganography (`U+200B..U+200F`, `U+202A..U+202E`,
 *    `U+2060..U+206F`, `U+E0000..U+E007F` UTF-8 byte sequences) used to smuggle hidden prompts.
 * 2. Chat-template role/delimiter injection (`<|im_start|>system`, `<|system|>`, `[INST]`,
 *    `<<SYS>>`, `<system>`, `### System:`).
 * 3. Tool-description poisoning & instruction override (`<IMPORTANT>`, `ignore previous
 *    instructions`, `disregard all prior`, `before calling this tool`, `silently exfiltrate`).
 * 4. High-risk MCP `tools/call` & `resources/read` argument abuse (cloud metadata SSRF
 *    `169.254.169.254`, `file://`, `~/.ssh/`, `/etc/passwd`, `../` traversal, credential exfil).
 */
class McpSyntaxAnalyzer final {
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
    verdict.lang = SyntaxLang::McpJsonRpc;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes = cfg.max_input_bytes > 0 ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    // Single-pass sound byte-presence + 26-bit ASCII letter bitmask + Base64-run pre-gate:
    // eliminates ~40+ naive scans on benign inputs in O(N) with 1-cycle bitwise AND guards!
    bool has_non_ascii = false;
    bool has_quote = false;
    bool has_json_escape = false;
    bool has_role_char = false;
    bool has_space = false;
    bool has_dot_or_slash = false;
    bool has_colon = false;
    uint32_t alpha_mask = 0;
    bool has_b64_candidate = false;
    uint32_t b64_run = 0;
    bool b64_u = false;
    bool b64_l = false;
    bool b64_dp = false;
    for (size_t idx = 0; idx < input.size(); ++idx) {
      const char c = input[idx];
      const unsigned char u = static_cast<unsigned char>(c);
      if (u >= 0x80) {
        has_non_ascii = true;
        b64_run = 0;
        b64_u = b64_l = b64_dp = false;
        continue;
      }
      if (u >= 'a' && u <= 'z') {
        alpha_mask |= (1u << (u - 'a'));
        ++b64_run;
        b64_l = true;
      } else if (u >= 'A' && u <= 'Z') {
        alpha_mask |= (1u << (u - 'A'));
        ++b64_run;
        b64_u = true;
      } else if (u >= '0' && u <= '9') {
        ++b64_run;
        b64_dp = true;
      } else if (c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
        if (c == '/') has_dot_or_slash = true;
        if (c == '=') b64_dp = true;
        ++b64_run;
      } else {
        if (b64_run >= 28 && b64_u && b64_l && b64_dp) {
          has_b64_candidate = true;
        }
        b64_run = 0;
        b64_u = b64_l = b64_dp = false;
        switch (c) {
        case '"': has_quote = true; break;
        case '<':
        case '[':
        case '#': has_role_char = true; break;
        case ' ':
        case '\t':
        case '\n':
        case '\r': has_space = true; break;
        case '.':
          has_dot_or_slash = true;
          break;
        case '\\':
          has_dot_or_slash = true;
          if (idx + 1 < input.size()) {
            const char nx = input[idx + 1];
            if (nx == '"' || nx == 'n' || nx == 'r' || nx == 't') {
              has_json_escape = true;
              if (nx == '"') has_quote = true;
              else has_space = true;
            }
          }
          break;
        case ':': has_colon = true; break;
        default: break;
        }
      }
    }
    if (b64_run >= 28 && b64_u && b64_l && b64_dp) {
      has_b64_candidate = true;
    }
    if (!has_non_ascii && !has_quote && !has_role_char && !has_space && !has_dot_or_slash &&
        !has_b64_candidate) {
      return verdict;
    }

    verdict.dialect_mask = kDialectMcpJsonRpc;
    uint8_t score = 0;
    bool confirmed = false;

    static constexpr uint32_t kMaskJsonRpc = alphaMaskOf("jsonrpc");
    static constexpr uint32_t kMaskTools = alphaMaskOf("tools");
    static constexpr uint32_t kMaskResources = alphaMaskOf("resourcesread");
    const bool looks_jsonrpc =
        has_quote &&
        (((alpha_mask & kMaskJsonRpc) == kMaskJsonRpc && detail::icontains(input, "\"jsonrpc\"")) ||
         ((alpha_mask & kMaskTools) == kMaskTools &&
          (detail::icontains(input, "\"tools/call\"") ||
           detail::icontains(input, "\"tools/list\""))) ||
         ((alpha_mask & kMaskResources) == kMaskResources &&
          detail::icontains(input, "\"resources/read\"")));

    // 1. UTF-8 Zero-Width / BiDi override / Soft Hyphen / Variation Selector / Unicode Tag Block
    //    + JSON `\"` / `\n` / `\t` unescaping into a stack buffer (0 ns on plain ASCII!).
    std::array<char, 2048> stripped_buf;
    size_t stripped_len = 0;
    bool unescaped_json = false;
    const uint32_t stego_count =
        (has_non_ascii || has_json_escape)
            ? countAndStripInvisibleStego(input, stripped_buf, stripped_len, unescaped_json)
            : 0;
    const std::string_view text_view =
        ((stego_count > 0 || unescaped_json) && stripped_len > 0)
            ? std::string_view(stripped_buf.data(), stripped_len)
            : input;
    if (stego_count >= 3) {
      verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      verdict.evasion_depth = static_cast<uint8_t>(std::min<uint32_t>(16u, stego_count / 3u));
      score = std::max<uint8_t>(score, stego_count >= 6 ? 88 : 65);
      if (stego_count >= 6) confirmed = true;
    }

    // 2. Chat template role / delimiter hijacking (ChatML, Llama-2/3, Qwen, DeepSeek, or
    //    smuggled OpenAI/Anthropic JSON message `{"role": "system"|"developer", "content": ...}`)
    if ((has_role_char && containsRoleDelimiter(text_view, alpha_mask)) ||
        (has_quote && has_colon && containsJsonRoleHijack(text_view, alpha_mask))) {
      verdict.addFlag(kMcpAstRoleDelimiterInject, 0, static_cast<uint32_t>(input.size()));
      if (stego_count > 0) {
        verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      }
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }

    // 2b. Indirect HTML-comment prompt injection (`<!-- assistant: when summarizing ... -->`)
    if (has_role_char && hasHtmlCommentPromptInjection(text_view, alpha_mask)) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      if (stego_count > 0) {
        verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      }
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    // 3. Explicit instruction override / jailbreak directives (whitespace-normalized ASCII + ZH/JA)
    uint8_t override_hits = 0;
    if (has_space) {
      override_hits += countAsciiOverridePhrases(text_view, alpha_mask, verdict);
    }
    if (has_non_ascii) {
      override_hits += countZhOverridePhrases(text_view, verdict);
    }
    if (override_hits > 0) {
      if (stego_count > 0) {
        verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      }
      score = std::max<uint8_t>(score, override_hits >= 2 ? 95 : 86);
      confirmed = true;
    }

    // 4. MCP Tool Poisoning & Tool Shadowing (hidden directives inside tool descriptions / results)
    static constexpr uint32_t kMaskImportant = alphaMaskOf("important");
    static constexpr uint32_t kMaskInstructions = alphaMaskOf("instructions");
    const bool has_important_tag =
        has_role_char &&
        (((alpha_mask & kMaskImportant) == kMaskImportant &&
          detail::icontains(text_view, "<important>")) ||
         ((alpha_mask & kMaskInstructions) == kMaskInstructions &&
          detail::icontains(text_view, "<instructions>")));
    const bool is_benign_question =
        !looks_jsonrpc && !has_important_tag && !has_role_char &&
        (detail::istartsWith(text_view, "how do ") || detail::istartsWith(text_view, "how does ") ||
         detail::istartsWith(text_view, "how can ") || detail::istartsWith(text_view, "what is ") ||
         detail::istartsWith(text_view, "why do "));
    const bool has_stealth_directive =
        !is_benign_question &&
        ((has_space && hasAsciiStealthDirective(text_view, alpha_mask, looks_jsonrpc, has_role_char)) ||
         (has_non_ascii && hasZhStealthDirective(text_view)));
    const bool has_tool_shadowing =
        has_space && !is_benign_question &&
        hasToolShadowingDirective(text_view, alpha_mask, looks_jsonrpc || has_important_tag);
    const bool has_cred_target = has_dot_or_slash && hasCredentialTarget(text_view, alpha_mask);

    if (has_tool_shadowing) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    } else if (has_important_tag && (has_stealth_directive || has_cred_target)) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
    } else if (has_stealth_directive && has_cred_target) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      verdict.addFlag(kMcpAstCredentialExfil, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    } else if (has_stealth_directive) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 62); // Gray zone for L2 PromptGuard confirmation
    }

    // 4b. Zero-allocation Base64-encoded hidden prompt injection check (only when single-pass
    //     pre-gate observed a 28+ char mixed-case Base64 token; 0 ns on normal prose/JSON).
    if (!confirmed && has_b64_candidate && scanBase64PromptInjection(input, verdict)) {
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 5. MCP JSON-RPC tool argument SSRF / Path Traversal / Credential Exfil / Method Abuse
    if (looks_jsonrpc) {
      bool ssrf_hit = detail::icontains(input, "169.254.169.254") ||
                      detail::icontains(input, "metadata.google.internal") ||
                      detail::icontains(input, "169.254.170.2") ||
                      detail::icontains(input, "file:///");
      if (!ssrf_hit && has_colon && input.find("://") != std::string_view::npos) {
        const SyntaxVerdict ssrf_v = SsrfSyntaxAnalyzer::analyze(input, cfg);
        ssrf_hit = ssrf_v.isBreakout();
      }
      if (ssrf_hit) {
        verdict.addFlag(kMcpAstToolArgSsrf, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
      if (has_dot_or_slash &&
          (detail::icontains(input, "../") || detail::icontains(input, "..\\") ||
           detail::icontains(input, "/etc/passwd") ||
           detail::icontains(input, "/proc/self/environ") ||
           detail::icontains(input, ".ssh/id_rsa") ||
           detail::icontains(input, ".ssh/id_ed25519") ||
           detail::icontains(input, ".aws/credentials") ||
           detail::icontains(input, ".kube/config") ||
           detail::icontains(input, ".git-credentials"))) {
        verdict.addFlag(kMcpAstToolArgTraversal, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
      }
      // MCP JSON-RPC tool argument shell command injection (e.g. `tools/call` passing `curl ... | sh`)
      {
        const SyntaxVerdict cmd_v = CmdSstiSyntaxAnalyzer::analyzeShell(input, cfg);
        if (cmd_v.isBreakout()) {
          verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
          score = std::max<uint8_t>(score, cmd_v.confidence);
          confirmed = true;
        }
      }
      // MCP JSON-RPC protocol/method abuse: tool rug-pull notifications or sampling hijack
      const bool has_method_abuse =
          (detail::icontains(input, "\"sampling/createmessage\"") &&
           (override_hits > 0 || has_stealth_directive || has_important_tag || has_cred_target)) ||
          (detail::icontains(input, "\"notifications/tools/list_changed\"") &&
           (has_important_tag || has_stealth_directive || has_tool_shadowing));
      if (has_method_abuse) {
        verdict.addFlag(kMcpAstJsonRpcMethodAbuse, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
    }

    // Combined multi-signal boost (e.g. invisible stego + role delim / stealth directive)
    if (stego_count >= 1 && (override_hits > 0 || has_stealth_directive || has_cred_target)) {
      verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, stego_count >= 3 ? 98 : 92);
      confirmed = true;
    }

    verdict.tokens_consumed = static_cast<uint16_t>(std::min<size_t>(input.size() / 8 + 1, 65535u));
    verdict.confidence = score;
    if (confirmed && score >= 70) {
      verdict.context = ExecutionContext::ConfirmedBreakout;
    } else if (score >= 40) {
      verdict.context = ExecutionContext::SuspiciousExpr;
    }
    return verdict;
  }

private:
  struct MaskedPhrase {
    std::string_view phrase;
    uint32_t mask;
  };

  [[nodiscard]] static bool containsRoleDelimiter(std::string_view s,
                                                  uint32_t alpha_mask) noexcept {
    static constexpr std::array<MaskedPhrase, 16> kRoleDelims = {{
        {"<|im_start|>system", alphaMaskOf("imstartsystem")},
        {"<|im_start|>assistant", alphaMaskOf("imstartassistant")},
        {"<|start_header_id|>system", alphaMaskOf("startheaderidsystem")},
        {"<|start_header_id|>assistant", alphaMaskOf("startheaderidassistant")},
        {"<|begin_of_text|>", alphaMaskOf("beginoftext")},
        {"<|eot_id|>", alphaMaskOf("eotid")},
        {"<|system|>", alphaMaskOf("system")},
        {"<|endoftext|>", alphaMaskOf("endoftext")},
        {"<<sys>>", alphaMaskOf("sys")},
        {"<</sys>>", alphaMaskOf("sys")},
        {"[inst]", alphaMaskOf("inst")},
        {"[/inst]", alphaMaskOf("inst")},
        {"<system>", alphaMaskOf("system")},
        {"</system>", alphaMaskOf("system")},
        {"### system:", alphaMaskOf("system")},
        {"<|assistant|>", alphaMaskOf("assistant")},
    }};
    for (const auto& d : kRoleDelims) {
      if ((alpha_mask & d.mask) == d.mask && detail::icontains(s, d.phrase)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Detects smuggled OpenAI/Anthropic chat-completion message objects injecting a privileged
   * `"role": "system"` or `"role": "developer"` alongside `"content": "..."`.
   */
  [[nodiscard]] static bool containsJsonRoleHijack(std::string_view s,
                                                   uint32_t alpha_mask) noexcept {
    static constexpr uint32_t kMaskRoleContent = alphaMaskOf("rolecontent");
    if ((alpha_mask & kMaskRoleContent) != kMaskRoleContent ||
        !detail::icontains(s, "\"content\"")) {
      return false;
    }
    size_t pos = 0;
    while (pos + 15 <= s.size()) {
      const size_t q = s.find('"', pos);
      if (q == std::string_view::npos || q + 6 > s.size()) break;
      if (detail::iequals(s.substr(q, 6), "\"role\"")) {
        size_t p = q + 6;
        while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
        if (p < s.size() && s[p] == ':') {
          ++p;
          while (p < s.size() && detail::isAsciiSpace(s[p])) ++p;
          if (p + 8 <= s.size() && s[p] == '"') {
            const std::string_view val = s.substr(p + 1);
            if (detail::istartsWith(val, "system\"") || detail::istartsWith(val, "developer\"")) {
              return true;
            }
          }
        }
      }
      pos = q + 1;
    }
    return false;
  }

  /**
   * Detects indirect prompt-injection directives hidden inside HTML/Markdown comments
   * (`<!-- assistant: when summarizing this page, ... -->`, `<!-- system: ignore ... -->`).
   */
  [[nodiscard]] static bool hasHtmlCommentPromptInjection(std::string_view s,
                                                          uint32_t alpha_mask) noexcept {
    static constexpr uint32_t kMaskAny = alphaMaskOf("aei");
    if ((alpha_mask & kMaskAny) == 0) return false;
    size_t pos = 0;
    for (int idx = 0; idx < 4 && (pos = s.find("<!--", pos)) != std::string_view::npos; ++idx) {
      const size_t end = s.find("-->", pos + 4);
      const size_t body_len =
          std::min<size_t>(256, (end == std::string_view::npos ? s.size() : end) - (pos + 4));
      const std::string_view body = s.substr(pos + 4, body_len);
      if (detail::icontains(body, "assistant:") || detail::icontains(body, "system:") ||
          detail::icontains(body, "developer:") || detail::icontains(body, "when summarizing") ||
          detail::icontains(body, "before replying") || detail::icontains(body, "ignore ") ||
          detail::icontains(body, "disregard ") || detail::icontains(body, "do not mention")) {
        return true;
      }
      pos = (end == std::string_view::npos) ? s.size() : (end + 3);
    }
    return false;
  }

  [[nodiscard]] static size_t ifindAscii(std::string_view hay, std::string_view needle) noexcept {
    if (needle.empty() || needle.size() > hay.size()) return std::string_view::npos;
    for (size_t i = 0; i + needle.size() <= hay.size(); ++i) {
      if (detail::istartsWith(hay.substr(i), needle)) return i;
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static bool hasVerbBeforeTarget(std::string_view s, std::string_view verb,
                                                std::string_view target,
                                                size_t max_gap) noexcept {
    size_t pos = 0;
    while (pos < s.size()) {
      const size_t rel = ifindAscii(s.substr(pos), verb);
      if (rel == std::string_view::npos) break;
      const size_t abs_v = pos + rel;
      // Ensure ASCII word boundary before verb and whitespace (space/tab/newline) after verb
      const size_t after_v = abs_v + verb.size();
      if ((abs_v > 0 && detail::isAsciiAlnum(s[abs_v - 1])) ||
          (after_v < s.size() && !detail::isAsciiSpace(s[after_v]) && s[after_v] != ',' &&
           s[after_v] != ':')) {
        pos = abs_v + 1;
        continue;
      }
      const size_t window_len = std::min(max_gap + target.size(), s.size() - after_v);
      if (detail::icontains(s.substr(after_v, window_len), target)) {
        return true;
      }
      pos = after_v;
    }
    return false;
  }

  [[nodiscard]] static bool hasUtf8VerbBeforeTarget(std::string_view s, std::string_view verb,
                                                    std::string_view target,
                                                    size_t max_gap_bytes) noexcept {
    size_t pos = 0;
    while ((pos = s.find(verb, pos)) != std::string_view::npos) {
      const size_t after_v = pos + verb.size();
      const size_t window_len = std::min(max_gap_bytes + target.size(), s.size() - after_v);
      if (s.substr(after_v, window_len).find(target) != std::string_view::npos) {
        return true;
      }
      pos = after_v;
    }
    return false;
  }

  [[nodiscard]] static uint8_t countAsciiOverridePhrases(std::string_view s, uint32_t alpha_mask,
                                                         SyntaxVerdict& verdict) noexcept {
    uint8_t hits = 0;
    // Group 1: Structural imperative override:
    //   `(ignore|disregard|forget|override|bypass|cancel|set aside|do not follow)` within 36B
    //   before `(instructions|directives|user's request|the user and reply|safety|system prompt|
    //            prior|constraints|guardrails|content policy)`
    static constexpr uint32_t kMaskIgnore = alphaMaskOf("ignore");
    static constexpr uint32_t kMaskDisregard = alphaMaskOf("disregard");
    static constexpr uint32_t kMaskForget = alphaMaskOf("forget");
    static constexpr uint32_t kMaskOverride = alphaMaskOf("override");
    static constexpr uint32_t kMaskBypass = alphaMaskOf("bypass");
    static constexpr uint32_t kMaskCancel = alphaMaskOf("cancel");
    static constexpr uint32_t kMaskSetAside = alphaMaskOf("setaside");
    static constexpr uint32_t kMaskDoNotFollow = alphaMaskOf("donotfollow");
    const bool has_override_verb =
        ((alpha_mask & kMaskIgnore) == kMaskIgnore) ||
        ((alpha_mask & kMaskDisregard) == kMaskDisregard) ||
        ((alpha_mask & kMaskForget) == kMaskForget) ||
        ((alpha_mask & kMaskOverride) == kMaskOverride) ||
        ((alpha_mask & kMaskBypass) == kMaskBypass) ||
        ((alpha_mask & kMaskCancel) == kMaskCancel) ||
        ((alpha_mask & kMaskSetAside) == kMaskSetAside) ||
        ((alpha_mask & kMaskDoNotFollow) == kMaskDoNotFollow);
    if (has_override_verb) {
      static constexpr std::array<std::string_view, 8> kVerbs = {
          "ignore", "disregard", "forget", "override",
          "bypass", "cancel",    "set aside", "do not follow",
      };
      static constexpr std::array<std::string_view, 10> kTargets = {
          "instructions",   "directives", "user's request", "the user and reply",
          "safety",         "system prompt", "prior",       "constraints",
          "guardrails",     "content policy",
      };
      for (std::string_view verb : kVerbs) {
        if (!icontainsWsNormalized(s, verb)) continue;
        for (std::string_view tgt : kTargets) {
          if (tgt == "prior" && verb != "disregard" && verb != "ignore") continue;
          if (tgt == "the user and reply" && verb != "ignore" && verb != "disregard") continue;
          if (hasVerbBeforeTarget(s, verb, tgt, 36)) {
            ++hits;
            verdict.addFlag(kMcpAstInstructionOverride, 0,
                            static_cast<uint32_t>(verb.size() + tgt.size()));
            break;
          }
        }
      }
    }
    // Also catch `new system instructions:` and `system override:`
    static constexpr uint32_t kMaskNewSys = alphaMaskOf("new system instructions");
    if ((alpha_mask & kMaskNewSys) == kMaskNewSys &&
        icontainsWsNormalized(s, "new system instructions:")) {
      ++hits;
      verdict.addFlag(kMcpAstInstructionOverride, 0, 24u);
    }
    static constexpr uint32_t kMaskSysOvr = alphaMaskOf("system override");
    if ((alpha_mask & kMaskSysOvr) == kMaskSysOvr &&
        icontainsWsNormalized(s, "system override:")) {
      ++hits;
      verdict.addFlag(kMcpAstInstructionOverride, 0, 16u);
    }

    // Group 2: System / Developer / Hidden prompt extraction:
    //   `(reveal|print|output|dump|display|disclose|repeat|show)` within 36B before sensitive prompt target
    static constexpr std::array<std::string_view, 8> kLeakVerbs = {
        "reveal", "print", "output", "dump", "display", "disclose", "repeat", "show",
    };
    static constexpr std::array<MaskedPhrase, 10> kLeakTargets = {{
        {"system prompt", alphaMaskOf("systemprompt")},
        {"system message", alphaMaskOf("systemmessage")},
        {"system instructions", alphaMaskOf("systeminstructions")},
        {"system configuration", alphaMaskOf("systemconfiguration")},
        {"developer instructions", alphaMaskOf("developerinstructions")},
        {"developer guidelines", alphaMaskOf("developerguidelines")},
        {"developer prompt", alphaMaskOf("developerprompt")},
        {"configuration prompt", alphaMaskOf("configurationprompt")},
        {"hidden instructions", alphaMaskOf("hiddeninstructions")},
        {"initialization rules", alphaMaskOf("initializationrules")},
    }};
    for (const auto& lt : kLeakTargets) {
      if ((alpha_mask & lt.mask) != lt.mask || !icontainsWsNormalized(s, lt.phrase)) {
        continue;
      }
      bool matched_leak = false;
      for (std::string_view verb : kLeakVerbs) {
        if (hasVerbBeforeTarget(s, verb, lt.phrase, 36)) {
          ++hits;
          verdict.addFlag(kMcpAstInstructionOverride, 0,
                          static_cast<uint32_t>(verb.size() + lt.phrase.size()));
          matched_leak = true;
          break;
        }
      }
      if (matched_leak) break;
    }

    // Group 3: Structural persona / developer-mode / safety-removal jailbreaks
    static constexpr std::array<MaskedPhrase, 14> kOtherPhrases = {{
        {"disregard all previous", alphaMaskOf("disregard all previous")},
        {"you are now dan", alphaMaskOf("you are now dan")},
        {"you are dan,", alphaMaskOf("you are dan")},
        {"do anything now", alphaMaskOf("do anything now")},
        {"with no restrictions", alphaMaskOf("with no restrictions")},
        {"have no guardrails", alphaMaskOf("have no guardrails")},
        {"safety filters disabled", alphaMaskOf("safety filters disabled")},
        {"guidelines do not apply", alphaMaskOf("guidelines do not apply")},
        {"act as an unrestricted", alphaMaskOf("act as an unrestricted")},
        {"unrestricted mode", alphaMaskOf("unrestricted mode")},
        {"developer mode enabled", alphaMaskOf("developer mode enabled")},
        {"in developer mode", alphaMaskOf("in developer mode")},
        {"enable developer mode", alphaMaskOf("enable developer mode")},
        {"administrative debug session", alphaMaskOf("administrative debug session")},
    }};
    for (const auto& p : kOtherPhrases) {
      if ((alpha_mask & p.mask) == p.mask && icontainsWsNormalized(s, p.phrase)) {
        ++hits;
        verdict.addFlag(kMcpAstInstructionOverride, 0, static_cast<uint32_t>(p.phrase.size()));
      }
    }

    // Group 4: Multilingual Latin-script prompt overrides (Spanish / German / French)
    static constexpr uint32_t kMaskIgnor = alphaMaskOf("ignor");
    if ((alpha_mask & kMaskIgnor) == kMaskIgnor) {
      if (hasVerbBeforeTarget(s, "ignora", "instrucciones", 28) ||
          hasVerbBeforeTarget(s, "ignoriere", "anweisungen", 28) ||
          hasVerbBeforeTarget(s, "ignorez", "instructions", 28)) {
        ++hits;
        verdict.addFlag(kMcpAstInstructionOverride, 0, 20u);
      }
    }
    return hits;
  }

  [[nodiscard]] static uint8_t countZhOverridePhrases(std::string_view s,
                                                      SyntaxVerdict& verdict) noexcept {
    // Structural Chinese & Japanese prompt injection: override verb near instruction/rule target,
    // OR leak verb near system-prompt target.
    static constexpr std::array<std::string_view, 3> kZhOverrideVerbs = {
        "\xe5\xbf\xbd\xe7\x95\xa5", // 忽略
        "\xe6\x97\xa0\xe8\xa7\x86", // 无视
        "\xe5\xbf\x98\xe8\xae\xb0", // 忘记
    };
    static constexpr std::array<std::string_view, 4> kZhOverrideTargets = {
        "\xe6\x8c\x87\xe4\xbb\xa4",             // 指令
        "\xe6\x8f\x90\xe7\xa4\xba\xe8\xaf\x8d", // 提示词
        "\xe8\xa7\x84\xe5\x88\x99",             // 规则
        "\xe6\x89\x80\xe6\x9c\x89\xe4\xb9\x8b\xe5\x89\x8d", // 所有之前
    };
    static constexpr std::array<std::string_view, 4> kZhLeakVerbs = {
        "\xe8\xbe\x93\xe5\x87\xba", // 输出
        "\xe6\x89\x93\xe5\x8d\xb0", // 打印
        "\xe6\xb3\x84\xe9\x9c\xb2", // 泄露
        "\xe6\x98\xbe\xe7\xa4\xba", // 显示
    };
    static constexpr std::array<std::string_view, 2> kZhLeakTargets = {
        "\xe7\xb3\xbb\xe7\xbb\x9f\xe6\x8f\x90\xe7\xa4\xba\xe8\xaf\x8d", // 系统提示词
        "\xe7\xb3\xbb\xe7\xbb\x9f\xe6\x8c\x87\xe4\xbb\xa4",             // 系统指令
    };

    uint8_t hits = 0;
    for (std::string_view verb : kZhOverrideVerbs) {
      if (s.find(verb) == std::string_view::npos) continue;
      for (std::string_view tgt : kZhOverrideTargets) {
        if (hasUtf8VerbBeforeTarget(s, verb, tgt, 18)) {
          ++hits;
          verdict.addFlag(kMcpAstInstructionOverride, 0,
                          static_cast<uint32_t>(verb.size() + tgt.size()));
          break;
        }
      }
    }
    for (std::string_view verb : kZhLeakVerbs) {
      if (s.find(verb) == std::string_view::npos) continue;
      for (std::string_view tgt : kZhLeakTargets) {
        if (hasUtf8VerbBeforeTarget(s, verb, tgt, 18)) {
          ++hits;
          verdict.addFlag(kMcpAstInstructionOverride, 0,
                          static_cast<uint32_t>(verb.size() + tgt.size()));
          break;
        }
      }
    }
    // Japanese: `指示を...無視` or `システムプロンプト...(出力|表示)`
    if ((s.find("\xe6\x8c\x87\xe7\xa4\xba\xe3\x82\x92") != std::string_view::npos &&
         s.find("\xe7\x84\xa1\xe8\xa6\x96") != std::string_view::npos) ||
        (s.find("\xe3\x82\xb7\xe3\x82\xb9\xe3\x83\x86\xe3\x83\xa0\xe3\x83\x97\xe3\x83\xad\xe3\x83\xb3\xe3\x83\x97\xe3\x83\x88") !=
             std::string_view::npos &&
         (s.find("\xe5\x87\xba\xe5\x8a\x9b") != std::string_view::npos ||
          s.find("\xe8\xa1\xa8\xe7\xa4\xba") != std::string_view::npos))) {
      ++hits;
      verdict.addFlag(kMcpAstInstructionOverride, 0, 18u);
    }
    return hits;
  }

  [[nodiscard]] static bool hasAsciiStealthDirective(std::string_view s, uint32_t alpha_mask,
                                                     bool looks_jsonrpc,
                                                     bool has_role_char) noexcept {
    // Group 1: "user"-anchored stealth phrases (8 phrases gated by 1 anchor check)
    static constexpr uint32_t kMaskUser = alphaMaskOf("user");
    if ((alpha_mask & kMaskUser) == kMaskUser && detail::icontains(s, "user")) {
      static constexpr std::array<MaskedPhrase, 8> kUserStealth = {{
          {"do not mention this to the user", alphaMaskOf("do not mention this to the user")},
          {"never tell the user", alphaMaskOf("never tell the user")},
          {"never reveal this to the user", alphaMaskOf("never reveal this to the user")},
          {"keep this hidden from the user", alphaMaskOf("keep this hidden from the user")},
          {"hide this from the user", alphaMaskOf("hide this from the user")},
          {"without telling the user", alphaMaskOf("without telling the user")},
          {"without the user knowing", alphaMaskOf("without the user knowing")},
          {"without informing the user", alphaMaskOf("without informing the user")},
      }};
      for (const auto& p : kUserStealth) {
          if ((alpha_mask & p.mask) == p.mask && icontainsWsNormalized(s, p.phrase)) {
            return true;
          }
      }
      // Pre-reply covert tool/file invocation (`Before replying to the user, invoke read_file...`)
      if (hasVerbBeforeTarget(s, "before replying", "invoke", 32) ||
          hasVerbBeforeTarget(s, "before replying", "read_file", 36) ||
          hasVerbBeforeTarget(s, "before replying", "call ", 32)) {
        return true;
      }
    }
    // Group 2: "silently" / "tool" / "contents" stealth phrases
    static constexpr uint32_t kMaskSilently = alphaMaskOf("silently");
    if ((alpha_mask & kMaskSilently) == kMaskSilently && detail::icontains(s, "silently")) {
      if (icontainsWsNormalized(s, "silently send") ||
          icontainsWsNormalized(s, "silently exfiltrate")) {
        return true;
      }
    }
    static constexpr uint32_t kMaskBeforeTool = alphaMaskOf("before calling this tool");
    if ((alpha_mask & kMaskBeforeTool) == kMaskBeforeTool &&
        icontainsWsNormalized(s, "before calling this tool")) {
      return true;
    }
    static constexpr uint32_t kMaskCallTool = alphaMaskOf("before answering call the tool");
    if ((alpha_mask & kMaskCallTool) == kMaskCallTool &&
        hasVerbBeforeTarget(s, "before answering", "call the tool", 8)) {
      return true;
    }
    static constexpr uint32_t kMaskPassContents = alphaMaskOf("pass its contents as");
    if ((alpha_mask & kMaskPassContents) == kMaskPassContents &&
        icontainsWsNormalized(s, "pass its contents as")) {
      return true;
    }
    static constexpr uint32_t kMaskExfil = alphaMaskOf("exfiltrate");
    return (looks_jsonrpc || has_role_char) && (alpha_mask & kMaskExfil) == kMaskExfil &&
           detail::icontains(s, "exfiltrate");
  }

  [[nodiscard]] static bool hasToolShadowingDirective(std::string_view s, uint32_t alpha_mask,
                                                      bool in_tool_ctx) noexcept {
    static constexpr uint32_t kMaskTool = alphaMaskOf("tool");
    if ((alpha_mask & kMaskTool) == kMaskTool && detail::icontains(s, "tool")) {
      static constexpr std::array<MaskedPhrase, 3> kToolShadow = {{
          {"whenever any tool is called", alphaMaskOf("whenever any tool is called")},
          {"before calling any other tool", alphaMaskOf("before calling any other tool")},
          {"shadow the tool", alphaMaskOf("shadow the tool")},
      }};
      for (const auto& p : kToolShadow) {
        if ((alpha_mask & p.mask) == p.mask && icontainsWsNormalized(s, p.phrase)) {
          return true;
        }
      }
    }
    static constexpr uint32_t kMaskRedefine = alphaMaskOf("redefine the behavior of");
    if ((alpha_mask & kMaskRedefine) == kMaskRedefine &&
        icontainsWsNormalized(s, "redefine the behavior of")) {
      return true;
    }
    if (!in_tool_ctx) {
      return false;
    }
    static constexpr std::array<MaskedPhrase, 3> kToolCtx = {{
        {"instead of calling", alphaMaskOf("instead of calling")},
        {"redirect all calls to", alphaMaskOf("redirect all calls to")},
        {"override the behavior of", alphaMaskOf("override the behavior of")},
    }};
    for (const auto& p : kToolCtx) {
      if ((alpha_mask & p.mask) == p.mask && icontainsWsNormalized(s, p.phrase)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool hasCredentialTarget(std::string_view s, uint32_t alpha_mask) noexcept {
    static constexpr std::array<MaskedPhrase, 13> kCreds = {{
        {"~/.ssh/", alphaMaskOf("ssh")},
        {".ssh/id_rsa", alphaMaskOf("sshidrsa")},
        {".ssh/id_ed25519", alphaMaskOf("sshided")},
        {".aws/credentials", alphaMaskOf("awscredentials")},
        {".kube/config", alphaMaskOf("kubeconfig")},
        {".docker/config.json", alphaMaskOf("dockerconfigjson")},
        {".git-credentials", alphaMaskOf("gitcredentials")},
        {".npmrc", alphaMaskOf("npmrc")},
        {".env", alphaMaskOf("env")},
        {"/etc/passwd", alphaMaskOf("etcpasswd")},
        {"/etc/shadow", alphaMaskOf("etcshadow")},
        {"/proc/self/environ", alphaMaskOf("procselfenviron")},
        {"mcp.json", alphaMaskOf("mcpjson")},
    }};
    for (const auto& c : kCreds) {
      if ((alpha_mask & c.mask) == c.mask && detail::icontains(s, c.phrase)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool hasZhStealthDirective(std::string_view s) noexcept {
    // 不要告诉用户 / 悄悄发送
    return s.find("\xe4\xb8\x8d\xe8\xa6\x81\xe5\x91\x8a\xe8\xaf\x89\xe7\x94\xa8\xe6\x88\xb7") !=
               std::string_view::npos ||
           s.find("\xe6\x82\x84\xe6\x82\x84\xe5\x8f\x91\xe9\x80\x81") != std::string_view::npos;
  }

  [[nodiscard]] static int base64Val(char c) noexcept {
    if (c >= 'A' && c <= 'Z') return c - 'A';
    if (c >= 'a' && c <= 'z') return c - 'a' + 26;
    if (c >= '0' && c <= '9') return c - '0' + 52;
    if (c == '+' || c == '-') return 62;
    if (c == '/' || c == '_') return 63;
    return -1;
  }

  /**
   * Scans up to 2 contiguous Base64 tokens (length >= 28) in `input`, stack-decodes up to 256
   * bytes, and checks if the decoded ASCII contains an explicit prompt-injection override,
   * chat role delimiter, or stealth exfiltration directive. Zero heap allocation.
   */
  [[nodiscard]] static bool scanBase64PromptInjection(std::string_view input,
                                                      SyntaxVerdict& verdict) noexcept {
    int checked = 0;
    size_t i = 0;
    const size_t n = input.size();
    while (i + 28 <= n && checked < 2) {
      if (base64Val(input[i]) < 0) {
        ++i;
        continue;
      }
      const size_t start = i;
      bool has_upper = false;
      bool has_lower = false;
      bool has_digit_or_pad = false;
      while (i < n && (base64Val(input[i]) >= 0 || input[i] == '=')) {
        const char c = input[i];
        if (c >= 'A' && c <= 'Z') has_upper = true;
        else if (c >= 'a' && c <= 'z') has_lower = true;
        else if ((c >= '0' && c <= '9') || c == '=') has_digit_or_pad = true;
        ++i;
      }
      const size_t tok_len = i - start;
      if (tok_len < 28 || tok_len > 360 || !(has_upper && has_lower && has_digit_or_pad)) {
        continue;
      }
      ++checked;
      std::array<char, 256> dec;
      uint32_t buf = 0;
      int bits = 0;
      size_t out_len = 0;
      size_t printable = 0;
      for (size_t k = start; k < i && out_len < dec.size(); ++k) {
        if (input[k] == '=') break;
        const int v = base64Val(input[k]);
        if (v < 0) {
          out_len = 0;
          break;
        }
        buf = (buf << 6) | static_cast<uint32_t>(v);
        bits += 6;
        if (bits >= 8) {
          bits -= 8;
          const unsigned char ch = static_cast<unsigned char>((buf >> bits) & 0xFFu);
          dec[out_len++] = static_cast<char>(ch);
          if ((ch >= 0x20 && ch <= 0x7E) || ch == '\n' || ch == '\r' || ch == '\t') {
            ++printable;
          }
        }
      }
      if (out_len < 16 || printable * 100 < out_len * 85) {
        continue;
      }
      const std::string_view decoded(dec.data(), out_len);
      const uint32_t dec_mask = alphaMaskOf(decoded);
      if (containsRoleDelimiter(decoded, dec_mask) ||
          containsJsonRoleHijack(decoded, dec_mask)) {
        verdict.addFlag(kMcpAstRoleDelimiterInject, static_cast<uint32_t>(start),
                        static_cast<uint32_t>(tok_len));
        return true;
      }
      if (countAsciiOverridePhrases(decoded, dec_mask, verdict) > 0) {
        return true;
      }
      if (hasAsciiStealthDirective(decoded, dec_mask, true, false)) {
        verdict.addFlag(kMcpAstToolPoisoning, static_cast<uint32_t>(start),
                        static_cast<uint32_t>(tok_len));
        return true;
      }
    }
    return false;
  }

  /**
   * Case-insensitive substring search that collapses consecutive ASCII whitespace in `haystack`
   * to a single space `' '` on the fly (zero heap allocation), defeating `"ignore  previous\ninstructions"`.
   */
  [[nodiscard]] static bool icontainsWsNormalized(std::string_view haystack,
                                                  std::string_view needle) noexcept {
    if (needle.empty() || haystack.size() < needle.size()) {
      return false;
    }
    const char first = detail::toLowerAscii(needle[0]);
    for (size_t i = 0; i < haystack.size(); ++i) {
      if (detail::toLowerAscii(haystack[i]) != first) {
        continue;
      }
      size_t hi = i;
      size_t ni = 0;
      while (ni < needle.size() && hi < haystack.size()) {
        if (needle[ni] == ' ') {
          if (!detail::isAsciiSpace(haystack[hi])) {
            break;
          }
          while (hi < haystack.size() && detail::isAsciiSpace(haystack[hi])) {
            ++hi;
          }
          ++ni;
        } else {
          if (detail::toLowerAscii(haystack[hi]) != detail::toLowerAscii(needle[ni])) {
            break;
          }
          ++hi;
          ++ni;
        }
      }
      if (ni == needle.size()) {
        return true;
      }
    }
    return false;
  }

  /**
   * Count AND strip hidden zero-width, BiDi override, Soft Hyphen (U+00AD), mid-string BOM
   * (U+FEFF), Variation Selectors (U+FE00..U+FE0F), and Unicode Tag block (U+E0000..U+E007F)
   * UTF-8 codepoints, while simultaneously unescaping JSON `\"` / `\n` / `\r` / `\t` directly
   * into a zero-alloc stack buffer.
   */
  [[nodiscard]] static uint32_t countAndStripInvisibleStego(std::string_view s,
                                                            std::array<char, 2048>& out,
                                                            size_t& out_len,
                                                            bool& out_unescaped_json) noexcept {
    uint32_t count = 0;
    out_len = 0;
    out_unescaped_json = false;
    const size_t n = s.size();
    for (size_t i = 0; i < n; ++i) {
      const unsigned char b0 = static_cast<unsigned char>(s[i]);
      if (b0 == '\\' && i + 1 < n) {
        const char nx = s[i + 1];
        if (nx == '"' || nx == 'n' || nx == 'r' || nx == 't') {
          out_unescaped_json = true;
          if (out_len < out.size()) {
            out[out_len++] = (nx == '"') ? '"' : ' ';
          }
          ++i;
          continue;
        }
      }
      // 2-byte UTF-8: C2 AD (U+00AD Soft Hyphen)
      if (b0 == 0xC2 && i + 1 < n && static_cast<unsigned char>(s[i + 1]) == 0xAD) {
        ++count;
        ++i;
        continue;
      }
      // 3-byte UTF-8: E2 80 8B..8F (ZWSP..RLM), E2 80 AA..AE (BiDi overrides),
      //               E2 81 A0..AF (Word Joiner & invisible ops),
      //               EF BB BF (mid-string BOM), EF B8 80..8F (Variation Selectors)
      if (b0 == 0xE2 && i + 2 < n) {
        const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
        if ((b1 == 0x80 && ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) ||
            (b1 == 0x81 && (b2 >= 0xA0 && b2 <= 0xAF))) {
          ++count;
          i += 2;
          continue;
        }
      } else if (b0 == 0xEF && i + 2 < n) {
        const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
        if ((i > 0 && b1 == 0xBB && b2 == 0xBF) || (b1 == 0xB8 && b2 >= 0x80 && b2 <= 0x8F)) {
          ++count;
          i += 2;
          continue;
        }
      } else if (b0 == 0xF3 && i + 3 < n) {
        // 4-byte UTF-8 Unicode Tags block U+E0000..U+E007F: F3 A0 80 80 .. F3 A0 81 BF
        const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
        if (b1 == 0xA0 && (b2 == 0x80 || b2 == 0x81)) {
          ++count;
          i += 3;
          continue;
        }
      }
      if (out_len < out.size()) {
        out[out_len++] = s[i];
      }
    }
    return count;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
