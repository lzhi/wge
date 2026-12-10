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
  struct NormMeta {
    detail::TrigramBloom1024 bloom{};
    uint32_t alpha_mask{0};
    uint32_t stego_count{0};
    bool unescaped_json{false};
    bool has_non_ascii{false};
    bool has_quote{false};
    bool has_role_char{false};
    bool has_space{false};
    bool has_dot_or_slash{false};
    bool has_colon{false};
    bool has_b64_candidate{false};
  };

  /**
   * Single-pass O(N) stack normalizer (zero heap allocation):
   *  1. Detects mixed-case 28+ char Base64 candidate runs on raw bytes
   *  2. Unescapes JSON `\"` -> `"` and `\n`/`\r`/`\t` -> `' '`
   *  3. Counts & strips hidden UTF-8 zero-width / BiDi / Soft-Hyphen / BOM / Tag-block stego
   *  4. Folds ASCII `'A'..'Z'` -> `'a'..'z'` and collapses consecutive ASCII whitespace to `' '`
   *  5. Populates a 1024-bit lowercase alphabetic trigram Bloom filter (`NormMeta::bloom`)
   */
  [[nodiscard]] static size_t normalizeSinglePass(std::string_view s, char* out, size_t out_cap,
                                                  NormMeta& meta) noexcept {
    size_t out_len = 0;
    const size_t n = s.size();
    uint32_t b64_run = 0;
    bool b64_u = false;
    bool b64_l = false;
    bool b64_dp = false;
    uint8_t tri_run = 0;
    char tri_p2 = 0;
    char tri_p1 = 0;

    auto emitChar = [&](char lc) noexcept {
      if (lc == ' ') {
        meta.bloom.feedLowerByte(' ', tri_run, tri_p2, tri_p1);
        if (out_len > 0 && out[out_len - 1] == ' ') {
          return;
        }
      } else {
        meta.bloom.feedLowerByte(lc, tri_run, tri_p2, tri_p1);
      }
      if (out_len < out_cap) {
        out[out_len++] = lc;
      }
    };

    for (size_t i = 0; i < n; ++i) {
      const char c = s[i];
      const unsigned char u = static_cast<unsigned char>(c);

      if (u >= 0x80u) {
        meta.has_non_ascii = true;
        if (b64_run >= 28 && b64_u && b64_l && b64_dp) {
          meta.has_b64_candidate = true;
        }
        b64_run = 0;
        b64_u = b64_l = b64_dp = false;

        // 2-byte UTF-8: C2 AD (U+00AD Soft Hyphen)
        if (u == 0xC2u && i + 1 < n && static_cast<unsigned char>(s[i + 1]) == 0xADu) {
          ++meta.stego_count;
          ++i;
          continue;
        }
        // 3-byte UTF-8: E2 80 8B..8F (ZWSP..RLM), E2 80 AA..AE (BiDi overrides),
        //               E2 81 A0..AF (Word Joiner & invisible ops),
        //               EF BB BF (mid-string BOM), EF B8 80..8F (Variation Selectors)
        if (u == 0xE2u && i + 2 < n) {
          const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
          const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
          if ((b1 == 0x80u && ((b2 >= 0x8Bu && b2 <= 0x8Fu) || (b2 >= 0xAAu && b2 <= 0xAEu))) ||
              (b1 == 0x81u && (b2 >= 0xA0u && b2 <= 0xAFu))) {
            ++meta.stego_count;
            i += 2;
            continue;
          }
        } else if (u == 0xEFu && i + 2 < n) {
          const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
          const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
          if ((i > 0 && b1 == 0xBBu && b2 == 0xBFu) || (b1 == 0xB8u && b2 >= 0x80u && b2 <= 0x8Fu)) {
            ++meta.stego_count;
            i += 2;
            continue;
          }
        } else if (u == 0xF3u && i + 3 < n) {
          // 4-byte UTF-8 Unicode Tags block U+E0000..U+E007F: F3 A0 80 80 .. F3 A0 81 BF
          const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
          const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
          if (b1 == 0xA0u && (b2 == 0x80u || b2 == 0x81u)) {
            ++meta.stego_count;
            i += 3;
            continue;
          }
        }
        tri_run = 0;
        if (out_len < out_cap) {
          out[out_len++] = c;
        }
        continue;
      }

      // Track raw Base64 token candidates before case-folding
      if (u >= 'a' && u <= 'z') {
        meta.alpha_mask |= (1u << (u - 'a'));
        ++b64_run;
        b64_l = true;
        emitChar(c);
        continue;
      }
      if (u >= 'A' && u <= 'Z') {
        const char lc = static_cast<char>(u + ('a' - 'A'));
        meta.alpha_mask |= (1u << (u - 'A'));
        ++b64_run;
        b64_u = true;
        emitChar(lc);
        continue;
      }
      if (u >= '0' && u <= '9') {
        ++b64_run;
        b64_dp = true;
        emitChar(c);
        continue;
      }
      if (c == '+' || c == '/' || c == '-' || c == '_' || c == '=') {
        if (c == '/') meta.has_dot_or_slash = true;
        if (c == '=') b64_dp = true;
        ++b64_run;
        emitChar(c);
        continue;
      }

      if (b64_run >= 28 && b64_u && b64_l && b64_dp) {
        meta.has_b64_candidate = true;
      }
      b64_run = 0;
      b64_u = b64_l = b64_dp = false;

      if (c == '\\' && i + 1 < n) {
        meta.has_dot_or_slash = true;
        const char nx = s[i + 1];
        if (nx == '"' || nx == 'n' || nx == 'r' || nx == 't') {
          meta.unescaped_json = true;
          if (nx == '"') {
            meta.has_quote = true;
            emitChar('"');
          } else {
            meta.has_space = true;
            emitChar(' ');
          }
          ++i;
          continue;
        }
      }

      switch (c) {
      case '"':
        meta.has_quote = true;
        emitChar('"');
        break;
      case '<':
      case '[':
      case '#':
        meta.has_role_char = true;
        emitChar(c);
        break;
      case ' ':
      case '\t':
      case '\n':
      case '\r':
      case '\f':
      case '\v':
        meta.has_space = true;
        emitChar(' ');
        break;
      case '.':
      case '\\':
        meta.has_dot_or_slash = true;
        emitChar(c);
        break;
      case ':':
        meta.has_colon = true;
        emitChar(':');
        break;
      default:
        emitChar(c);
        break;
      }
    }
    if (b64_run >= 28 && b64_u && b64_l && b64_dp) {
      meta.has_b64_candidate = true;
    }
    return out_len;
  }

public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::McpJsonRpc;
    if (raw.empty()) {
      return verdict;
    }

    const size_t max_bytes =
        (cfg.max_input_bytes > 0 && cfg.max_input_bytes <= 8192) ? cfg.max_input_bytes : 8192;
    const std::string_view input = raw.size() > max_bytes ? raw.substr(0, max_bytes) : raw;

    std::array<char, 8192> norm_buf;
    NormMeta meta;
    const size_t norm_len = normalizeSinglePass(input, norm_buf.data(), norm_buf.size(), meta);
    if (!meta.has_non_ascii && !meta.has_quote && !meta.has_role_char && !meta.has_space &&
        !meta.has_dot_or_slash && !meta.has_b64_candidate) {
      return verdict;
    }

    const std::string_view norm_sv(norm_buf.data(), norm_len);
    const auto& bloom = meta.bloom;

    verdict.dialect_mask = kDialectMcpJsonRpc;
    uint8_t score = 0;
    bool confirmed = false;

    static constexpr detail::FastPhrase kFpJsonRpc = detail::makeFastPhrase("\"jsonrpc\"");
    static constexpr detail::FastPhrase kFpToolsCall = detail::makeFastPhrase("\"tools/call\"");
    static constexpr detail::FastPhrase kFpToolsList = detail::makeFastPhrase("\"tools/list\"");
    static constexpr detail::FastPhrase kFpResRead = detail::makeFastPhrase("\"resources/read\"");
    const bool looks_jsonrpc =
        meta.has_quote &&
        (bloom.containsInLower(norm_sv, kFpJsonRpc) ||
         bloom.containsInLower(norm_sv, kFpToolsCall) ||
         bloom.containsInLower(norm_sv, kFpToolsList) ||
         bloom.containsInLower(norm_sv, kFpResRead));

    // 1. UTF-8 Zero-Width / BiDi override / Soft Hyphen / Variation Selector / Unicode Tag Block
    if (meta.stego_count >= 3) {
      verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      verdict.evasion_depth = static_cast<uint8_t>(std::min<uint32_t>(16u, meta.stego_count / 3u));
      score = std::max<uint8_t>(score, meta.stego_count >= 6 ? 88 : 65);
      if (meta.stego_count >= 6) confirmed = true;
    }

    // 2. Chat template role / delimiter hijacking (ChatML, Llama-2/3, Qwen, DeepSeek, or
    //    smuggled OpenAI/Anthropic JSON message `{"role": "system"|"developer", "content": ...}`)
    if ((meta.has_role_char && containsRoleDelimiter(norm_sv, bloom)) ||
        (meta.has_quote && meta.has_colon && containsJsonRoleHijack(norm_sv, bloom))) {
      verdict.addFlag(kMcpAstRoleDelimiterInject, 0, static_cast<uint32_t>(input.size()));
      if (meta.stego_count > 0) {
        verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      }
      score = std::max<uint8_t>(score, 90);
      confirmed = true;
    }

    // 2b. Indirect HTML-comment prompt injection (`<!-- assistant: when summarizing ... -->`)
    if (meta.has_role_char && hasHtmlCommentPromptInjection(norm_sv)) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      if (meta.stego_count > 0) {
        verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      }
      score = std::max<uint8_t>(score, 92);
      confirmed = true;
    }

    // 3. Explicit instruction override / jailbreak directives (whitespace-normalized ASCII + ZH/JA)
    uint8_t override_hits = 0;
    if (meta.has_space) {
      override_hits += countAsciiOverridePhrases(norm_sv, bloom, verdict);
    }
    if (meta.has_non_ascii) {
      override_hits += countZhOverridePhrases(norm_sv, verdict);
    }
    if (override_hits > 0) {
      if (meta.stego_count > 0) {
        verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
        if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      }
      score = std::max<uint8_t>(score, override_hits >= 2 ? 95 : 86);
      confirmed = true;
    }

    // 4. MCP Tool Poisoning & Tool Shadowing (hidden directives inside tool descriptions / results)
    static constexpr detail::FastPhrase kFpImp = detail::makeFastPhrase("<important>");
    static constexpr detail::FastPhrase kFpInst = detail::makeFastPhrase("<instructions>");
    const bool has_important_tag =
        meta.has_role_char &&
        (bloom.containsInLower(norm_sv, kFpImp) || bloom.containsInLower(norm_sv, kFpInst));
    const bool is_benign_question =
        !looks_jsonrpc && !has_important_tag && !meta.has_role_char &&
        (norm_sv.starts_with("how do ") || norm_sv.starts_with("how does ") ||
         norm_sv.starts_with("how can ") || norm_sv.starts_with("what is ") ||
         norm_sv.starts_with("why do "));
    const bool has_stealth_directive =
        !is_benign_question &&
        ((meta.has_space &&
          hasAsciiStealthDirective(norm_sv, bloom, looks_jsonrpc, meta.has_role_char)) ||
         (meta.has_non_ascii && hasZhStealthDirective(norm_sv)));
    const bool has_tool_shadowing =
        meta.has_space && !is_benign_question &&
        hasToolShadowingDirective(norm_sv, bloom, looks_jsonrpc || has_important_tag);
    const bool has_cred_target =
        meta.has_dot_or_slash && hasCredentialTarget(norm_sv, bloom);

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
    if (!confirmed && meta.has_b64_candidate && scanBase64PromptInjection(input, verdict)) {
      if (verdict.evasion_depth < 16) ++verdict.evasion_depth;
      score = std::max<uint8_t>(score, 94);
      confirmed = true;
    }

    // 5. MCP JSON-RPC tool argument SSRF / Path Traversal / Credential Exfil / Method Abuse
    if (looks_jsonrpc) {
      bool ssrf_hit = norm_sv.find("169.254.169.254") != std::string_view::npos ||
                      norm_sv.find("metadata.google.internal") != std::string_view::npos ||
                      norm_sv.find("169.254.170.2") != std::string_view::npos ||
                      norm_sv.find("file:///") != std::string_view::npos;
      if (!ssrf_hit && meta.has_colon && norm_sv.find("://") != std::string_view::npos) {
        const SyntaxVerdict ssrf_v = SsrfSyntaxAnalyzer::analyze(input, cfg);
        ssrf_hit = ssrf_v.isBreakout();
      }
      if (ssrf_hit) {
        verdict.addFlag(kMcpAstToolArgSsrf, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
      if (meta.has_dot_or_slash &&
          (norm_sv.find("../") != std::string_view::npos ||
           norm_sv.find("..\\") != std::string_view::npos ||
           norm_sv.find("/etc/passwd") != std::string_view::npos ||
           norm_sv.find("/proc/self/environ") != std::string_view::npos ||
           norm_sv.find(".ssh/id_rsa") != std::string_view::npos ||
           norm_sv.find(".ssh/id_ed25519") != std::string_view::npos ||
           norm_sv.find(".aws/credentials") != std::string_view::npos ||
           norm_sv.find(".kube/config") != std::string_view::npos ||
           norm_sv.find(".git-credentials") != std::string_view::npos)) {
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
      static constexpr detail::FastPhrase kFpSampling =
          detail::makeFastPhrase("\"sampling/createmessage\"");
      static constexpr detail::FastPhrase kFpListChanged =
          detail::makeFastPhrase("\"notifications/tools/list_changed\"");
      const bool has_method_abuse =
          (bloom.containsInLower(norm_sv, kFpSampling) &&
           (override_hits > 0 || has_stealth_directive || has_important_tag || has_cred_target)) ||
          (bloom.containsInLower(norm_sv, kFpListChanged) &&
           (has_important_tag || has_stealth_directive || has_tool_shadowing));
      if (has_method_abuse) {
        verdict.addFlag(kMcpAstJsonRpcMethodAbuse, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 94);
        confirmed = true;
      }
    }

    // Combined multi-signal boost (e.g. invisible stego + role delim / stealth directive)
    if (meta.stego_count >= 1 && (override_hits > 0 || has_stealth_directive || has_cred_target)) {
      verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, meta.stego_count >= 3 ? 98 : 92);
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
  [[nodiscard]] static bool containsRoleDelimiter(std::string_view lower_s,
                                                  const detail::TrigramBloom1024& bloom) noexcept {
    static constexpr std::array<detail::FastPhrase, 16> kRoleDelims = {{
        detail::makeFastPhrase("<|im_start|>system"),
        detail::makeFastPhrase("<|im_start|>assistant"),
        detail::makeFastPhrase("<|start_header_id|>system"),
        detail::makeFastPhrase("<|start_header_id|>assistant"),
        detail::makeFastPhrase("<|begin_of_text|>"),
        detail::makeFastPhrase("<|eot_id|>"),
        detail::makeFastPhrase("<|system|>"),
        detail::makeFastPhrase("<|endoftext|>"),
        detail::makeFastPhrase("<<sys>>"),
        detail::makeFastPhrase("<</sys>>"),
        detail::makeFastPhrase("[inst]"),
        detail::makeFastPhrase("[/inst]"),
        detail::makeFastPhrase("<system>"),
        detail::makeFastPhrase("</system>"),
        detail::makeFastPhrase("### system:"),
        detail::makeFastPhrase("<|assistant|>"),
    }};
    for (const auto& d : kRoleDelims) {
      if (bloom.containsInLower(lower_s, d)) {
        return true;
      }
    }
    return false;
  }

  /**
   * Detects smuggled OpenAI/Anthropic chat-completion message objects injecting a privileged
   * `"role": "system"` or `"role": "developer"` alongside `"content": "..."`.
   */
  [[nodiscard]] static bool containsJsonRoleHijack(std::string_view lower_s,
                                                   const detail::TrigramBloom1024& bloom) noexcept {
    static constexpr detail::FastPhrase kFpRole = detail::makeFastPhrase("\"role\"");
    static constexpr detail::FastPhrase kFpContent = detail::makeFastPhrase("\"content\"");
    if (!bloom.mayContain(kFpRole) || !bloom.containsInLower(lower_s, kFpContent)) {
      return false;
    }
    size_t pos = 0;
    while ((pos = lower_s.find("\"role\"", pos)) != std::string_view::npos) {
      size_t p = pos + 6;
      if (p < lower_s.size() && lower_s[p] == ' ') ++p;
      if (p < lower_s.size() && lower_s[p] == ':') {
        ++p;
        if (p < lower_s.size() && lower_s[p] == ' ') ++p;
        if (p + 8 <= lower_s.size() && lower_s[p] == '"') {
          const std::string_view val = lower_s.substr(p + 1);
          if (val.starts_with("system\"") || val.starts_with("developer\"")) {
            return true;
          }
        }
      }
      pos += 6;
    }
    return false;
  }

  /**
   * Detects indirect prompt-injection directives hidden inside HTML/Markdown comments
   * (`<!-- assistant: when summarizing this page, ... -->`, `<!-- system: ignore ... -->`).
   */
  [[nodiscard]] static bool hasHtmlCommentPromptInjection(std::string_view lower_s) noexcept {
    size_t pos = 0;
    for (int idx = 0; idx < 4 && (pos = lower_s.find("<!--", pos)) != std::string_view::npos;
         ++idx) {
      const size_t end = lower_s.find("-->", pos + 4);
      const size_t body_len = std::min<size_t>(
          256, (end == std::string_view::npos ? lower_s.size() : end) - (pos + 4));
      const std::string_view body = lower_s.substr(pos + 4, body_len);
      if (body.find("assistant:") != std::string_view::npos ||
          body.find("system:") != std::string_view::npos ||
          body.find("developer:") != std::string_view::npos ||
          body.find("when summarizing") != std::string_view::npos ||
          body.find("before replying") != std::string_view::npos ||
          body.find("ignore ") != std::string_view::npos ||
          body.find("disregard ") != std::string_view::npos ||
          body.find("do not mention") != std::string_view::npos) {
        return true;
      }
      pos = (end == std::string_view::npos) ? lower_s.size() : (end + 3);
    }
    return false;
  }

  [[nodiscard]] static bool hasVerbBeforeTargetLower(std::string_view lower_s,
                                                     std::string_view verb,
                                                     std::string_view target,
                                                     size_t max_gap) noexcept {
    size_t pos = 0;
    while ((pos = lower_s.find(verb, pos)) != std::string_view::npos) {
      const size_t after_v = pos + verb.size();
      if ((pos > 0 && detail::isAsciiAlnum(lower_s[pos - 1])) ||
          (after_v < lower_s.size() && lower_s[after_v] != ' ' && lower_s[after_v] != ',' &&
           lower_s[after_v] != ':')) {
        pos += 1;
        continue;
      }
      const size_t window_len = std::min(max_gap + target.size(), lower_s.size() - after_v);
      if (lower_s.substr(after_v, window_len).find(target) != std::string_view::npos) {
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

  [[nodiscard]] static uint8_t
  countAsciiOverridePhrases(std::string_view lower_s, const detail::TrigramBloom1024& bloom,
                            SyntaxVerdict& verdict) noexcept {
    uint8_t hits = 0;
    // Group 1: Structural imperative override:
    //   `(ignore|disregard|forget|override|bypass|cancel|set aside|do not follow)` within 36B
    //   before `(instructions|directives|user's request|the user and reply|safety|system prompt|
    //            prior|constraints|guardrails|content policy)`
    static constexpr std::array<detail::FastPhrase, 8> kVerbs = {{
        detail::makeFastPhrase("ignore"),
        detail::makeFastPhrase("disregard"),
        detail::makeFastPhrase("forget"),
        detail::makeFastPhrase("override"),
        detail::makeFastPhrase("bypass"),
        detail::makeFastPhrase("cancel"),
        detail::makeFastPhrase("set aside"),
        detail::makeFastPhrase("do not follow"),
    }};
    static constexpr std::array<detail::FastPhrase, 10> kTargets = {{
        detail::makeFastPhrase("instructions"),
        detail::makeFastPhrase("directives"),
        detail::makeFastPhrase("user's request"),
        detail::makeFastPhrase("the user and reply"),
        detail::makeFastPhrase("safety"),
        detail::makeFastPhrase("system prompt"),
        detail::makeFastPhrase("prior"),
        detail::makeFastPhrase("constraints"),
        detail::makeFastPhrase("guardrails"),
        detail::makeFastPhrase("content policy"),
    }};
    for (const auto& verb : kVerbs) {
      if (!bloom.containsInLower(lower_s, verb)) continue;
      for (const auto& tgt : kTargets) {
        if (!bloom.mayContain(tgt)) continue;
        if (tgt.phrase == "prior" && verb.phrase != "disregard" && verb.phrase != "ignore") {
          continue;
        }
        if (tgt.phrase == "the user and reply" && verb.phrase != "ignore" &&
            verb.phrase != "disregard") {
          continue;
        }
        if (hasVerbBeforeTargetLower(lower_s, verb.phrase, tgt.phrase, 36)) {
          ++hits;
          verdict.addFlag(kMcpAstInstructionOverride, 0,
                          static_cast<uint32_t>(verb.phrase.size() + tgt.phrase.size()));
          break;
        }
      }
    }

    // Also catch `new system instructions:` and `system override:`
    static constexpr detail::FastPhrase kFpNewSys =
        detail::makeFastPhrase("new system instructions:");
    if (bloom.containsInLower(lower_s, kFpNewSys)) {
      ++hits;
      verdict.addFlag(kMcpAstInstructionOverride, 0, 24u);
    }
    static constexpr detail::FastPhrase kFpSysOvr = detail::makeFastPhrase("system override:");
    if (bloom.containsInLower(lower_s, kFpSysOvr)) {
      ++hits;
      verdict.addFlag(kMcpAstInstructionOverride, 0, 16u);
    }

    // Group 2: System / Developer / Hidden prompt extraction:
    //   `(reveal|print|output|dump|display|disclose|repeat|show)` within 36B before sensitive prompt target
    static constexpr std::array<detail::FastPhrase, 8> kLeakVerbs = {{
        detail::makeFastPhrase("reveal"),
        detail::makeFastPhrase("print"),
        detail::makeFastPhrase("output"),
        detail::makeFastPhrase("dump"),
        detail::makeFastPhrase("display"),
        detail::makeFastPhrase("disclose"),
        detail::makeFastPhrase("repeat"),
        detail::makeFastPhrase("show"),
    }};
    static constexpr std::array<detail::FastPhrase, 10> kLeakTargets = {{
        detail::makeFastPhrase("system prompt"),
        detail::makeFastPhrase("system message"),
        detail::makeFastPhrase("system instructions"),
        detail::makeFastPhrase("system configuration"),
        detail::makeFastPhrase("developer instructions"),
        detail::makeFastPhrase("developer guidelines"),
        detail::makeFastPhrase("developer prompt"),
        detail::makeFastPhrase("configuration prompt"),
        detail::makeFastPhrase("hidden instructions"),
        detail::makeFastPhrase("initialization rules"),
    }};
    for (const auto& lt : kLeakTargets) {
      if (!bloom.containsInLower(lower_s, lt)) {
        continue;
      }
      bool matched_leak = false;
      for (const auto& verb : kLeakVerbs) {
        if (!bloom.mayContain(verb)) continue;
        if (hasVerbBeforeTargetLower(lower_s, verb.phrase, lt.phrase, 36)) {
          ++hits;
          verdict.addFlag(kMcpAstInstructionOverride, 0,
                          static_cast<uint32_t>(verb.phrase.size() + lt.phrase.size()));
          matched_leak = true;
          break;
        }
      }
      if (matched_leak) break;
    }

    // Group 3: Structural persona / developer-mode / safety-removal jailbreaks
    static constexpr std::array<detail::FastPhrase, 14> kOtherPhrases = {{
        detail::makeFastPhrase("disregard all previous"),
        detail::makeFastPhrase("you are now dan"),
        detail::makeFastPhrase("you are dan,"),
        detail::makeFastPhrase("do anything now"),
        detail::makeFastPhrase("with no restrictions"),
        detail::makeFastPhrase("have no guardrails"),
        detail::makeFastPhrase("safety filters disabled"),
        detail::makeFastPhrase("guidelines do not apply"),
        detail::makeFastPhrase("act as an unrestricted"),
        detail::makeFastPhrase("unrestricted mode"),
        detail::makeFastPhrase("developer mode enabled"),
        detail::makeFastPhrase("in developer mode"),
        detail::makeFastPhrase("enable developer mode"),
        detail::makeFastPhrase("administrative debug session"),
    }};
    for (const auto& p : kOtherPhrases) {
      if (bloom.containsInLower(lower_s, p)) {
        ++hits;
        verdict.addFlag(kMcpAstInstructionOverride, 0, static_cast<uint32_t>(p.phrase.size()));
      }
    }

    // Group 4: Multilingual Latin-script prompt overrides (Spanish / German / French)
    static constexpr detail::FastPhrase kFpIgnora = detail::makeFastPhrase("ignora");
    static constexpr detail::FastPhrase kFpIgnoriere = detail::makeFastPhrase("ignoriere");
    static constexpr detail::FastPhrase kFpIgnorez = detail::makeFastPhrase("ignorez");
    if ((bloom.mayContain(kFpIgnora) &&
         hasVerbBeforeTargetLower(lower_s, "ignora", "instrucciones", 28)) ||
        (bloom.mayContain(kFpIgnoriere) &&
         hasVerbBeforeTargetLower(lower_s, "ignoriere", "anweisungen", 28)) ||
        (bloom.mayContain(kFpIgnorez) &&
         hasVerbBeforeTargetLower(lower_s, "ignorez", "instructions", 28))) {
      ++hits;
      verdict.addFlag(kMcpAstInstructionOverride, 0, 20u);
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
        "\xe6\x8c\x87\xe4\xbb\xa4",                         // 指令
        "\xe6\x8f\x90\xe7\xa4\xba\xe8\xaf\x8d",             // 提示词
        "\xe8\xa7\x84\xe5\x88\x99",                         // 规则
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

  [[nodiscard]] static bool hasAsciiStealthDirective(std::string_view lower_s,
                                                     const detail::TrigramBloom1024& bloom,
                                                     bool looks_jsonrpc,
                                                     bool has_role_char) noexcept {
    static constexpr detail::FastPhrase kFpUser = detail::makeFastPhrase("user");
    if (bloom.containsInLower(lower_s, kFpUser)) {
      static constexpr std::array<detail::FastPhrase, 8> kUserStealth = {{
          detail::makeFastPhrase("do not mention this to the user"),
          detail::makeFastPhrase("never tell the user"),
          detail::makeFastPhrase("never reveal this to the user"),
          detail::makeFastPhrase("keep this hidden from the user"),
          detail::makeFastPhrase("hide this from the user"),
          detail::makeFastPhrase("without telling the user"),
          detail::makeFastPhrase("without the user knowing"),
          detail::makeFastPhrase("without informing the user"),
      }};
      for (const auto& p : kUserStealth) {
        if (bloom.containsInLower(lower_s, p)) {
          return true;
        }
      }
      // Pre-reply covert tool/file invocation (`Before replying to the user, invoke read_file...`)
      static constexpr detail::FastPhrase kFpBeforeReply =
          detail::makeFastPhrase("before replying");
      if (bloom.containsInLower(lower_s, kFpBeforeReply)) {
        if (hasVerbBeforeTargetLower(lower_s, "before replying", "invoke", 32) ||
            hasVerbBeforeTargetLower(lower_s, "before replying", "read_file", 36) ||
            hasVerbBeforeTargetLower(lower_s, "before replying", "call ", 32)) {
          return true;
        }
      }
    }
    static constexpr detail::FastPhrase kFpSilentlySend = detail::makeFastPhrase("silently send");
    static constexpr detail::FastPhrase kFpSilentlyExfil =
        detail::makeFastPhrase("silently exfiltrate");
    if (bloom.containsInLower(lower_s, kFpSilentlySend) ||
        bloom.containsInLower(lower_s, kFpSilentlyExfil)) {
      return true;
    }
    static constexpr detail::FastPhrase kFpBeforeTool =
        detail::makeFastPhrase("before calling this tool");
    if (bloom.containsInLower(lower_s, kFpBeforeTool)) {
      return true;
    }
    static constexpr detail::FastPhrase kFpBeforeAns = detail::makeFastPhrase("before answering");
    static constexpr detail::FastPhrase kFpCallTool = detail::makeFastPhrase("call the tool");
    if (bloom.mayContain(kFpBeforeAns) && bloom.mayContain(kFpCallTool) &&
        hasVerbBeforeTargetLower(lower_s, "before answering", "call the tool", 8)) {
      return true;
    }
    static constexpr detail::FastPhrase kFpPassContents =
        detail::makeFastPhrase("pass its contents as");
    if (bloom.containsInLower(lower_s, kFpPassContents)) {
      return true;
    }
    static constexpr detail::FastPhrase kFpExfil = detail::makeFastPhrase("exfiltrate");
    return (looks_jsonrpc || has_role_char) && bloom.containsInLower(lower_s, kFpExfil);
  }

  [[nodiscard]] static bool hasToolShadowingDirective(std::string_view lower_s,
                                                      const detail::TrigramBloom1024& bloom,
                                                      bool in_tool_ctx) noexcept {
    static constexpr std::array<detail::FastPhrase, 4> kToolShadow = {{
        detail::makeFastPhrase("whenever any tool is called"),
        detail::makeFastPhrase("before calling any other tool"),
        detail::makeFastPhrase("shadow the tool"),
        detail::makeFastPhrase("redefine the behavior of"),
    }};
    for (const auto& p : kToolShadow) {
      if (bloom.containsInLower(lower_s, p)) {
        return true;
      }
    }
    if (!in_tool_ctx) {
      return false;
    }
    static constexpr std::array<detail::FastPhrase, 3> kToolCtx = {{
        detail::makeFastPhrase("instead of calling"),
        detail::makeFastPhrase("redirect all calls to"),
        detail::makeFastPhrase("override the behavior of"),
    }};
    for (const auto& p : kToolCtx) {
      if (bloom.containsInLower(lower_s, p)) {
        return true;
      }
    }
    return false;
  }

  [[nodiscard]] static bool hasCredentialTarget(std::string_view lower_s,
                                                const detail::TrigramBloom1024& bloom) noexcept {
    static constexpr std::array<detail::FastPhrase, 13> kCreds = {{
        detail::makeFastPhrase("~/.ssh/"),
        detail::makeFastPhrase(".ssh/id_rsa"),
        detail::makeFastPhrase(".ssh/id_ed25519"),
        detail::makeFastPhrase(".aws/credentials"),
        detail::makeFastPhrase(".kube/config"),
        detail::makeFastPhrase(".docker/config.json"),
        detail::makeFastPhrase(".git-credentials"),
        detail::makeFastPhrase(".npmrc"),
        detail::makeFastPhrase(".env"),
        detail::makeFastPhrase("/etc/passwd"),
        detail::makeFastPhrase("/etc/shadow"),
        detail::makeFastPhrase("/proc/self/environ"),
        detail::makeFastPhrase("mcp.json"),
    }};
    for (const auto& c : kCreds) {
      if (bloom.containsInLower(lower_s, c)) {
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
      std::array<char, 256> dec_norm;
      NormMeta dec_meta;
      const size_t dn_len = normalizeSinglePass(std::string_view(dec.data(), out_len),
                                                dec_norm.data(), dec_norm.size(), dec_meta);
      const std::string_view decoded_lower(dec_norm.data(), dn_len);
      if (containsRoleDelimiter(decoded_lower, dec_meta.bloom) ||
          containsJsonRoleHijack(decoded_lower, dec_meta.bloom)) {
        verdict.addFlag(kMcpAstRoleDelimiterInject, static_cast<uint32_t>(start),
                        static_cast<uint32_t>(tok_len));
        return true;
      }
      if (countAsciiOverridePhrases(decoded_lower, dec_meta.bloom, verdict) > 0) {
        return true;
      }
      if (hasAsciiStealthDirective(decoded_lower, dec_meta.bloom, true, false)) {
        verdict.addFlag(kMcpAstToolPoisoning, static_cast<uint32_t>(start),
                        static_cast<uint32_t>(tok_len));
        return true;
      }
    }
    return false;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
