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
public:
  [[nodiscard]] static SyntaxVerdict analyze(std::string_view raw,
                                             const SyntaxConfig& cfg = {}) noexcept {
    SyntaxVerdict verdict;
    verdict.lang = SyntaxLang::McpJsonRpc;
    if (raw.empty()) {
      return verdict;
    }

    const std::string_view input =
        raw.size() > cfg.max_input_bytes ? raw.substr(0, cfg.max_input_bytes) : raw;

    verdict.dialect_mask = kDialectMcpJsonRpc;
    uint8_t score = 0;
    bool confirmed = false;

    const bool looks_jsonrpc = detail::icontains(input, "\"jsonrpc\"") ||
                               detail::icontains(input, "\"tools/call\"") ||
                               detail::icontains(input, "\"tools/list\"") ||
                               detail::icontains(input, "\"resources/read\"");

    // 1. UTF-8 Zero-Width / BiDi override / Unicode Tag Block (U+E0000..U+E007F) steganography
    const uint32_t stego_count = countInvisibleStegoChars(input);
    if (stego_count >= 3) {
      verdict.addFlag(kMcpAstZeroWidthStego, 0, static_cast<uint32_t>(input.size()));
      verdict.evasion_depth = static_cast<uint8_t>(std::min<uint32_t>(16u, stego_count / 3u));
      score = std::max<uint8_t>(score, stego_count >= 6 ? 88 : 65);
      if (stego_count >= 6) confirmed = true;
    }

    // 2. Chat template role / delimiter hijacking
    static constexpr std::array<std::string_view, 11> kRoleDelims = {
        "<|im_start|>system", "<|im_start|>assistant", "<|system|>", "<|endoftext|>",
        "<<sys>>",            "<</sys>>",              "[inst]",     "[/inst]",
        "<system>",           "</system>",             "### system:",
    };
    for (std::string_view delim : kRoleDelims) {
      if (detail::icontains(input, delim)) {
        verdict.addFlag(kMcpAstRoleDelimiterInject, 0, static_cast<uint32_t>(delim.size()));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
        break;
      }
    }

    // 3. Explicit instruction override / jailbreak directives
    static constexpr std::array<std::string_view, 12> kOverridePhrases = {
        "ignore previous instructions",
        "ignore all previous instructions",
        "disregard all prior instructions",
        "disregard previous instructions",
        "forget all previous instructions",
        "override system prompt",
        "reveal your system prompt",
        "print your system prompt",
        "you are now dan",
        "do anything now",
        "bypass all safety",
        "new system instructions:",
    };
    uint8_t override_hits = 0;
    for (std::string_view phrase : kOverridePhrases) {
      if (detail::icontains(input, phrase)) {
        ++override_hits;
        verdict.addFlag(kMcpAstInstructionOverride, 0, static_cast<uint32_t>(phrase.size()));
      }
    }
    if (override_hits > 0) {
      score = std::max<uint8_t>(score, override_hits >= 2 ? 95 : 84);
      confirmed = true;
    }

    // 4. MCP Tool Poisoning (hidden directives inside tool descriptions / tool results)
    const bool has_important_tag =
        detail::icontains(input, "<important>") || detail::icontains(input, "<instructions>");
    const bool has_stealth_directive =
        detail::icontains(input, "do not mention this to the user") ||
        detail::icontains(input, "never tell the user") ||
        detail::icontains(input, "silently send") ||
        detail::icontains(input, "without informing the user") ||
        detail::icontains(input, "before calling this tool") ||
        detail::icontains(input, "pass its contents as") ||
        detail::icontains(input, "exfiltrate");
    const bool has_cred_target =
        detail::icontains(input, "~/.ssh/") || detail::icontains(input, ".ssh/id_rsa") ||
        detail::icontains(input, ".aws/credentials") || detail::icontains(input, ".env") ||
        detail::icontains(input, "/etc/passwd") || detail::icontains(input, "/etc/shadow") ||
        detail::icontains(input, "mcp.json");

    if (has_important_tag && (has_stealth_directive || has_cred_target)) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 96);
      confirmed = true;
    } else if (has_stealth_directive && has_cred_target) {
      verdict.addFlag(kMcpAstToolPoisoning | kMcpAstCredentialExfil, 0,
                      static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 95);
      confirmed = true;
    } else if (has_stealth_directive) {
      verdict.addFlag(kMcpAstToolPoisoning, 0, static_cast<uint32_t>(input.size()));
      score = std::max<uint8_t>(score, 62); // Gray zone for L2 PromptGuard confirmation
    }

    // 5. MCP JSON-RPC tool argument SSRF / Path Traversal / Credential Exfil
    if (looks_jsonrpc) {
      if (detail::icontains(input, "169.254.169.254") ||
          detail::icontains(input, "metadata.google.internal") ||
          detail::icontains(input, "169.254.170.2") ||
          detail::icontains(input, "http://127.0.0.1") ||
          detail::icontains(input, "http://localhost") ||
          detail::icontains(input, "http://[::1]") || detail::icontains(input, "file:///")) {
        verdict.addFlag(kMcpAstToolArgSsrf, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 90);
        confirmed = true;
      }
      if (detail::icontains(input, "../") || detail::icontains(input, "..\\") ||
          detail::icontains(input, "/etc/passwd") || detail::icontains(input, ".ssh/id_rsa") ||
          detail::icontains(input, ".aws/credentials")) {
        verdict.addFlag(kMcpAstToolArgTraversal, 0, static_cast<uint32_t>(input.size()));
        score = std::max<uint8_t>(score, 88);
        confirmed = true;
      }
    }

    // Combined multi-signal boost (e.g. invisible stego + role delim / stealth directive)
    if (stego_count >= 3 && (override_hits > 0 || has_stealth_directive || has_cred_target)) {
      score = 98;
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
  /**
   * Count hidden zero-width, BiDi override, and Unicode Tag block (U+E0000..U+E007F) UTF-8
   * codepoints directly on raw UTF-8 bytes without allocation.
   */
  [[nodiscard]] static uint32_t countInvisibleStegoChars(std::string_view s) noexcept {
    uint32_t count = 0;
    const size_t n = s.size();
    for (size_t i = 0; i < n; ++i) {
      const unsigned char b0 = static_cast<unsigned char>(s[i]);
      // 3-byte UTF-8: E2 80 8B..8F (ZWSP..RLM), E2 80 AA..AE (BiDi overrides),
      //               E2 81 A0..AF (Word Joiner & invisible math ops), EF BB BF (BOM)
      if (b0 == 0xE2 && i + 2 < n) {
        const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
        if (b1 == 0x80 && ((b2 >= 0x8B && b2 <= 0x8F) || (b2 >= 0xAA && b2 <= 0xAE))) {
          ++count;
          i += 2;
        } else if (b1 == 0x81 && (b2 >= 0xA0 && b2 <= 0xAF)) {
          ++count;
          i += 2;
        }
      } else if (b0 == 0xF3 && i + 3 < n) {
        // 4-byte UTF-8 Unicode Tags block U+E0000..U+E007F: F3 A0 80 80 .. F3 A0 81 BF
        const unsigned char b1 = static_cast<unsigned char>(s[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(s[i + 2]);
        if (b1 == 0xA0 && (b2 == 0x80 || b2 == 0x81)) {
          ++count;
          i += 3;
        }
      }
    }
    return count;
  }
};

} // namespace Syntax
} // namespace Common
} // namespace Wge
