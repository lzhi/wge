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
#include <array>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "common/auto_canonicalize.h"
#include "common/dlp_scanner.h"
#include "common/semantic_scorer.h"

namespace Wge {
namespace Wave5PerfOptTest {

using namespace Common;

// ============================================================================
// 1. AutoCanonicalize: Overlong UTF-8 LFI Unwrapping & Zero-Alloc Fast Paths
// ============================================================================
TEST(Wave5PerfOptTest, AutoCanonicalizeOverlongUtf8AndZeroAllocBenign) {
  // Single-, double-, and triple-encoded 2-byte overlong UTF-8 '/' (%c0%af)
  {
    const auto r1 = AutoCanonicalize::canonicalize("..%c0%af..%c0%afetc/passwd");
    EXPECT_TRUE(r1.modified());
    EXPECT_EQ(r1.view(), "../../etc/passwd");
    EXPECT_TRUE(r1.hasFlag(kCanonicalizeFlagOverlongUtf8));
    EXPECT_TRUE(r1.hasFlag(kCanonicalizeFlagUrlDecoded));
    EXPECT_TRUE(r1.hasFlag(kCanonicalizeFlagMultiLayer));

    const auto r2 = AutoCanonicalize::canonicalize("..%25c0%25af..%25c0%25afetc%2Fpasswd");
    EXPECT_TRUE(r2.modified());
    EXPECT_EQ(r2.view(), "../../etc/passwd");
    EXPECT_TRUE(r2.hasFlag(kCanonicalizeFlagOverlongUtf8));
    EXPECT_TRUE(r2.hasFlag(kCanonicalizeFlagMultiLayer));

    const auto r3 = AutoCanonicalize::canonicalize("..%2525c0%2525af..%2525c0%2525afetc%252Fpasswd");
    EXPECT_TRUE(r3.modified());
    EXPECT_EQ(r3.view(), "../../etc/passwd");
    EXPECT_TRUE(r3.hasFlag(kCanonicalizeFlagOverlongUtf8));
  }

  // 3-byte (%e0%80%af) and 4-byte (%f0%80%80%af) overlong UTF-8 slash + backslash (%c1%9c) + dot (%c0%ae)
  {
    const auto r3b = AutoCanonicalize::canonicalize("..%e0%80%af..%e0%80%afetc/passwd");
    EXPECT_EQ(r3b.view(), "../../etc/passwd");
    EXPECT_TRUE(r3b.hasFlag(kCanonicalizeFlagOverlongUtf8));

    const auto r3b2 = AutoCanonicalize::canonicalize("..%25e0%2580%25af..%25e0%2580%25afetc/passwd");
    EXPECT_EQ(r3b2.view(), "../../etc/passwd");
    EXPECT_TRUE(r3b2.hasFlag(kCanonicalizeFlagOverlongUtf8));

    const auto r4b = AutoCanonicalize::canonicalize("..%f0%80%80%af..%f0%80%80%afetc/passwd");
    EXPECT_EQ(r4b.view(), "../../etc/passwd");
    EXPECT_TRUE(r4b.hasFlag(kCanonicalizeFlagOverlongUtf8));

    const auto rbs = AutoCanonicalize::canonicalize("..%c1%9c..%c1%9cwindows%c1%9cwin.ini");
    EXPECT_EQ(rbs.view(), R"(..\..\windows\win.ini)");
    EXPECT_TRUE(rbs.hasFlag(kCanonicalizeFlagOverlongUtf8));

    const auto rdot = AutoCanonicalize::canonicalize("%c0%ae%c0%ae%c0%afetc%c0%afpasswd");
    EXPECT_EQ(rdot.view(), "../etc/passwd");
    EXPECT_TRUE(rdot.hasFlag(kCanonicalizeFlagOverlongUtf8));

    // Overlong NUL (%c0%80) is stripped cleanly
    const auto rnul = AutoCanonicalize::canonicalize("etc/passwd%c0%80.png");
    EXPECT_EQ(rnul.view(), "etc/passwd.png");
    EXPECT_TRUE(rnul.hasFlag(kCanonicalizeFlagOverlongUtf8));
    EXPECT_TRUE(rnul.hasFlag(kCanonicalizeFlagNullStripped));
  }

  // Config disable preserves raw overlong bytes
  {
    CanonicalizeConfig cfg;
    cfg.decode_overlong_utf8 = false;
    const auto r = AutoCanonicalize::canonicalize("..\xc0\xaf""etc/passwd", cfg);
    EXPECT_FALSE(r.modified());
    EXPECT_FALSE(r.hasFlag(kCanonicalizeFlagOverlongUtf8));
  }

  // Valid UTF-8 (CJK, Euro, Thai 0xE0 0xB8, Emoji 0xF0 0x9F) MUST remain zero-alloc untouched!
  const std::vector<std::string> valid_utf8 = {
      "Normal plain text 12345 with Euro \xE2\x82\xAC and ASCII",
      "Chinese review: \xe8\xbf\x99\xe4\xb8\xaa\xe4\xba\xa7\xe5\x93\x81\xe7\x9a\x84\xe6\x80\xa7\xe8\x83\xbd\xe9\x9d\x9e\xe5\xb8\xb8\xe7\xa8\xb3\xe5\xae\x9a\xef\xbc\x81",
      "Thai lead E0: \xE0\xB8\x81\xE0\xB8\x82\xE0\xB8\x83 and Emoji lead F0: \xF0\x9F\x98\x80 ok",
  };
  for (const auto& s : valid_utf8) {
    const auto r = AutoCanonicalize::canonicalize(s);
    EXPECT_FALSE(r.modified()) << s;
    EXPECT_EQ(r.view().data(), s.data());
    EXPECT_EQ(r.flags_, kCanonicalizeFlagNone);
  }

  // Literal non-decoding triggers ('&', '%', '\') across all 16-byte SIMD alignments stay zero-alloc
  for (size_t pad = 0; pad < 24; ++pad) {
    const std::string q = std::string(pad, 'a') + "&tab=overview&filter=active&locale=en_US&x=50%&";
    const auto r = AutoCanonicalize::canonicalize(q);
    EXPECT_FALSE(r.modified()) << "pad=" << pad;
    EXPECT_EQ(r.view().data(), q.data());
    EXPECT_EQ(r.layers_decoded_, 0u);
  }

  // Trailing literal trigger after an earlier decoded trigger must not be dropped
  {
    const auto r = AutoCanonicalize::canonicalize("hello%20world&");
    EXPECT_TRUE(r.modified());
    EXPECT_EQ(r.view(), "hello world&");
  }
}

// ============================================================================
// 2. SemanticScorer: Overlong UTF-8 LFI Recall, Parity & Zero-FP Guard
// ============================================================================
TEST(Wave5PerfOptTest, SemanticScorerOverlongLfiParityAndZeroFp) {
  const std::vector<std::string_view> overlong_lfi = {
      "..%c0%af..%c0%afetc/passwd",
      "..%25c0%25af..%25c0%25afetc%2Fpasswd",
      "..%2525c0%2525af..%2525c0%2525afetc%252Fpasswd",
      "..%e0%80%af..%e0%80%afetc/passwd",
      "..%25e0%2580%25af..%25e0%2580%25afetc/passwd",
      "..%c1%9c..%c1%9cwindows%c1%9cwin.ini",
      "etc%c0%afpasswd",
  };
  for (std::string_view p : overlong_lfi) {
    const auto r = SemanticScorer::score(p);
    EXPECT_GE(r.path_traversal.score, 90u) << "Missed overlong LFI: " << p;
    EXPECT_EQ(r.top_category, ThreatCategory::PathTraversal) << p;
    EXPECT_NE(r.path_traversal.signals_mask & kPathSignalObfuscatedTraversal, 0u) << p;
  }

  // Overlong UTF-8 XSS must score as XSS without falsely firing PathTraversal
  {
    const auto r = SemanticScorer::score("%c0%bcscript%c0%bealert(1)%c0%bc/script%c0%be");
    EXPECT_GE(r.xss.score, 90u);
    EXPECT_EQ(r.top_category, ThreatCategory::Xss);
    EXPECT_EQ(r.path_traversal.score, 0u);
  }

  // SQLi paren-function priority & word-boundary parity
  {
    const auto r_benign = SemanticScorer::score("The cat fell asleep(quietly) near database_name");
    EXPECT_EQ(r_benign.sqli.score, 0u);

    const auto r_prio = SemanticScorer::score("1' AND database()=1 AND sleep(5)--");
    EXPECT_GE(r_prio.sqli.score, 90u);
    EXPECT_NE(r_prio.sqli.signals_mask & kSqliSignalSqlFunction, 0u);
    // sleep( has higher priority than database() in kParenFuncs
    bool saw_sleep_span = false;
    for (const auto& sp : r_prio.sqli.evidence_spans) {
      if (sp.signal_bit == kSqliSignalSqlFunction && sp.length == 6) {
        saw_sleep_span = true;
      }
    }
    EXPECT_TRUE(saw_sleep_span);
  }

  // XSS single-sink deduplication vs multi-sink escalation
  {
    const auto dup_sink = SemanticScorer::score("Use alert(1) and alert(2) for debugging");
    EXPECT_LE(dup_sink.xss.score, 20u);

    const auto two_sinks = SemanticScorer::score("alert(1); eval(x)");
    EXPECT_GE(two_sinks.xss.score, 35u);

    const auto obf_scheme = SemanticScorer::score("java\tscript:alert(1)");
    EXPECT_GE(obf_scheme.xss.score, 75u);
    EXPECT_NE(obf_scheme.xss.signals_mask & kXssSignalDangerousUri, 0u);
  }

  // Path wrapper scheme single-pass "://" matcher parity
  for (std::string_view w : {"php://filter/resource=x", "php://input", "php://stdin",
                             "expect://id", "file:///etc/passwd", "phar://a.phar",
                             "zip://a.zip#x", "gopher://127.0.0.1:6379/_INFO"}) {
    const auto r = SemanticScorer::score(w);
    EXPECT_GE(r.path_traversal.score, 75u) << "Missed wrapper: " << w;
    EXPECT_NE(r.path_traversal.signals_mask & kPathSignalWrapperScheme, 0u) << w;
  }

  // Benign corpus must maintain 0% FP (< 25)
  static constexpr std::array<std::string_view, 8> kBenign = {
      "Please select a plan from the menu and update your profile settings.",
      R"({"user":"alice","role":"engineer","page":2,"limit":50,"sort":"created_at"})",
      "std::vector<int> values = {1, 2, 3}; // compute median latency",
      "https://docs.example.com/v2/api/reference?section=auth&lang=en",
      "Mozilla/5.0 (Macintosh; Intel Mac OS X 10_15_7) AppleWebKit/537.36",
      "Order #4821 shipped via UPS; estimated delivery 2026-12-10.",
      "Compare Redis LRU eviction policies with LFU for caching user sessions.",
      "id=49281&tab=overview&filter=active&locale=en_US",
  };
  for (std::string_view s : kBenign) {
    const auto r = SemanticScorer::score(s);
    EXPECT_LT(r.max_score, 25u) << "FP on benign: " << s;
  }
}

// ============================================================================
// 3. DlpScanner: Exact Byte-Offset Parity Across All 16 SIMD Alignments
// ============================================================================
TEST(Wave5PerfOptTest, DlpExactByteOffsetsAcrossAllAlignmentsAndCategories) {
  struct SecretCase {
    DlpCategory cat;
    std::string_view prefix;
    std::string_view secret;
    std::string_view suffix;
    bool checksum;
  };
  const std::vector<SecretCase> cases = {
      {kDlpAwsKey, "aws=", "AKIAIOSFODNN7EXAMPLE", " ok", false},
      {kDlpAwsKey, "tmp=", "ASIAIOSFODNN7EXAMPLE", ";", false},
      {kDlpAlibabaKey, "ali=", "LTAI5tAbCdEfGhIjKlMn", " ", false},
      {kDlpApiSecretKey, "k=", "sk-proj1234567890abcdef1234", "\"", false},
      {kDlpApiSecretKey, "g=", "ghp_1234567890abcdefghijklmnopqrstuvwxyz", " ", false},
      {kDlpApiSecretKey, "o=", "gho_1234567890abcdefghijklmnopqrstuvwxyz", " ", false},
      {kDlpApiSecretKey, "p=", "github_pat_1234567890abcdefghijklmnop", " ", false},
      {kDlpApiSecretKey, "s=", "xoxb-123456789012-123456789012-abcdefgh", " ", false},
      {kDlpApiSecretKey, "u=", "xoxp-123456789012-123456789012-abcdefgh", " ", false},
      {kDlpApiSecretKey, "c=", "AIzaSyDaGmWKa4JsXZ-HjGw7ISLn_3namBGqeQe", " ", false},
      {kDlpJwtToken, "jwt=",
       "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWxpY2UifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c",
       "&q=1", false},
      {kDlpCnIdCard, "id=", "11010519491231002X", " ", true},
      {kDlpCreditCard, "cc=", "4532-0151-1283-0366", " ", true},
      {kDlpCreditCard, "mc=", "2221000000000009", " ", true},
      {kDlpCnMobile, "tel=", "13812345678", " ", false},
      {kDlpEmail, "to:", "alice.ops@stonerhino.com", ">", false},
      {kDlpSecretAssignment, "password=", "MySuperPassword123", "&ok=1", false},
      {kDlpSecretAssignment, R"({"password":")", R"(abc\"secret123)", R"("})", false},
      {kDlpPrivateKeyPem, "key=",
       "-----BEGIN EC PRIVATE KEY-----\nMIIEowIBAAKCAQEA\n-----END EC PRIVATE KEY-----", " end",
       false},
  };

  for (const auto& tc : cases) {
    // Test every alignment offset 0..15 across 16-byte SSE2 / 8-byte SWAR chunk boundaries
    for (size_t pad = 0; pad < 16; ++pad) {
      std::string payload(pad, ' ');
      payload += tc.prefix;
      const size_t expected_start = payload.size();
      payload += tc.secret;
      const size_t expected_end = payload.size();
      payload += tc.suffix;

      DlpScanConfig cfg;
      cfg.enabled_categories = tc.cat;
      const auto res = DlpScanner::scan(payload, cfg);
      ASSERT_EQ(res.findings.size(), 1u)
          << "cat=" << static_cast<uint32_t>(tc.cat) << " pad=" << pad << " payload=" << payload;
      EXPECT_EQ(res.findings[0].category, tc.cat);
      EXPECT_EQ(res.findings[0].start, expected_start) << "pad=" << pad << " secret=" << tc.secret;
      EXPECT_EQ(res.findings[0].end, expected_end) << "pad=" << pad << " secret=" << tc.secret;
      EXPECT_EQ(res.findings[0].checksum_verified, tc.checksum);
      EXPECT_EQ(std::string_view(payload).substr(res.findings[0].start, res.findings[0].length()),
                tc.secret);
    }
  }

  // Benign JSON blob (4KB) must produce zero findings
  std::string benign_4kb = "{\"items\":[";
  for (int id = 1000; benign_4kb.size() < 4096; ++id) {
    if (id > 1000) benign_4kb.push_back(',');
    benign_4kb += "{\"id\":" + std::to_string(id) +
                  ",\"title\":\"Quarterly revenue summary\",\"status\":\"active\","
                  "\"region\":\"us-west-2\",\"score\":98.4,"
                  "\"notes\":\"All systems nominal; order=110105194912310029 track=4532015112830367.\"}";
  }
  benign_4kb += "]}";
  EXPECT_FALSE(DlpScanner::scan(benign_4kb).hasFindings());

  // Reversible redaction round-trip on multi-PII prompt
  const std::string prompt =
      "Check 11010519491231002X, 4532-0151-1283-0366, 13812345678, alice@stonerhino.com";
  const auto red = DlpScanner::redactReversible(prompt, {}, true);
  EXPECT_EQ(red.output.find("11010519491231002X"), std::string::npos);
  EXPECT_EQ(red.output.find("4532-0151-1283-0366"), std::string::npos);
  EXPECT_EQ(red.output.find("13812345678"), std::string::npos);
  EXPECT_EQ(red.output.find("alice@stonerhino.com"), std::string::npos);
  EXPECT_EQ(red.restore(red.output), prompt);
}

} // namespace Wave5PerfOptTest
} // namespace Wge
