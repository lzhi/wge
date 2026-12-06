/**
 * Copyright (c) 2024-2026 Stone Rhino and contributors.
 *
 * MIT License (http://opensource.org/licenses/MIT)
 */
#include <chrono>
#include <cstdint>
#include <string>
#include <string_view>

#include <gtest/gtest.h>

#include "common/auto_canonicalize.h"
#include "common/dlp_scanner.h"
#include "common/l2_semantic_bridge.h"
#include "common/redaction.h"
#include "common/semantic_scorer.h"
#include "common/tri_engine_decision.h"

namespace Wge {
namespace EngineAuditTest {

using namespace Common;
using Clock = std::chrono::steady_clock;

namespace {

std::string repeatPattern(std::string_view pat, size_t target_bytes) {
  std::string out;
  out.reserve(target_bytes);
  while (out.size() + pat.size() <= target_bytes) {
    out.append(pat);
  }
  return out;
}

class AlwaysTimeoutL2Client final : public IL2SemanticClient {
public:
  L2InspectResponse inspect(const L2InspectRequest& req, uint32_t) override {
    last_payload_len = req.canonical_payload.size();
    ++calls;
    L2InspectResponse resp;
    resp.status = L2CallStatus::Timeout;
    return resp;
  }

  size_t last_payload_len{0};
  int calls{0};
};

} // namespace

// ============================================================================
// 1. DlpScanner: O(n) JWT & PEM Hardening + Exact Detection Parity
// ============================================================================
TEST(EngineAuditTest, DlpScannerJwtLinearTimeAndExactParity) {
  // Adversarial 64KB payloads that previously triggered O(n^2) ~650-850 ms stalls
  const std::string eyj_flood = repeatPattern("eyJ", 65536);
  const std::string eyj_dot_flood = repeatPattern("eyJ.", 65536);

  const auto t0 = Clock::now();
  const auto r1 = DlpScanner::scan(eyj_flood);
  const auto r2 = DlpScanner::scan(eyj_dot_flood);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();

  EXPECT_FALSE(r1.hasFindings());
  EXPECT_FALSE(r2.hasFindings());
  // Even under ASan+UBSan, two linear 64KB scans finish well under 500ms (was >1500ms at -O3).
  EXPECT_LT(elapsed_ms, 500);

  // Exact parity: valid 2-dot JWT preceded by junk dot-separated `eyJ` segments
  {
    const std::string s = "eyJjunk.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig12345678";
    const auto r = DlpScanner::scan(s);
    ASSERT_EQ(r.findings.size(), 1u);
    EXPECT_EQ(r.findings[0].category, kDlpJwtToken);
    EXPECT_EQ(r.findings[0].start, 8u);
    EXPECT_EQ(r.findings[0].end, s.size());
    EXPECT_EQ(std::string_view(s).substr(r.findings[0].start, r.findings[0].length()),
              "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig12345678");
  }
  {
    const std::string s = "eyJ1.eyJ2.eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.sig12345678";
    const auto r = DlpScanner::scan(s);
    ASSERT_EQ(r.findings.size(), 1u);
    EXPECT_EQ(r.findings[0].category, kDlpJwtToken);
    EXPECT_EQ(r.findings[0].start, 10u);
    EXPECT_EQ(r.findings[0].end, s.size());
  }
  // Short 2-dot and 1-dot runs must produce zero findings
  EXPECT_FALSE(DlpScanner::scan("eyJabc.eyJdef.g").hasFindings());
  EXPECT_FALSE(DlpScanner::scan("eyJ1234567890123456.eyJ1234567890123456").hasFindings());
}

TEST(EngineAuditTest, DlpScannerPemLinearTimeAndExactParity) {
  const std::string pem_flood = repeatPattern("-----BEGIN ", 65536);
  const std::string pem_p_flood = repeatPattern("-----BEGIN PRIVATE ", 65536);

  const auto t0 = Clock::now();
  const auto r1 = DlpScanner::scan(pem_flood);
  const auto r2 = DlpScanner::scan(pem_p_flood);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();

  EXPECT_FALSE(r1.hasFindings());
  EXPECT_FALSE(r2.hasFindings());
  EXPECT_LT(elapsed_ms, 500);

  // Valid PEM headers at exact 48-byte boundary (hdr_end - pos == 48) still match
  {
    const std::string hdr_48 = "-----BEGIN " + std::string(37, 'X') + "PRIVATE KEY-----\nMIIE\n"
                               "-----END RSA PRIVATE KEY-----";
    const auto r = DlpScanner::scan(hdr_48);
    ASSERT_EQ(r.findings.size(), 1u);
    EXPECT_EQ(r.findings[0].category, kDlpPrivateKeyPem);
    EXPECT_EQ(r.findings[0].start, 0u);
    EXPECT_EQ(r.findings[0].end, hdr_48.size());
  }
  // Header marker > 48 bytes from "-----BEGIN " must NOT match
  {
    const std::string hdr_49 = "-----BEGIN " + std::string(38, 'X') + "PRIVATE KEY-----\nMIIE";
    EXPECT_FALSE(DlpScanner::scan(hdr_49).hasFindings());
  }
}

// ============================================================================
// 2. AutoCanonicalize: Bounded Scan on Large Trigger/NUL/Entity Floods + Parity
// ============================================================================
TEST(EngineAuditTest, AutoCanonicalizeBoundedScanAndParity) {
  const std::string big_1trig = "%20" + std::string(4 * 1024 * 1024, 'A');
  const std::string big_nuls = "%20" + std::string(4 * 1024 * 1024, '\0');
  const std::string big_zeros = "&#" + std::string(4 * 1024 * 1024, '0') + "60;";

  const auto t0 = Clock::now();
  const auto r_trig = AutoCanonicalize::canonicalize(big_1trig);
  const auto r_nuls = AutoCanonicalize::canonicalize(big_nuls);
  const auto r_zeros = AutoCanonicalize::canonicalize(big_zeros);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();

  EXPECT_TRUE(r_trig.modified());
  EXPECT_TRUE(r_trig.truncated_);
  EXPECT_TRUE(r_trig.hasFlag(kCanonicalizeFlagTruncated));
  EXPECT_EQ(r_trig.view().size(), 65536u);
  EXPECT_EQ(r_trig.view()[0], ' ');
  EXPECT_EQ(r_trig.view()[1], 'A');

  EXPECT_TRUE(r_nuls.modified());
  EXPECT_TRUE(r_nuls.truncated_);
  EXPECT_TRUE(r_nuls.hasFlag(kCanonicalizeFlagNullStripped));
  EXPECT_TRUE(r_nuls.hasFlag(kCanonicalizeFlagTruncated));
  EXPECT_EQ(r_nuls.view(), " ");

  EXPECT_TRUE(r_zeros.truncated_);
  EXPECT_TRUE(r_zeros.hasFlag(kCanonicalizeFlagTruncated));
  EXPECT_LT(elapsed_ms, 500);

  // Normal NUL-stripping, overlong UTF-8, and tiny output caps retain exact parity
  {
    const std::string scattered_nul = std::string("etc/pass") + std::string("\0\0\0", 3) + "wd%00.png";
    const auto r = AutoCanonicalize::canonicalize(scattered_nul);
    EXPECT_TRUE(r.modified());
    EXPECT_FALSE(r.truncated_);
    EXPECT_EQ(r.view(), "etc/passwd.png");
    EXPECT_TRUE(r.hasFlag(kCanonicalizeFlagNullStripped));
  }
  {
    // Literal non-decoding trigger right at the output cap boundary
    CanonicalizeConfig cfg;
    cfg.max_output_bytes = 2;
    const auto r = AutoCanonicalize::canonicalize("%20%z", cfg);
    EXPECT_TRUE(r.modified());
    EXPECT_TRUE(r.truncated_);
    EXPECT_EQ(r.view(), " %");
  }
  {
    // Depth limit flag accuracy preserved
    CanonicalizeConfig cfg;
    cfg.max_depth = 3;
    const auto r = AutoCanonicalize::canonicalize("%252525253c", cfg);
    EXPECT_EQ(r.layers_decoded_, 3u);
    EXPECT_TRUE(r.hasFlag(kCanonicalizeFlagDepthLimitHit));
    EXPECT_FALSE(r.truncated_);
  }
}

// ============================================================================
// 3. SemanticScorer: O(n) Comment/FROM/Subshell Hardening + Exact Parity
// ============================================================================
TEST(EngineAuditTest, SemanticScorerLinearTimeAndExactParity) {
  const std::string sqli_unclosed = repeatPattern(";/*", 16384);
  const std::string sqli_closed_end = sqli_unclosed.substr(0, 16380) + "*/";
  const std::string sqli_chained = ";" + repeatPattern("/*;/* */", 16380);
  const std::string sqli_chained_unclosed_tail = ";" + repeatPattern("/*;/* */", 16384);
  const std::string sqli_or_cmt = repeatPattern("or /* ", 16380) + "=";
  const std::string sqli_or_paren_cmt = repeatPattern("or (/* ", 16380) + "=";
  const std::string sqli_or_lhs_cmt = repeatPattern("or 1 /* ", 16380) + "=";
  const std::string sqli_or_cmp_cmt = repeatPattern("or 1 = /* ", 16380);
  const std::string sqli_select_from_cmt = repeatPattern("select a from /* ", 16380);
  const std::string sqli_selects = repeatPattern("select ", 16370) + "from";
  const std::string cmd_unclosed = repeatPattern("$(", 16384);
  const std::string cmd_end_rp = cmd_unclosed.substr(0, 16382) + ")";

  const auto t0 = Clock::now();
  (void)SemanticScorer::score(sqli_unclosed);
  (void)SemanticScorer::score(sqli_closed_end);
  (void)SemanticScorer::score(sqli_chained);
  (void)SemanticScorer::score(sqli_chained_unclosed_tail);
  (void)SemanticScorer::score(sqli_or_cmt);
  (void)SemanticScorer::score(sqli_or_paren_cmt);
  (void)SemanticScorer::score(sqli_or_lhs_cmt);
  (void)SemanticScorer::score(sqli_or_cmp_cmt);
  (void)SemanticScorer::score(sqli_select_from_cmt);
  (void)SemanticScorer::score(sqli_selects);
  (void)SemanticScorer::score(cmd_unclosed);
  (void)SemanticScorer::score(cmd_end_rp);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();

  // Was >190ms at -O3 across these payloads; strictly O(n) completes in a few ms even under ASan.
  EXPECT_LT(elapsed_ms, 500);

  // Exact detection parity on chained comments, union/bool/stacked SQLi, and nested subshells
  {
    const auto r = SemanticScorer::score("1;/*c1*//*c2*/DROP TABLE users");
    EXPECT_NE(r.sqli.signals_mask & kSqliSignalStackedQuery, 0u);
    EXPECT_GE(r.sqli.score, 55u);
  }
  {
    const auto r = SemanticScorer::score("; /*;/* *//*;/* */DROP TABLE users");
    EXPECT_NE(r.sqli.signals_mask & kSqliSignalStackedQuery, 0u);
    EXPECT_GE(r.sqli.score, 55u);
  }
  {
    const auto r = SemanticScorer::score("' UNION/*a*//*b*/SELECT password FROM users--");
    EXPECT_NE(r.sqli.signals_mask & kSqliSignalUnionSelect, 0u);
    EXPECT_NE(r.sqli.signals_mask & kSqliSignalCommentSyntax, 0u);
    EXPECT_GE(r.sqli.score, 90u);
  }
  {
    const auto r = SemanticScorer::score("1 OR/*c*/1=1");
    EXPECT_NE(r.sqli.signals_mask & kSqliSignalBooleanTautology, 0u);
    EXPECT_GE(r.sqli.score, 70u);
  }
  {
    const auto r = SemanticScorer::score("$(notacmd)$(id)");
    EXPECT_NE(r.cmd_injection.signals_mask & kCmdSignalSubshell, 0u);
    EXPECT_GE(r.cmd_injection.score, 75u);
  }
  // Exact 80-byte SELECT ... FROM boundary parity
  {
    const std::string within80 = "SELECT " + std::string(78, 'a') + " FROM users;";
    const std::string over80 = "SELECT " + std::string(82, 'a') + " FROM users;";
    EXPECT_NE(SemanticScorer::score(within80).sqli.signals_mask & kSqliSignalClauseStructure, 0u);
    EXPECT_EQ(SemanticScorer::score(over80).sqli.signals_mask & kSqliSignalClauseStructure, 0u);
  }
}

// ============================================================================
// 4. RedactionPlan: O(n) Reversible Token Allocation & Collision Safety
// ============================================================================
TEST(EngineAuditTest, RedactionPlanReversibleLinearTimeAndCollisionSafety) {
  std::string body;
  body.reserve(65536);
  for (int i = 1; i <= 4000; ++i) {
    body += "[EMAIL_" + std::to_string(i) + "]";
  }
  for (int i = 0; i < 64; ++i) {
    body += " user" + std::to_string(i) + "@example.com";
  }

  const auto t0 = Clock::now();
  const auto rr = DlpScanner::redactReversible(body, {}, true);
  const auto elapsed_ms =
      std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();

  EXPECT_LT(elapsed_ms, 500);
  EXPECT_EQ(rr.token_to_original.size(), 64u);
  EXPECT_NE(rr.output.find("[EMAIL_4001]"), std::string::npos);
  EXPECT_EQ(rr.restore(rr.output), body);

  // Nested bracket literal `[outer[EMAIL_1]]` must not collide with allocated placeholder
  {
    const std::string nested = "[outer[EMAIL_1]] contact alice@example.com";
    const auto res = DlpScanner::redactReversible(nested, {}, true);
    EXPECT_NE(res.output.find("[EMAIL_2]"), std::string::npos);
    EXPECT_EQ(res.token_to_original.count("[EMAIL_1]"), 0u);
    EXPECT_EQ(res.restore(res.output), nested);
  }

  // Custom category containing brackets falls back cleanly without collision
  {
    const std::string custom = "literal [A[B]_1] secret=TOPSECRET";
    RedactionPlan plan;
    plan.addSpan(24, 33, "A[B]", 10);
    const auto res = plan.applyReversible(custom, true);
    EXPECT_NE(res.output.find("[A[B]_2]"), std::string::npos);
    EXPECT_EQ(res.restore(res.output), custom);
  }
}

// ============================================================================
// 5. L2GrayZoneDispatcher: shadow_mode Honored Under FailClosed + Bounded L2 Input
// ============================================================================
TEST(EngineAuditTest, L2DispatcherShadowModeNeverBlocksOnFailClosedFallback) {
  L2DispatcherConfig cfg;
  cfg.failure_policy = L2FailurePolicy::FailClosed;
  cfg.failure_threshold = 1;
  cfg.cooldown_ms = 10000;
  cfg.max_candidate_bytes = 512;

  TriEngineInput in;
  in.payload = "normal customer comment";
  in.field_type = FieldType::FreeText;
  in.rule_anomaly_score = 90; // Anti-FP keeps score in GrayZone -> L2 escalation
  in.shadow_mode = true;

  // Case A: nullptr client
  {
    L2GrayZoneDispatcher disp(nullptr, nullptr, cfg);
    const auto v = disp.adjudicate(in, "req-1", "/r", "body", {}, 1000);
    EXPECT_TRUE(v.escalated_to_l2);
    EXPECT_TRUE(v.l2_fallback_used);
    EXPECT_TRUE(v.async_mirror_audit);
    EXPECT_EQ(v.l2_response.status, L2CallStatus::Unavailable);
    EXPECT_EQ(v.action, L2Action::Allow);
  }

  // Case B: Timeout + subsequent CircuitOpen under shadow_mode=true vs shadow_mode=false
  {
    AlwaysTimeoutL2Client client;
    L2GrayZoneDispatcher disp(&client, nullptr, cfg);

    // 1st call: Timeout trips circuit; shadow_mode=true MUST still Allow
    const auto v1 = disp.adjudicate(in, "req-2", "/r", "body", {}, 2000);
    EXPECT_EQ(v1.l2_response.status, L2CallStatus::Timeout);
    EXPECT_EQ(v1.action, L2Action::Allow);
    EXPECT_TRUE(v1.async_mirror_audit);

    // 2nd call: CircuitOpen; shadow_mode=true MUST still Allow
    const auto v2 = disp.adjudicate(in, "req-3", "/r", "body", {}, 2500);
    EXPECT_EQ(v2.l2_response.status, L2CallStatus::CircuitOpen);
    EXPECT_EQ(v2.action, L2Action::Allow);

    // 3rd call: shadow_mode=false MUST enforce FailClosed Block
    TriEngineInput live_in = in;
    live_in.shadow_mode = false;
    const auto v3 = disp.adjudicate(live_in, "req-4", "/r", "body", {}, 2600);
    EXPECT_EQ(v3.l2_response.status, L2CallStatus::CircuitOpen);
    EXPECT_EQ(v3.action, L2Action::Block);
  }

  // Case C: Multi-MB gray-zone payload is bounded before canonicalizing for L2
  {
    AlwaysTimeoutL2Client client;
    L2GrayZoneDispatcher disp(&client, nullptr, cfg);
    std::string huge = "%20" + std::string(2 * 1024 * 1024, '\0');
    TriEngineInput big_in = in;
    big_in.payload = huge;
    const auto t0 = Clock::now();
    const auto v = disp.adjudicate(big_in, "req-big", "/r", "body", {}, 3000);
    const auto elapsed_ms =
        std::chrono::duration_cast<std::chrono::milliseconds>(Clock::now() - t0).count();
    EXPECT_EQ(v.action, L2Action::Allow);
    EXPECT_LE(client.last_payload_len, cfg.max_candidate_bytes);
    EXPECT_LT(elapsed_ms, 500);
  }
}

} // namespace EngineAuditTest
} // namespace Wge
