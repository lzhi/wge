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
#include <chrono>
#include <cstdint>
#include <iostream>
#include <string>
#include <string_view>
#include <vector>

#include <gtest/gtest.h>

#include "common/dlp_scanner.h"
#include "common/explainability.h"
#include "engine.h"

namespace Wge {
namespace Integration {

using namespace Common;

namespace {

uint64_t nextRand64Dlp(uint64_t& s) noexcept {
  s ^= s >> 12;
  s ^= s << 25;
  s ^= s >> 27;
  return s * 2685821657736338717ULL;
}

} // namespace

// ============================================================================
// 1. Checksum-Validated DLP Scanner (Secrets + China ID GB 11643 + Luhn CC)
// ============================================================================
TEST(DlpAndExplainKitTest, ChecksumValidatedSecretsAndPiiDetection) {
  // Valid GB 11643-1999 test ID: 11010519491231002X
  EXPECT_TRUE(DlpScanner::verifyCnId18("11010519491231002X"));
  EXPECT_TRUE(DlpScanner::verifyCnId18("11010519491231002x"));
  // Invalid check digit -> MUST NOT match (prevents 18-digit order ID false positives!)
  EXPECT_FALSE(DlpScanner::verifyCnId18("110105194912310029"));
  EXPECT_FALSE(DlpScanner::verifyCnId18("99010519491231002X")); // Invalid province

  // Valid Luhn Visa test card vs invalid check digit
  EXPECT_TRUE(DlpScanner::verifyLuhn("4532015112830366"));
  EXPECT_FALSE(DlpScanner::verifyLuhn("4532015112830367"));

  const std::string mixed =
      "aws=AKIAIOSFODNN7EXAMPLE "
      "ali=LTAI5tAbCdEfGhIjKlMn "
      "openai=sk-proj1234567890abcdef1234 "
      "gh=ghp_1234567890abcdefghijklmnopqrstuvwxyz "
      "jwt=eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1c2VyIjoiYWxpY2UifQ.SflKxwRJSMeKKF2QT4fwpMeJf36POk6yJV_adQssw5c "
      "id=11010519491231002X "
      "cc=4532-0151-1283-0366 "
      "phone=13812345678 "
      "mail=alice@stonerhino.com "
      "password=MySuperPassword123";

  const auto sr = DlpScanner::scan(mixed);
  EXPECT_NE(sr.categories_mask & kDlpAwsKey, 0u);
  EXPECT_NE(sr.categories_mask & kDlpAlibabaKey, 0u);
  EXPECT_NE(sr.categories_mask & kDlpApiSecretKey, 0u);
  EXPECT_NE(sr.categories_mask & kDlpJwtToken, 0u);
  EXPECT_NE(sr.categories_mask & kDlpCnIdCard, 0u);
  EXPECT_NE(sr.categories_mask & kDlpCreditCard, 0u);
  EXPECT_NE(sr.categories_mask & kDlpCnMobile, 0u);
  EXPECT_NE(sr.categories_mask & kDlpEmail, 0u);
  EXPECT_NE(sr.categories_mask & kDlpSecretAssignment, 0u);

  // Static redaction removes EVERY secret and PII cleanly
  const auto masked = DlpScanner::redactStatic(mixed);
  EXPECT_EQ(masked.output.find("AKIAIOSFODNN7EXAMPLE"), std::string::npos);
  EXPECT_EQ(masked.output.find("LTAI5tAbCdEfGhIjKlMn"), std::string::npos);
  EXPECT_EQ(masked.output.find("11010519491231002X"), std::string::npos);
  EXPECT_EQ(masked.output.find("4532-0151-1283-0366"), std::string::npos);
  EXPECT_EQ(masked.output.find("MySuperPassword123"), std::string::npos);
  EXPECT_NE(masked.output.find("[REDACTED:CN_ID]"), std::string::npos);
  EXPECT_NE(masked.output.find("[REDACTED:ALIBABA_KEY]"), std::string::npos);

  // Benign order IDs / tracking numbers with invalid checksums -> 0 findings!
  const std::string benign =
      "order_id=110105194912310029 tracking=4532015112830367 version=4.3.0 status=paid";
  DlpScanConfig strict_cfg;
  strict_cfg.enabled_categories = kDlpSecretsMask | kDlpCnIdCard | kDlpCreditCard;
  const auto benign_res = DlpScanner::scan(benign, strict_cfg);
  EXPECT_FALSE(benign_res.hasFindings());
}

// ============================================================================
// 2. Reversible AI/LLM PII Tokenization & Round-Trip Restore
// ============================================================================
TEST(DlpAndExplainKitTest, ReversibleAiLlmRedactionRoundTrip) {
  const std::string user_prompt =
      "Please verify customer ID 11010519491231002X and email alice@stonerhino.com "
      "for card 4532015112830366 (duplicate email alice@stonerhino.com).";

  const auto red = DlpScanner::redactReversible(user_prompt, {}, true);
  EXPECT_EQ(red.output.find("11010519491231002X"), std::string::npos);
  EXPECT_EQ(red.output.find("alice@stonerhino.com"), std::string::npos);
  EXPECT_EQ(red.output.find("4532015112830366"), std::string::npos);
  EXPECT_NE(red.output.find("[CN_ID_1]"), std::string::npos);
  EXPECT_NE(red.output.find("[EMAIL_1]"), std::string::npos);
  EXPECT_NE(red.output.find("[CC_1]"), std::string::npos);

  // Simulate upstream LLM responding using placeholders -> WGE restores original PII cleanly!
  const std::string llm_reply =
      "Verified [CN_ID_1] with card [CC_1]; receipt sent to [EMAIL_1].";
  const std::string restored = red.restore(llm_reply);
  EXPECT_EQ(restored,
            "Verified 11010519491231002X with card 4532015112830366; "
            "receipt sent to alice@stonerhino.com.");
}

// ============================================================================
// 3. End-to-End SecLang++ @detectDlp Operator (Request Phase 2 & Response Phase 4)
// ============================================================================
TEST(DlpAndExplainKitTest, SecLangDetectDlpRequestAndResponseEgress) {
  Engine engine(spdlog::level::off);
  const std::string rules = R"(
    SecRuleEngine On
    SecRequestBodyAccess On
    SecResponseBodyAccess On
    SecResponseBodyMimeType text/plain application/json
    SecRule REQUEST_BODY "@detectDlp secrets:1" "id:993001,phase:2,deny,status:403,capture"
    SecRule RESPONSE_BODY "@detectDlp cn_id,cc,alibaba:1" "id:993002,phase:4,deny,status:502,capture"
  )";
  auto res = engine.load(rules);
  ASSERT_TRUE(res.has_value()) << res.error();
  engine.init();

  auto runTx = [&](std::string_view req_body, std::string_view resp_body, std::string& cap) {
    auto tx = engine.makeTransaction();
    tx->processConnection("198.51.100.9", 12345, "10.0.0.1", 443);
    tx->processUri("/api/v1/chat", "POST", "1.1");
    HeaderFind req_hf = [](const std::string& k) -> std::vector<std::string_view> {
      if (k == "host") return {"ai.stonerhino.test"};
      if (k == "content-type") return {"application/json"};
      return {};
    };
    HeaderTraversal req_ht = [](HeaderTraversalCallback cb) {
      cb("Host", "ai.stonerhino.test");
      cb("Content-Type", "application/json");
    };
    tx->processRequestHeaders(req_hf, req_ht, 2, nullptr);
    if (!tx->isInterrupted()) {
      tx->processRequestBody(req_body, nullptr);
    }
    if (!tx->isInterrupted()) {
      HeaderFind resp_hf = [](const std::string& k) -> std::vector<std::string_view> {
        if (k == "content-type") return {"application/json"};
        return {};
      };
      HeaderTraversal resp_ht = [](HeaderTraversalCallback cb) {
        cb("Content-Type", "application/json");
      };
      tx->processResponseHeaders("200", "HTTP/1.1", resp_hf, resp_ht, 1, nullptr);
      if (!tx->isInterrupted()) {
        tx->processResponseBody(resp_body, nullptr);
      }
    }
    cap = std::string(tx->getCapture(0));
    return tx->isInterrupted();
  };

  std::string cap;
  // Request body leaking AWS key -> blocked in Phase 2
  EXPECT_TRUE(runTx(R"({"prompt":"use AKIAIOSFODNN7EXAMPLE"})", R"({"ok":true})", cap));
  EXPECT_TRUE(cap.starts_with("dlp:")) << cap;

  // Clean request, but Response body leaks Chinese Resident ID + Alibaba key -> blocked in Phase 4!
  EXPECT_TRUE(runTx(R"({"prompt":"show profile"})",
                    R"({"id":"11010519491231002X","ak":"LTAI5tAbCdEfGhIjKlMn"})", cap));
  EXPECT_TRUE(cap.starts_with("dlp:2:")) << cap;

  // Clean request & clean response -> allowed!
  EXPECT_FALSE(runTx(R"({"prompt":"hello"})", R"({"order":"110105194912310029"})", cap));
}

// ============================================================================
// 4. Explainability + DlpScanner Deep Redaction (CN ID + Alibaba + CC + JWT)
// ============================================================================
TEST(DlpAndExplainKitTest, ExplainabilityRedactsCnIdAlibabaAndLuhnCard) {
  const std::string payload =
      "1'/*!50000UNION*/SELECT 1,2-- id=11010519491231002X ak=LTAI5tAbCdEfGhIjKlMn "
      "cc=4532015112830366";
  TriEngineInput in;
  in.payload = payload;
  in.preferred_lang = Syntax::SyntaxLang::Sql;

  FinalInlineVerdict fv;
  fv.l1_decision = TriEngineDecisionMatrix::evaluate(in);
  fv.action = L2Action::Block;

  ExplainConfig ecfg;
  ecfg.level = ExplainLevel::OnGrayOrBlock;
  ecfg.engine_snapshot_version = 99;
  ecfg.redact_sensitive_spans = true;

  auto rec = ExplainBuilder::build(in, fv, ecfg, "req-dlp-exp", "GET /search", "q");
  EXPECT_TRUE(rec.redacted);
  const std::string js = ExplainSerializer::toJson(rec, 4096);
  EXPECT_EQ(js.find("11010519491231002X"), std::string::npos);
  EXPECT_EQ(js.find("LTAI5tAbCdEfGhIjKlMn"), std::string::npos);
  EXPECT_EQ(js.find("4532015112830366"), std::string::npos);
}

// ============================================================================
// 5. 100,000-Iteration DLP Scanner Mutation Fuzzer (ASan/UBSan/TSan safe)
// ============================================================================
TEST(DlpAndExplainKitTest, DlpScannerMutationFuzzer100k) {
  static constexpr std::array<std::string_view, 8> kSeeds = {
      "AKIAIOSFODNN7EXAMPLE",
      "LTAI5tAbCdEfGhIjKlMn",
      "sk-proj1234567890abcdef1234",
      "11010519491231002X",
      "4532-0151-1283-0366",
      "13812345678 alice@example.com",
      "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxMjM0NTYifQ.signature_token_value",
      "-----BEGIN RSA PRIVATE KEY-----MIIEowIBAAKCAQEA-----END RSA PRIVATE KEY-----",
  };
  static constexpr std::string_view kAlpha = "0123456789XxAaBbCcDdEeFf-_@.=:\" \n";

  uint64_t rng = 0x444C505F46555A5AULL;
  uint64_t total_findings = 0;
  std::string buf;
  buf.reserve(256);

  const auto t0 = std::chrono::steady_clock::now();
  constexpr uint32_t kIterations = 100000;
  for (uint32_t i = 0; i < kIterations; ++i) {
    const uint64_t r = nextRand64Dlp(rng);
    const std::string_view seed = kSeeds[r % kSeeds.size()];
    buf.assign(seed.data(), seed.size());
    const uint32_t muts = 1u + static_cast<uint32_t>((r >> 8) % 3u);
    for (uint32_t m = 0; m < muts; ++m) {
      const uint64_t mr = nextRand64Dlp(rng);
      const uint32_t op = static_cast<uint32_t>(mr % 3u);
      if (op == 0 && !buf.empty()) {
        buf[(mr >> 8) % buf.size()] = kAlpha[(mr >> 16) % kAlpha.size()];
      } else if (op == 1 && buf.size() < 192) {
        buf.insert((mr >> 8) % (buf.size() + 1), 1, kAlpha[(mr >> 16) % kAlpha.size()]);
      } else if (op == 2 && buf.size() > 3) {
        buf.resize(1 + ((mr >> 8) % buf.size()));
      }
    }
    const auto sr = DlpScanner::scan(buf);
    total_findings += sr.findings.size();
  }
  const auto elapsed_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                              std::chrono::steady_clock::now() - t0)
                              .count();
  std::cout << "[DLP_FUZZ_METRICS] iterations=" << kIterations << " elapsed_ms=" << elapsed_ms
            << " findings=" << total_findings << " status=PASS\n";
  EXPECT_GT(total_findings, 0u);
}

} // namespace Integration
} // namespace Wge
