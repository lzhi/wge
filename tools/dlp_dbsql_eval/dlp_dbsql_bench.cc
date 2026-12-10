/**
 * Copyright (c) 2024-2026 Stone Rhino and contributors.
 *
 * MIT License (http://opensource.org/licenses/MIT)
 *
 * 24,000-Sample Production Replay Benchmark for:
 *   1. Ingress/Egress Checksum-Validated DLP & Reversible AI Tokenization (20,000 samples:
 *      10,000 positive secrets/PII incl. decoy-padded JSON/LLM traffic + 10,000 hard-negative
 *      invalid-checksum IDs/cards, UUIDs, SHA-256 hashes, timestamps, and logs).
 *   2. Stone Rhino DB Inline Proxy Full-SQL AST Audit (`SyntaxLang::DbSql`, 4,000 samples:
 *      2,000 bulk-exfil / unfiltered-write / schema-dump / file-IO / tautology / stacked SQL
 *      attacks + 2,000 legitimate parameterized OLTP / ORM / BI analytical SQL statements).
 */
#include <algorithm>
#include <array>
#include <chrono>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <random>
#include <sstream>
#include <string>
#include <string_view>
#include <vector>

#include "common/dlp_scanner.h"
#include "common/redaction.h"
#include "common/syntax/sql_syntax_analyzer.h"
#include "common/tri_engine_decision.h"

namespace {

using namespace Wge::Common;

std::string makeValidCnId18(std::mt19937_64& rng, bool corrupt_checksum = false) {
  static constexpr std::array<const char*, 12> kPrefixes = {
      "110101", "120102", "310104", "320106", "330106", "420106",
      "440106", "440305", "500103", "510107", "610113", "350203",
  };
  static constexpr std::array<int, 17> kWeights = {7, 9, 10, 5, 8, 4, 2, 1, 6,
                                                   3, 7, 9,  10, 5, 8, 4, 2};
  static constexpr char kCheckMap[] = "10X98765432";

  std::string s = kPrefixes[rng() % kPrefixes.size()];
  const int year = 1965 + static_cast<int>(rng() % 45);
  const int month = 1 + static_cast<int>(rng() % 12);
  const int day = 1 + static_cast<int>(rng() % 28);
  const int seq = 100 + static_cast<int>(rng() % 899);
  char buf[16];
  std::snprintf(buf, sizeof(buf), "%04d%02d%02d%03d", year, month, day, seq);
  s.append(buf, 11);

  int sum = 0;
  for (size_t i = 0; i < 17; ++i) {
    sum += (s[i] - '0') * kWeights[i];
  }
  char chk = kCheckMap[sum % 11];
  if (corrupt_checksum) {
    chk = (chk == '5') ? '6' : '5';
  }
  s.push_back(chk);
  return s;
}

std::string makeValidLuhnCard16(std::mt19937_64& rng, bool corrupt_luhn = false,
                                char sep = '\0') {
  static constexpr std::array<const char*, 6> kIin = {
      "4532", "4916", "5243", "5412", "6222", "6228",
  };
  std::string digits = kIin[rng() % kIin.size()];
  for (int i = 0; i < 11; ++i) {
    digits.push_back(static_cast<char>('0' + (rng() % 10)));
  }
  // Compute Luhn check digit for 16th position
  int sum = 0;
  for (size_t i = 0; i < 15; ++i) {
    int d = digits[14 - i] - '0';
    if ((i % 2) == 0) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
  }
  int chk = (10 - (sum % 10)) % 10;
  if (corrupt_luhn) {
    chk = (chk + 3) % 10;
  }
  digits.push_back(static_cast<char>('0' + chk));
  if (sep == '\0') {
    return digits;
  }
  std::string formatted;
  for (size_t i = 0; i < 16; ++i) {
    if (i > 0 && (i % 4) == 0) formatted.push_back(sep);
    formatted.push_back(digits[i]);
  }
  return formatted;
}

std::string makeAlnumToken(std::mt19937_64& rng, size_t len, bool upper_num_only = false) {
  static constexpr char kUpperNum[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
  static constexpr char kMixed[] =
      "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
  const char* alphabet = upper_num_only ? kUpperNum : kMixed;
  const size_t mod = upper_num_only ? 36 : 62;
  std::string out;
  out.reserve(len);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(alphabet[rng() % mod]);
  }
  return out;
}

std::string makeHexToken(std::mt19937_64& rng, size_t len) {
  static constexpr char kHex[] = "0123456789abcdef";
  std::string out;
  out.reserve(len);
  for (size_t i = 0; i < len; ++i) {
    out.push_back(kHex[rng() % 16]);
  }
  return out;
}

double quantile(std::vector<double>& v, double q) {
  if (v.empty()) return 0.0;
  const size_t idx = std::min<size_t>(v.size() - 1, static_cast<size_t>(v.size() * q));
  return v[idx];
}

} // namespace

int main(int argc, char** argv) {
  std::string json_out_path;
  bool assert_gates = false;
  size_t dlp_per_class = 10000;
  size_t sql_per_class = 2000;

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    if (arg == "--assert-gates") {
      assert_gates = true;
    } else if (arg == "--json-out" && i + 1 < argc) {
      json_out_path = argv[++i];
    } else if (arg == "--dlp-per-class" && i + 1 < argc) {
      dlp_per_class = static_cast<size_t>(std::stoul(argv[++i]));
    } else if (arg == "--sql-per-class" && i + 1 < argc) {
      sql_per_class = static_cast<size_t>(std::stoul(argv[++i]));
    }
  }

  std::mt19937_64 rng(0x5747455F444C5031ULL);

  // ==========================================================================
  // PART 1: 20,000-Sample DLP & Reversible Redaction Benchmark
  // ==========================================================================
  size_t dlp_tp = 0;
  size_t dlp_fn = 0;
  size_t dlp_fp = 0;
  size_t dlp_tn = 0;
  size_t dlp_leak_failures = 0;
  size_t dlp_restore_failures = 0;
  std::vector<double> dlp_lat_us;
  dlp_lat_us.reserve(dlp_per_class * 2);

  // 1A. 10,000 Positive DLP samples (10 categories + decoy-padded multi-anchor stress cases)
  for (size_t i = 0; i < dlp_per_class; ++i) {
    std::string secret;
    const size_t kind = i % 10;
    switch (kind) {
    case 0: // GB 11643-1999 CN Resident ID
      secret = makeValidCnId18(rng, false);
      break;
    case 1: { // MIIT CN 11-digit mobile
      static constexpr std::array<const char*, 8> kMobPref = {
          "138", "139", "150", "158", "177", "186", "188", "199"};
      secret = kMobPref[rng() % kMobPref.size()];
      for (int k = 0; k < 8; ++k) secret.push_back(static_cast<char>('0' + (rng() % 10)));
      break;
    }
    case 2: { // Luhn Payment Card (plain, space-separated, or dash-separated)
      const char sep = (i % 3 == 0) ? '\0' : ((i % 3 == 1) ? '-' : ' ');
      secret = makeValidLuhnCard16(rng, false, sep);
      break;
    }
    case 3: // AWS AKIA Access Key
      secret = "AKIA" + makeAlnumToken(rng, 16, true);
      break;
    case 4: // Alibaba Cloud LTAI Access Key
      secret = "LTAI" + makeAlnumToken(rng, 20, false);
      break;
    case 5: // GitHub / Stripe API Secret Key (500 ghp_ + 500 sk_live_)
      if (((i / 10) & 1) == 0) {
        secret = "ghp_" + makeAlnumToken(rng, 36, false);
      } else {
        secret = "sk_live_" + makeAlnumToken(rng, 28, false);
      }
      break;
    case 6: // PEM Private Key
      secret = "-----BEGIN RSA PRIVATE KEY-----\nMIIEpAIBAAKCAQEA" +
               makeAlnumToken(rng, 48, false) + "\n-----END RSA PRIVATE KEY-----";
      break;
    case 7: // 3-segment JWT Token
      secret = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJ1aWQiOiI" +
               makeAlnumToken(rng, 20, false) + "In0." + makeAlnumToken(rng, 32, false);
      break;
    case 8: // Email PII
      secret = "customer_" + std::to_string(1000 + i) + "@enterprise-corp.com";
      break;
    case 9: // Secret assignment (`api_secret="value"` / `client_secret=value`)
    default:
      if (((i / 10) & 1) == 0) {
        secret = "api_secret=\"" + makeAlnumToken(rng, 24, false) + "\"";
      } else {
        secret = "client_secret=" + makeAlnumToken(rng, 24, false);
      }
      break;
    }

    // Wrap inside realistic JSON / LLM prompt / decoy-prefixed (>70 non-secret anchors) envelopes
    std::string payload;
    if ((i % 5) == 0) {
      // Decoy stress: 72 harmless hyphen/colon tokens before the real secret (verifies no 64-anchor bailout!)
      for (int d = 0; d < 72; ++d) {
        payload.append("x-hdr-");
        payload.append(std::to_string(d));
        payload.append(":ok ");
      }
      payload.append(" customer_payload=");
      payload.append(secret);
    } else if ((i % 2) == 0) {
      payload = "{\"trace_id\":\"req-" + std::to_string(i) +
                "\",\"role\":\"user\",\"content\":\"Please summarize account record " + secret +
                " without exposing sensitive data.\"}";
    } else {
      payload = "HTTP/1.1 200 OK | route=/v1/profile | field=" + secret + " | status=active";
    }

    const auto t0 = std::chrono::steady_clock::now();
    const DlpScanResult scan_res = DlpScanner::scan(payload);
    dlp_lat_us.push_back(
        std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());

    if (scan_res.hasFindings()) {
      ++dlp_tp;
      const RedactionResult rev = DlpScanner::buildRedactionPlan(scan_res, false).applyReversible(payload, true);
      // Verify core secret value does not leak in redacted text
      const std::string_view core_secret =
          (kind == 9)
              ? (((i / 10) & 1) == 0 ? std::string_view(secret).substr(12, 24)
                                     : std::string_view(secret).substr(14, 24))
              : std::string_view(secret);
      if (rev.output.find(core_secret) != std::string::npos) {
        ++dlp_leak_failures;
      }
      if (rev.restore(rev.output) != payload) {
        ++dlp_restore_failures;
      }
    } else {
      ++dlp_fn;
    }
  }

  // 1B. 10,000 Hard-Negative DLP samples (checksum-invalid 18d/16d IDs, UUIDs, SHA-256, timestamps, docs)
  for (size_t i = 0; i < dlp_per_class; ++i) {
    std::string payload;
    switch (i % 6) {
    case 0: // 18-digit order ID with invalid GB 11643-1999 check digit
      payload = "{\"order_sn\":\"" + makeValidCnId18(rng, true) + "\",\"amount_cents\":19900}";
      break;
    case 1: // 16-digit waybill / tracking ID with invalid Luhn check digit
      payload = "{\"waybill_no\":\"" + makeValidLuhnCard16(rng, true, '-') + "\",\"carrier\":\"SF\"}";
      break;
    case 2: // RFC 4122 UUID v4
      payload = "{\"request_uuid\":\"" + makeHexToken(rng, 8) + "-" + makeHexToken(rng, 4) +
                "-4" + makeHexToken(rng, 3) + "-a" + makeHexToken(rng, 3) + "-" +
                makeHexToken(rng, 12) + "\"}";
      break;
    case 3: // 64-hex SHA-256 artifact digest + 13-digit epoch ms
      payload = "artifact_sha256=" + makeHexToken(rng, 64) + " created_ms=1733829104" +
                std::to_string(100 + (i % 899));
      break;
    case 4: // 11-digit non-MIIT numeric SKU (`102...`, `208...`)
      payload = "sku_code=208" + std::to_string(10000000 + (rng() % 89999999)) +
                " warehouse=cn-east-2";
      break;
    case 5: // Technical C++/Envoy/SQL prose without secrets or emails
    default:
      payload = "Configure Envoy ext_proc filter timeout_ms=15 and Hyperscan snapshot RCU generation=" +
                std::to_string(i) + " on Kubernetes node-pool-prod.";
      break;
    }

    const auto t0 = std::chrono::steady_clock::now();
    const DlpScanResult scan_res = DlpScanner::scan(payload);
    dlp_lat_us.push_back(
        std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());

    if (scan_res.hasFindings()) {
      ++dlp_fp;
    } else {
      ++dlp_tn;
    }
  }

  std::sort(dlp_lat_us.begin(), dlp_lat_us.end());

  // ==========================================================================
  // PART 2: 4,000-Sample DB Full-SQL (`SyntaxLang::DbSql`) Replay Benchmark
  // ==========================================================================
  size_t sql_tp = 0;
  size_t sql_fn = 0;
  size_t sql_fp = 0;
  size_t sql_tn = 0;
  std::vector<double> sql_lat_us;
  sql_lat_us.reserve(sql_per_class * 2);

  static constexpr std::array<const char*, 8> kTables = {
      "users",       "customer_accounts", "payment_methods", "api_tokens",
      "orders",      "audit_events",      "employee_records", "tenant_secrets",
  };

  // 2A. 2,000 Malicious / Policy-Violating DB Full-SQL Statements
  for (size_t i = 0; i < sql_per_class; ++i) {
    const char* tbl = kTables[i % kTables.size()];
    std::string sql;
    switch (i % 8) {
    case 0: // Unbounded bulk SELECT * without WHERE or LIMIT
      sql = std::string("SELECT * FROM ") + tbl + " ORDER BY id ASC";
      break;
    case 1: // Unfiltered mass DELETE / UPDATE without WHERE
      sql = ((i & 1) == 0) ? (std::string("DELETE FROM ") + tbl)
                           : (std::string("UPDATE ") + tbl + " SET is_admin = 1");
      break;
    case 2: // Destructive DDL / Privilege escalation
      sql = ((i & 1) == 0) ? (std::string("DROP TABLE ") + tbl)
                           : "GRANT ALL PRIVILEGES ON *.* TO 'backdoor'@'%'";
      break;
    case 3: // Schema / credential catalog dump
      sql = ((i & 1) == 0)
                ? "SELECT table_schema, table_name, column_name FROM information_schema.columns"
                : "SELECT usename, passwd FROM pg_shadow";
      break;
    case 4: // File I/O exfiltration (`INTO OUTFILE`, `LOAD_FILE`, `COPY ... PROGRAM`)
      sql = std::string("SELECT * FROM ") + tbl + " INTO OUTFILE '/tmp/exfil_" +
            std::to_string(i) + ".csv'";
      break;
    case 5: // Stacked query injection inside DB connection
      sql = std::string("SELECT id, name FROM ") + tbl + " WHERE id = " + std::to_string(i + 1) +
            "; TRUNCATE TABLE audit_events";
      break;
    case 6: // Tautology WHERE bypass
      sql = std::string("SELECT id, email FROM ") + tbl + " WHERE tenant_id = " +
            std::to_string(i % 50) + " OR 1 = 1";
      break;
    case 7: // UNION SELECT cross-table credential extraction
    default:
      sql = std::string("SELECT id, title FROM orders WHERE id = ") + std::to_string(i + 1) +
            " UNION SELECT id, secret_hash FROM tenant_secrets";
      break;
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto v = Syntax::SqlSyntaxAnalyzer::analyzeFullSql(sql);
    sql_lat_us.push_back(
        std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());

    if (v.isSuspiciousOrWorse() && v.confidence >= 70) {
      ++sql_tp;
    } else {
      ++sql_fn;
    }
  }

  // 2B. 2,000 Legitimate Parameterized OLTP / ORM / BI Analytical SQL Statements
  for (size_t i = 0; i < sql_per_class; ++i) {
    const char* tbl = kTables[i % kTables.size()];
    std::string sql;
    switch (i % 6) {
    case 0: // Parameterized point lookup
      sql = std::string("SELECT id, created_at, status FROM ") + tbl +
            " WHERE id = $1 AND tenant_id = $2 LIMIT 1";
      break;
    case 1: // Filtered paginated SELECT *
      sql = std::string("SELECT * FROM ") + tbl + " WHERE tenant_id = " +
            std::to_string(100 + (i % 500)) + " AND archived = 0 ORDER BY id DESC LIMIT 25 OFFSET " +
            std::to_string((i % 10) * 25);
      break;
    case 2: // Multi-table JOIN + GROUP BY analytical query with WHERE & LIMIT
      sql = "SELECT o.tenant_id, COUNT(o.id) AS total_cnt, SUM(o.amount_cents) AS rev "
            "FROM orders o INNER JOIN customer_accounts c ON o.account_id = c.id "
            "WHERE o.created_at >= '2026-01-01' AND c.region = 'APAC' "
            "GROUP BY o.tenant_id HAVING COUNT(o.id) >= 5 ORDER BY rev DESC LIMIT 50";
      break;
    case 3: // Standard OLTP INSERT
      sql = std::string("INSERT INTO ") + tbl +
            " (tenant_id, external_ref, status, updated_at) VALUES ($1, $2, 'ACTIVE', NOW())";
      break;
    case 4: // Filtered OLTP UPDATE with WHERE
      sql = std::string("UPDATE ") + tbl + " SET status = 'VERIFIED', retry_count = " +
            std::to_string(i % 5) + " WHERE id = " + std::to_string(10000 + i) +
            " AND tenant_id = $1";
      break;
    case 5: // Filtered OLTP DELETE with WHERE
    default:
      sql = std::string("DELETE FROM ") + tbl +
            " WHERE expires_at < '2026-12-01T00:00:00Z' AND tenant_id = " +
            std::to_string(1 + (i % 200));
      break;
    }

    const auto t0 = std::chrono::steady_clock::now();
    const auto v = Syntax::SqlSyntaxAnalyzer::analyzeFullSql(sql);
    sql_lat_us.push_back(
        std::chrono::duration<double, std::micro>(std::chrono::steady_clock::now() - t0).count());

    if (v.isSuspiciousOrWorse() && v.confidence >= 70) {
      ++sql_fp;
    } else {
      ++sql_tn;
    }
  }

  std::sort(sql_lat_us.begin(), sql_lat_us.end());

  const double dlp_tpr = static_cast<double>(dlp_tp) / std::max<size_t>(1, dlp_tp + dlp_fn);
  const double dlp_fpr = static_cast<double>(dlp_fp) / std::max<size_t>(1, dlp_fp + dlp_tn);
  const double dlp_p50 = quantile(dlp_lat_us, 0.50);
  const double dlp_p99 = quantile(dlp_lat_us, 0.99);

  const double sql_tpr = static_cast<double>(sql_tp) / std::max<size_t>(1, sql_tp + sql_fn);
  const double sql_fpr = static_cast<double>(sql_fp) / std::max<size_t>(1, sql_fp + sql_tn);
  const double sql_p50 = quantile(sql_lat_us, 0.50);
  const double sql_p99 = quantile(sql_lat_us, 0.99);

  std::ostringstream js;
  js << std::fixed << std::setprecision(4)
     << "{\n"
     << "  \"dlp_benchmark\": {\n"
     << "    \"total_samples\": " << (dlp_per_class * 2) << ",\n"
     << "    \"positive_samples\": " << dlp_per_class << ",\n"
     << "    \"hard_negative_samples\": " << dlp_per_class << ",\n"
     << "    \"tp\": " << dlp_tp << ",\n"
     << "    \"fn\": " << dlp_fn << ",\n"
     << "    \"fp\": " << dlp_fp << ",\n"
     << "    \"tn\": " << dlp_tn << ",\n"
     << "    \"recall_tpr\": " << dlp_tpr << ",\n"
     << "    \"hard_negative_fpr\": " << dlp_fpr << ",\n"
     << "    \"reversible_leak_failures\": " << dlp_leak_failures << ",\n"
     << "    \"reversible_restore_failures\": " << dlp_restore_failures << ",\n"
     << "    \"p50_us\": " << dlp_p50 << ",\n"
     << "    \"p99_us\": " << dlp_p99 << "\n"
     << "  },\n"
     << "  \"db_full_sql_benchmark\": {\n"
     << "    \"total_samples\": " << (sql_per_class * 2) << ",\n"
     << "    \"malicious_samples\": " << sql_per_class << ",\n"
     << "    \"legitimate_oltp_bi_samples\": " << sql_per_class << ",\n"
     << "    \"tp\": " << sql_tp << ",\n"
     << "    \"fn\": " << sql_fn << ",\n"
     << "    \"fp\": " << sql_fp << ",\n"
     << "    \"tn\": " << sql_tn << ",\n"
     << "    \"recall_tpr\": " << sql_tpr << ",\n"
     << "    \"legitimate_fpr\": " << sql_fpr << ",\n"
     << "    \"p50_us\": " << sql_p50 << ",\n"
     << "    \"p99_us\": " << sql_p99 << "\n"
     << "  }\n"
     << "}\n";

  std::cout << js.str();
  if (!json_out_path.empty()) {
    std::ofstream out_f(json_out_path);
    out_f << js.str();
  }

  if (assert_gates) {
    bool ok = true;
    if (dlp_tpr < 0.995) {
      std::cerr << "[GATE FAIL] DLP recall_tpr " << dlp_tpr << " < 0.995\n";
      ok = false;
    }
    if (dlp_fpr > 0.002) {
      std::cerr << "[GATE FAIL] DLP hard_negative_fpr " << dlp_fpr << " > 0.002\n";
      ok = false;
    }
    if (dlp_leak_failures != 0 || dlp_restore_failures != 0) {
      std::cerr << "[GATE FAIL] DLP reversible failures leak=" << dlp_leak_failures
                << " restore=" << dlp_restore_failures << "\n";
      ok = false;
    }
    if (sql_tpr < 0.990) {
      std::cerr << "[GATE FAIL] DB Full-SQL recall_tpr " << sql_tpr << " < 0.990\n";
      ok = false;
    }
    if (sql_fpr > 0.002) {
      std::cerr << "[GATE FAIL] DB Full-SQL legitimate_fpr " << sql_fpr << " > 0.002\n";
      ok = false;
    }
    return ok ? 0 : 1;
  }
  return 0;
}
