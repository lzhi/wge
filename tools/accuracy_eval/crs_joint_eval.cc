/*
 * Joint accuracy & false-positive evaluator: Real OWASP CRS v4.3.0 (via libwge.a)
 * vs. Standalone WGE Tri-Engine vs. Combined CRS + WGE Tri-Engine + Anti-FP.
 *
 * Build (under `flock /tmp/wge_build.lock`):
 *   VCPKG=build/release/vcpkg_installed/x64-linux
 *   g++ -std=c++23 -O3 -DNDEBUG -fPIC -fno-gnu-unique -pthread \
 *     -Isrc -isystem "$VCPKG/include" -isystem "$VCPKG/include/antlr4-runtime" \
 *     tools/accuracy_eval/crs_joint_eval.cc build/release/src/libwge.a \
 *     "$VCPKG/lib/libpcre2-8.a" -lhs "$VCPKG/lib/libinjection.a" \
 *     "$VCPKG/lib/libxml2.a" "$VCPKG/lib/libantlr4-runtime.a" \
 *     "$VCPKG/lib/libre2.a" "$VCPKG/lib/libfmt.a" "$VCPKG/lib/libz.a" \
 *     -Wl,--start-group "$VCPKG"/lib/libabsl_*.a -Wl,--end-group \
 *     -ldl -lm -lrt -o /tmp/crs_joint_eval
 *
 * Run:
 *   /tmp/crs_joint_eval <heldout.tsv> [--repo-root .] [--threads 2] [--tsv-out out.tsv]
 */

#include <algorithm>
#include <atomic>
#include <cctype>
#include <charconv>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <fstream>
#include <iomanip>
#include <iostream>
#include <map>
#include <memory>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <vector>

#include "common/tri_engine_decision.h"
#include "engine.h"
#include "transaction.h"

namespace {

using namespace Wge::Common;

constexpr uint8_t normalizeCrsAnomalyScore(int64_t raw_crs_score, int64_t crs_threshold = 5,
                                           uint8_t wge_block_threshold = 70) noexcept {
  if (raw_crs_score <= 0) {
    return 0;
  }
  const int64_t eff_thresh = std::max<int64_t>(1, crs_threshold);
  if (raw_crs_score < eff_thresh) {
    const int64_t scaled =
        (raw_crs_score * static_cast<int64_t>(wge_block_threshold)) / eff_thresh;
    return static_cast<uint8_t>(
        std::clamp<int64_t>(scaled, 1, static_cast<int64_t>(wge_block_threshold) - 1));
  }
  const int64_t base = std::min<int64_t>(100, static_cast<int64_t>(wge_block_threshold) + 5);
  const int64_t extra = (raw_crs_score - eff_thresh) * 2;
  return static_cast<uint8_t>(
      std::clamp<int64_t>(base + extra, static_cast<int64_t>(wge_block_threshold), 100));
}

std::string unhex(std::string_view h) {
  std::string out;
  out.reserve(h.size() / 2);
  auto nib = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return 0;
  };
  for (size_t i = 0; i + 1 < h.size(); i += 2) {
    out.push_back(static_cast<char>((nib(h[i]) << 4) | nib(h[i + 1])));
  }
  return out;
}

FieldType parseField(std::string_view f) {
  if (f == "free") return FieldType::FreeText;
  if (f == "code") return FieldType::CodeOrPrompt;
  return FieldType::Any;
}

const char* fieldName(FieldType t) {
  switch (t) {
  case FieldType::FreeText:
    return "free";
  case FieldType::CodeOrPrompt:
    return "code";
  default:
    return "any";
  }
}

std::string asciiLowerStr(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (size_t i = 0; i < sv.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(sv[i]);
    out[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
  }
  return out;
}

std::string_view trimAsciiWs(std::string_view sv) {
  while (!sv.empty() &&
         (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '\r' || sv.front() == '\n')) {
    sv.remove_prefix(1);
  }
  while (!sv.empty() &&
         (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '\r' || sv.back() == '\n')) {
    sv.remove_suffix(1);
  }
  return sv;
}

bool hasPercentHexEscape(std::string_view sv) {
  for (size_t i = 0; i + 2 < sv.size(); ++i) {
    if (sv[i] == '%') {
      if (Syntax::detail::isAsciiHex(sv[i + 1]) && Syntax::detail::isAsciiHex(sv[i + 2])) {
        return true;
      }
      if (i + 5 < sv.size() && (sv[i + 1] == 'u' || sv[i + 1] == 'U') &&
          Syntax::detail::isAsciiHex(sv[i + 2]) && Syntax::detail::isAsciiHex(sv[i + 3]) &&
          Syntax::detail::isAsciiHex(sv[i + 4]) && Syntax::detail::isAsciiHex(sv[i + 5])) {
        return true;
      }
    }
  }
  return false;
}

void appendPctByte(std::string& out, unsigned char b) {
  static constexpr char kHex[] = "0123456789ABCDEF";
  out.push_back('%');
  out.push_back(kHex[(b >> 4) & 0x0Fu]);
  out.push_back(kHex[b & 0x0Fu]);
}

std::string encodeFormValue(std::string_view sv) {
  std::string out;
  out.reserve(sv.size() + 16);
  for (char ch : sv) {
    const unsigned char u = static_cast<unsigned char>(ch);
    if (ch == '%' || ch == '&' || ch == '=' || ch == '+' || ch == '\r' || ch == '\n' || u == 0u) {
      appendPctByte(out, u);
    } else {
      out.push_back(ch);
    }
  }
  return out;
}

bool looksLikeMultiFormKv(std::string_view sv) {
  const size_t eq1 = sv.find('=');
  if (eq1 == std::string_view::npos || eq1 == 0 || eq1 > 64) return false;
  for (size_t i = 0; i < eq1; ++i) {
    if (sv[i] == ' ' || sv[i] == '\t' || sv[i] == ':' || sv[i] == ';' || sv[i] == '(' ||
        sv[i] == '{' || sv[i] == '<') {
      return false;
    }
  }
  const size_t amp = sv.find('&', eq1 + 1);
  if (amp == std::string_view::npos || amp + 2 >= sv.size()) return false;
  const size_t eq2 = sv.find('=', amp + 1);
  if (eq2 == std::string_view::npos || eq2 == amp + 1 || eq2 - amp > 48) return false;
  for (size_t i = amp + 1; i < eq2; ++i) {
    const unsigned char c = static_cast<unsigned char>(sv[i]);
    if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.' || c == '[' || c == ']' ||
          c >= 0x80u)) {
      return false;
    }
  }
  return true;
}

bool looksLikeValidJsonScalarOrContainer(std::string_view sv) {
  const std::string_view t = trimAsciiWs(sv);
  if (t.size() < 2) return false;
  if (t.front() == '{' && t.back() == '}') {
    if (t[1] == '{' || t[1] == '%') return false;
    const size_t q1 = t.find('"');
    const size_t col = t.find(':');
    return (q1 != std::string_view::npos && col != std::string_view::npos && q1 < col) || t == "{}";
  }
  if (t.front() == '[' && t.back() == ']' && t[1] == '{') {
    return t.find(':') != std::string_view::npos;
  }
  return false;
}

bool looksLikeXmlBody(std::string_view sv) {
  const std::string_view t = trimAsciiWs(sv);
  return t.starts_with("<?xml") || t.starts_with("<!DOCTYPE") || t.starts_with("<!doctype") ||
         t.starts_with("<!ENTITY");
}

int64_t variantToInt64(const Wge::Common::Variant& v) {
  if (std::holds_alternative<int64_t>(v)) {
    return std::get<int64_t>(v);
  }
  if (std::holds_alternative<std::string_view>(v)) {
    const std::string_view sv = std::get<std::string_view>(v);
    int64_t val = 0;
    std::from_chars(sv.data(), sv.data() + sv.size(), val);
    return val;
  }
  return 0;
}

struct Sample {
  std::string id;
  std::string src;
  std::string cls;
  int label{0};
  FieldType natural_field{FieldType::Any};
  int contam{0};
  std::string payload;
};

struct CrsScores {
  uint16_t pl1{0};
  uint16_t pl2{0};
  uint16_t pl4{0};
  uint16_t threshold{5};
};

struct EvalRow {
  size_t sample_idx{0};
  FieldType field{FieldType::Any};
  CrsScores crs;
  TriEngineRoute standalone_route{TriEngineRoute::PassFast};
  TriEngineRoute comb_pl1_route{TriEngineRoute::PassFast};
  TriEngineRoute comb_pl2_route{TriEngineRoute::PassFast};
  TriEngineRoute comb_pl4_route{TriEngineRoute::PassFast};
  bool anti_fp_saved_pl2{false};
  bool anti_fp_saved_pl4{false};
};

std::pair<double, double> wilson95(size_t k, size_t n) {
  if (n == 0) return {0.0, 0.0};
  constexpr double z = 1.96;
  const double p = static_cast<double>(k) / static_cast<double>(n);
  const double denom = 1.0 + (z * z) / static_cast<double>(n);
  const double center = p + (z * z) / (2.0 * static_cast<double>(n));
  const double rad =
      z * std::sqrt((p * (1.0 - p)) / static_cast<double>(n) +
                    (z * z) / (4.0 * static_cast<double>(n) * static_cast<double>(n)));
  return {std::max(0.0, (center - rad) / denom), std::min(1.0, (center + rad) / denom)};
}

std::string fmtRate(size_t k, size_t n) {
  if (n == 0) return "-";
  const auto [lo, hi] = wilson95(k, n);
  char buf[64];
  std::snprintf(buf, sizeof(buf), "%5.1f%% [%4.1f-%4.1f]", 100.0 * double(k) / double(n),
                100.0 * lo, 100.0 * hi);
  return std::string(buf);
}

std::unique_ptr<Wge::Engine> initRealCrsEngine(const std::string& repo_root) {
  auto engine = std::make_unique<Wge::Engine>(spdlog::level::off);
  const std::string setup_engine = repo_root + "/test/test_data/engin-setup.conf";
  const std::string setup_crs = repo_root + "/test/test_data/coreruleset/crs-setup.conf.example";
  const std::string rules_dir = repo_root + "/test/test_data/coreruleset/rules/";

  if (auto r = engine->loadFromFile(setup_engine); !r.has_value()) {
    std::cerr << "Failed load " << setup_engine << ": " << r.error() << "\n";
    return nullptr;
  }
  if (auto r = engine->load("SecRuleEngine DetectionOnly"); !r.has_value()) {
    std::cerr << "Failed DetectionOnly: " << r.error() << "\n";
    return nullptr;
  }
  if (auto r = engine->load(
          R"(SecAction "id:205,phase:1,nolog,pass,t:none,setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4")");
      !r.has_value()) {
    std::cerr << "Failed paranoia_level=4: " << r.error() << "\n";
    return nullptr;
  }
  if (auto r = engine->loadFromFile(setup_crs); !r.has_value()) {
    std::cerr << "Failed load " << setup_crs << ": " << r.error() << "\n";
    return nullptr;
  }

  static constexpr const char* kRuleFiles[] = {
      "REQUEST-901-INITIALIZATION.conf",
      "REQUEST-905-COMMON-EXCEPTIONS.conf",
      "REQUEST-911-METHOD-ENFORCEMENT.conf",
      "REQUEST-913-SCANNER-DETECTION.conf",
      "REQUEST-920-PROTOCOL-ENFORCEMENT.conf",
      "REQUEST-921-PROTOCOL-ATTACK.conf",
      "REQUEST-922-MULTIPART-ATTACK.conf",
      "REQUEST-930-APPLICATION-ATTACK-LFI.conf",
      "REQUEST-931-APPLICATION-ATTACK-RFI.conf",
      "REQUEST-932-APPLICATION-ATTACK-RCE.conf",
      "REQUEST-933-APPLICATION-ATTACK-PHP.conf",
      "REQUEST-934-APPLICATION-ATTACK-GENERIC.conf",
      "REQUEST-941-APPLICATION-ATTACK-XSS.conf",
      "REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
      "REQUEST-943-APPLICATION-ATTACK-SESSION-FIXATION.conf",
      "REQUEST-944-APPLICATION-ATTACK-JAVA.conf",
      "REQUEST-949-BLOCKING-EVALUATION.conf",
  };
  for (const char* rf : kRuleFiles) {
    if (auto r = engine->loadFromFile(rules_dir + rf); !r.has_value()) {
      std::cerr << "Failed load " << rf << ": " << r.error() << "\n";
      return nullptr;
    }
  }
  engine->init();
  return engine;
}

CrsScores evalRealCrs(Wge::Transaction& tx, std::string_view payload,
                      std::optional<size_t> idx_pl1, std::optional<size_t> idx_pl2,
                      std::optional<size_t> idx_pl3, std::optional<size_t> idx_pl4,
                      std::optional<size_t> idx_thresh, std::optional<size_t> idx_reqbody_err) {
  auto runTx = [&](std::string_view content_type, const std::string& body) {
    std::multimap<std::string, std::string> hdrs = {
        {"host", "wge.example.com"},
        {"user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0"},
        {"accept", "application/json, text/plain, */*"},
        {"accept-language", "en-US,en;q=0.9"},
        {"content-type", std::string(content_type)},
        {"content-length", std::to_string(body.size())},
    };
    Wge::HeaderFind hdr_find = [&](const std::string& key) {
      std::vector<std::string_view> out;
      const std::string klow = asciiLowerStr(key);
      auto range = hdrs.equal_range(klow);
      for (auto it = range.first; it != range.second; ++it) {
        out.emplace_back(it->second);
      }
      return out;
    };
    Wge::HeaderTraversal hdr_trav = [&](Wge::HeaderTraversalCallback cb) {
      for (const auto& [k, v] : hdrs) {
        if (!cb(k, v)) break;
      }
    };
    tx.reset();
    tx.processConnection("192.168.1.100", 20000, "192.168.1.200", 80);
    tx.processUri("/api/v1/inspect", "POST", "1.1");
    tx.processRequestHeaders(hdr_find, hdr_trav, hdrs.size());
    tx.processRequestBody(body);
  };

  auto formWrap = [&](std::string_view sv) -> std::string {
    const bool pct = hasPercentHexEscape(sv);
    if (looksLikeMultiFormKv(sv)) {
      return std::string(sv);
    }
    if (pct) {
      return "q=" + std::string(sv);
    }
    return "q=" + encodeFormValue(sv);
  };

  if (looksLikeValidJsonScalarOrContainer(payload)) {
    std::string body(payload);
    runTx("application/json", body);
    // If malformed JSON triggered REQBODY_ERROR (e.g. intentionally broken injection syntax inside
    // `{...}`), re-evaluate cleanly as form-urlencoded parameter `q=...` so CRS inspects the value
    // rather than aborting on JSON body parser error.
    const int64_t rb_err =
        idx_reqbody_err ? variantToInt64(tx.getVariable("", *idx_reqbody_err)) : 0;
    if (rb_err != 0) {
      runTx("application/x-www-form-urlencoded", formWrap(payload));
    }
  } else if (looksLikeXmlBody(payload)) {
    std::string body(payload);
    runTx("application/xml", body);
    const int64_t rb_err =
        idx_reqbody_err ? variantToInt64(tx.getVariable("", *idx_reqbody_err)) : 0;
    if (rb_err != 0) {
      runTx("application/x-www-form-urlencoded", formWrap(payload));
    }
  } else {
    runTx("application/x-www-form-urlencoded", formWrap(payload));
  }

  const int64_t s1 = idx_pl1 ? std::max<int64_t>(0, variantToInt64(tx.getVariable("", *idx_pl1))) : 0;
  const int64_t s2 = idx_pl2 ? std::max<int64_t>(0, variantToInt64(tx.getVariable("", *idx_pl2))) : 0;
  const int64_t s3 = idx_pl3 ? std::max<int64_t>(0, variantToInt64(tx.getVariable("", *idx_pl3))) : 0;
  const int64_t s4 = idx_pl4 ? std::max<int64_t>(0, variantToInt64(tx.getVariable("", *idx_pl4))) : 0;
  const int64_t th =
      idx_thresh ? std::max<int64_t>(1, variantToInt64(tx.getVariable("", *idx_thresh))) : 5;

  CrsScores sc;
  sc.pl1 = static_cast<uint16_t>(std::min<int64_t>(9999, s1));
  sc.pl2 = static_cast<uint16_t>(std::min<int64_t>(9999, s1 + s2));
  sc.pl4 = static_cast<uint16_t>(std::min<int64_t>(9999, s1 + s2 + s3 + s4));
  sc.threshold = static_cast<uint16_t>(std::min<int64_t>(9999, th));
  return sc;
}

} // namespace

int main(int argc, char** argv) {
  if (argc < 2) {
    std::cerr << "usage: " << argv[0]
              << " <heldout.tsv> [--repo-root .] [--threads 2] [--include-contam] [--tsv-out p]\n";
    return 2;
  }
  const std::string tsv_path = argv[1];
  std::string repo_root = ".";
  int num_threads = 2;
  bool include_contam = false;
  std::string tsv_out;
  for (int i = 2; i < argc; ++i) {
    const std::string arg = argv[i];
    if (arg == "--repo-root" && i + 1 < argc) {
      repo_root = argv[++i];
    } else if (arg == "--threads" && i + 1 < argc) {
      num_threads = std::max(1, std::stoi(argv[++i]));
    } else if (arg == "--include-contam") {
      include_contam = true;
    } else if (arg == "--tsv-out" && i + 1 < argc) {
      tsv_out = argv[++i];
    }
  }

  std::ifstream in_file(tsv_path);
  if (!in_file) {
    std::cerr << "Failed to open " << tsv_path << "\n";
    return 2;
  }

  std::vector<Sample> samples;
  std::string line;
  while (std::getline(in_file, line)) {
    if (!line.empty() && line.back() == '\r') line.pop_back();
    std::vector<std::string> cols;
    std::stringstream ss(line);
    std::string c;
    while (std::getline(ss, c, '\t')) cols.push_back(c);
    if (cols.size() < 7) continue;
    const int contam = std::stoi(cols[5]);
    if (!include_contam && contam != 0) continue;
    Sample s;
    s.id = cols[0];
    s.src = cols[1];
    s.cls = cols[2];
    s.label = std::stoi(cols[3]);
    s.natural_field = parseField(cols[4]);
    s.contam = contam;
    s.payload = unhex(cols[6]);
    samples.push_back(std::move(s));
  }

  auto engine = initRealCrsEngine(repo_root);
  if (!engine) {
    return 1;
  }
  const auto idx_pl1 = engine->getTxVariableIndex("", "inbound_anomaly_score_pl1");
  const auto idx_pl2 = engine->getTxVariableIndex("", "inbound_anomaly_score_pl2");
  const auto idx_pl3 = engine->getTxVariableIndex("", "inbound_anomaly_score_pl3");
  const auto idx_pl4 = engine->getTxVariableIndex("", "inbound_anomaly_score_pl4");
  const auto idx_thresh = engine->getTxVariableIndex("", "inbound_anomaly_score_threshold");
  const auto idx_reqbody_err = engine->getTxVariableIndex("", "REQBODY_ERROR");

  // Warm up lazy PhaseRuleGate + Hyperscan scratch once on main thread before spawning workers
  {
    auto warm_tx = engine->makeTransaction();
    (void)evalRealCrs(*warm_tx, "warmup_probe=1", idx_pl1, idx_pl2, idx_pl3, idx_pl4, idx_thresh,
                      idx_reqbody_err);
    (void)evalRealCrs(*warm_tx, "{\"k\":\"v\"}", idx_pl1, idx_pl2, idx_pl3, idx_pl4, idx_thresh,
                      idx_reqbody_err);
    (void)evalRealCrs(*warm_tx, "<?xml version=\"1.0\"?><r>ok</r>", idx_pl1, idx_pl2, idx_pl3,
                      idx_pl4, idx_thresh, idx_reqbody_err);
  }

  std::vector<CrsScores> sample_crs(samples.size());
  std::atomic<size_t> next_idx{0};
  std::vector<std::thread> workers;
  workers.reserve(static_cast<size_t>(num_threads));
  for (int t = 0; t < num_threads; ++t) {
    workers.emplace_back([&]() {
      auto tx = engine->makeTransaction();
      while (true) {
        const size_t idx = next_idx.fetch_add(1, std::memory_order_relaxed);
        if (idx >= samples.size()) break;
        sample_crs[idx] = evalRealCrs(*tx, samples[idx].payload, idx_pl1, idx_pl2, idx_pl3, idx_pl4,
                                      idx_thresh, idx_reqbody_err);
      }
    });
  }
  for (auto& th : workers) th.join();

  std::vector<EvalRow> eval_rows;
  eval_rows.reserve(samples.size() * 2);

  auto evalTriWithRule = [](std::string_view payload, FieldType ft, uint8_t norm_rule_score,
                            bool& out_anti_fp_saved) -> TriEngineRoute {
    TriEngineInput in;
    in.payload = payload;
    in.field_type = ft;
    in.rule_anomaly_score = norm_rule_score;
    if (ft == FieldType::CodeOrPrompt) {
      in.contract_verdict = ContractVerdict::SkipInjectionRules;
    }
    const TriEngineDecision d = TriEngineDecisionMatrix::evaluate(in);
    out_anti_fp_saved = (norm_rule_score >= 70) &&
                        (d.route != TriEngineRoute::BlockHighConfidence) &&
                        ((d.reason_flags & kReasonAntiFpCappedToGray) != 0 ||
                         ft == FieldType::CodeOrPrompt);
    return d.route;
  };

  for (size_t i = 0; i < samples.size(); ++i) {
    const Sample& s = samples[i];
    const CrsScores& crs = sample_crs[i];
    std::vector<FieldType> fields{s.natural_field};
    if (s.label == 0 && s.natural_field != FieldType::Any) {
      fields.push_back(FieldType::Any);
    }
    const uint8_t norm_pl1 = normalizeCrsAnomalyScore(crs.pl1, crs.threshold, 70);
    const uint8_t norm_pl2 = normalizeCrsAnomalyScore(crs.pl2, crs.threshold, 70);
    const uint8_t norm_pl4 = normalizeCrsAnomalyScore(crs.pl4, crs.threshold, 70);

    for (FieldType ft : fields) {
      EvalRow row;
      row.sample_idx = i;
      row.field = ft;
      row.crs = crs;
      bool dummy = false;
      row.standalone_route = evalTriWithRule(s.payload, ft, 0, dummy);
      row.comb_pl1_route = evalTriWithRule(s.payload, ft, norm_pl1, dummy);
      row.comb_pl2_route = evalTriWithRule(s.payload, ft, norm_pl2, row.anti_fp_saved_pl2);
      row.comb_pl4_route = evalTriWithRule(s.payload, ft, norm_pl4, row.anti_fp_saved_pl4);
      eval_rows.push_back(row);
    }
  }

  if (!tsv_out.empty()) {
    std::ofstream out(tsv_out);
    out << "id\tsrc\tcls\tlabel\tfield\tcrs_pl1\tcrs_pl2\tcrs_pl4\tcrs_thresh\tstandalone_route\t"
           "comb_pl1_route\tcomb_pl2_route\tcomb_pl4_route\tanti_fp_saved_pl2\tanti_fp_saved_pl4\n";
    for (const EvalRow& r : eval_rows) {
      const Sample& s = samples[r.sample_idx];
      out << s.id << '\t' << s.src << '\t' << s.cls << '\t' << s.label << '\t'
          << fieldName(r.field) << '\t' << r.crs.pl1 << '\t' << r.crs.pl2 << '\t' << r.crs.pl4
          << '\t' << r.crs.threshold << '\t' << int(r.standalone_route) << '\t'
          << int(r.comb_pl1_route) << '\t' << int(r.comb_pl2_route) << '\t'
          << int(r.comb_pl4_route) << '\t' << int(r.anti_fp_saved_pl2) << '\t'
          << int(r.anti_fp_saved_pl4) << '\n';
    }
  }

  struct Agg {
    size_t n{0};
    size_t crs_pl1{0};
    size_t crs_pl2{0};
    size_t crs_pl4{0};
    size_t tri_blk{0};
    size_t comb_pl2_blk{0};
    size_t comb_pl2_bg{0};
    size_t comb_pl4_blk{0};
    size_t comb_pl4_bg{0};
    size_t saved_pl2{0};
    size_t saved_pl4{0};
  };

  auto accum = [](Agg& a, const EvalRow& r) {
    ++a.n;
    const bool b_pl1 = (r.crs.pl1 >= r.crs.threshold);
    const bool b_pl2 = (r.crs.pl2 >= r.crs.threshold);
    const bool b_pl4 = (r.crs.pl4 >= r.crs.threshold);
    if (b_pl1) ++a.crs_pl1;
    if (b_pl2) ++a.crs_pl2;
    if (b_pl4) ++a.crs_pl4;
    if (r.standalone_route == TriEngineRoute::BlockHighConfidence) ++a.tri_blk;
    if (r.comb_pl2_route == TriEngineRoute::BlockHighConfidence) ++a.comb_pl2_blk;
    if (r.comb_pl2_route != TriEngineRoute::PassFast) ++a.comb_pl2_bg;
    if (r.comb_pl4_route == TriEngineRoute::BlockHighConfidence) ++a.comb_pl4_blk;
    if (r.comb_pl4_route != TriEngineRoute::PassFast) ++a.comb_pl4_bg;
    if (b_pl2 && r.comb_pl2_route != TriEngineRoute::BlockHighConfidence) ++a.saved_pl2;
    if (b_pl4 && r.comb_pl4_route != TriEngineRoute::BlockHighConfidence) ++a.saved_pl4;
  };

  std::map<std::pair<std::string, std::string>, Agg> atk_groups;
  std::map<std::string, Agg> atk_totals;
  std::map<std::string, Agg> ben_by_field;
  Agg ben_natural;
  Agg ben_http_params;

  for (const EvalRow& r : eval_rows) {
    const Sample& s = samples[r.sample_idx];
    if (s.label == 1) {
      const std::string grp = (s.src == "crs") ? "crs" : "heldout";
      accum(atk_groups[{grp, s.cls}], r);
      accum(atk_totals[grp], r);
      accum(atk_totals["all_attacks"], r);
    } else {
      accum(ben_by_field[fieldName(r.field)], r);
      if (r.field == s.natural_field) {
        accum(ben_natural, r);
        if (s.natural_field == FieldType::Any) {
          accum(ben_http_params, r);
        }
      }
    }
  }

  std::cout << "## Real OWASP CRS v4.3.0 (`libwge.a`) vs. WGE Tri-Engine Joint Benchmark (contam=0)\n\n";
  std::cout << "### Attack Recall (Wilson 95% CI)\n\n";
  std::cout << "| Slice | Class | n | (A) CRS PL1 | (A) CRS PL2 | (A) CRS PL4 | (B) Tri-Engine | (C) CRS-PL2 + Tri (Inline) | (C) CRS-PL2 + Tri (Blk+L2) |\n";
  std::cout << "|---|---|---:|---:|---:|---:|---:|---:|---:|\n";
  for (const auto& [key, a] : atk_groups) {
    std::cout << "| " << key.first << " | " << key.second << " | " << a.n << " | "
              << fmtRate(a.crs_pl1, a.n) << " | " << fmtRate(a.crs_pl2, a.n) << " | "
              << fmtRate(a.crs_pl4, a.n) << " | " << fmtRate(a.tri_blk, a.n) << " | "
              << fmtRate(a.comb_pl2_blk, a.n) << " | " << fmtRate(a.comb_pl2_bg, a.n) << " |\n";
  }
  for (const char* k : {"heldout", "crs", "all_attacks"}) {
    const Agg& a = atk_totals[k];
    std::cout << "| **" << k << " total** | all | " << a.n << " | " << fmtRate(a.crs_pl1, a.n)
              << " | " << fmtRate(a.crs_pl2, a.n) << " | " << fmtRate(a.crs_pl4, a.n) << " | "
              << fmtRate(a.tri_blk, a.n) << " | " << fmtRate(a.comb_pl2_blk, a.n) << " | "
              << fmtRate(a.comb_pl2_bg, a.n) << " |\n";
  }

  std::cout << "\n### Benign False-Positive Rate (Inline Block FPR; Wilson 95% CI)\n\n";
  std::cout << "| Benign Slice | n | (A) CRS PL1 | (A) CRS PL2 | (A) CRS PL4 | (B) Tri-Engine | (C) CRS-PL2 + Tri + Anti-FP | (C) CRS-PL4 + Tri + Anti-FP | CRS FPs Rescued (PL2 / PL4) |\n";
  std::cout << "|---|---:|---:|---:|---:|---:|---:|---:|---:|\n";
  {
    const Agg& a = ben_natural;
    std::cout << "| **Natural FieldType (`any`/`free`/`code`)** | " << a.n << " | "
              << fmtRate(a.crs_pl1, a.n) << " | " << fmtRate(a.crs_pl2, a.n) << " | "
              << fmtRate(a.crs_pl4, a.n) << " | " << fmtRate(a.tri_blk, a.n) << " | "
              << fmtRate(a.comb_pl2_blk, a.n) << " | " << fmtRate(a.comb_pl4_blk, a.n) << " | "
              << a.saved_pl2 << " / " << a.saved_pl4 << " |\n";
  }
  {
    const Agg& a = ben_http_params;
    std::cout << "| **HTTP Form / JSON / LibinjFP (`any` native)** | " << a.n << " | "
              << fmtRate(a.crs_pl1, a.n) << " | " << fmtRate(a.crs_pl2, a.n) << " | "
              << fmtRate(a.crs_pl4, a.n) << " | " << fmtRate(a.tri_blk, a.n) << " | "
              << fmtRate(a.comb_pl2_blk, a.n) << " | " << fmtRate(a.comb_pl4_blk, a.n) << " | "
              << a.saved_pl2 << " / " << a.saved_pl4 << " |\n";
  }
  for (const auto& [fld, a] : ben_by_field) {
    std::cout << "| `field=" << fld << "` | " << a.n << " | " << fmtRate(a.crs_pl1, a.n) << " | "
              << fmtRate(a.crs_pl2, a.n) << " | " << fmtRate(a.crs_pl4, a.n) << " | "
              << fmtRate(a.tri_blk, a.n) << " | " << fmtRate(a.comb_pl2_blk, a.n) << " | "
              << fmtRate(a.comb_pl4_blk, a.n) << " | " << a.saved_pl2 << " / " << a.saved_pl4
              << " |\n";
  }

  return 0;
}
