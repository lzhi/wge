/**
 * Copyright (c) 2024-2026 Stone Rhino and contributors.
 *
 * MIT License (http://opensource.org/licenses/MIT)
 *
 * Stone Rhino WGE Production Security Gateway (`wge_gateway`).
 *
 * Multi-threaded C++23 HTTP/1.1 & Envoy `ext_proc` inline inspection daemon integrating:
 *   - Real OWASP CRS v4.3.0 SecLang engine with lock-free RCU hot-reload (`EngineSnapshotManager`)
 *     and thread-local zero-allocation `Transaction::reset()` reuse.
 *   - WGE Tri-Engine (AutoCanonicalize + 10-Domain Syntax AST + 8-Domain L1 SemanticScorer +
 *     7-Layer Anti-FP + Behavioral `SessionRiskTracker`).
 *   - Live Quantized ONNX INT8 L2 Semantic Sidecar escalation (`HttpL2SemanticClient` +
 *     `L2GrayZoneDispatcher` with atomic circuit breaker & `EngineMetrics`).
 *   - Ingress/Egress Checksum-Validated `DlpScanner` (`static` masking & `reversible` AI/LLM
 *     tokenization).
 *   - Deterministic 4KB-bounded `ExplainRecord` ABI v1 JSON + 256-entry forensic ring buffer +
 *     Prometheus `/metrics`.
 */
#include <algorithm>
#include <array>
#include <atomic>
#include <cctype>
#include <charconv>
#include <chrono>
#include <csignal>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <expected>
#include <filesystem>
#include <fstream>
#include <iostream>
#include <map>
#include <memory>
#include <mutex>
#include <optional>
#include <sstream>
#include <string>
#include <string_view>
#include <thread>
#include <utility>
#include <vector>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>

#include "common/dlp_scanner.h"
#include "common/engine_metrics.h"
#include "common/explainability.h"
#include "common/l2_http_client.h"
#include "common/l2_semantic_bridge.h"
#include "common/redaction.h"
#include "common/session_risk_tracker.h"
#include "common/tri_engine_decision.h"
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wreorder"
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#include "engine.h"
#include "engine_snapshot.h"
#include "rule.h"
#include "transaction.h"
#pragma GCC diagnostic pop

namespace {

using namespace Wge::Common;

std::atomic<bool> g_stop_requested{false};

void handleSignal(int) noexcept {
  g_stop_requested.store(true, std::memory_order_relaxed);
}

std::string asciiLowerStr(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (size_t i = 0; i < sv.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(sv[i]);
    out[i] = static_cast<char>((c >= 'A' && c <= 'Z') ? (c + ('a' - 'A')) : c);
  }
  return out;
}

std::string asciiUpperStr(std::string_view sv) {
  std::string out(sv.size(), '\0');
  for (size_t i = 0; i < sv.size(); ++i) {
    const unsigned char c = static_cast<unsigned char>(sv[i]);
    out[i] = static_cast<char>((c >= 'a' && c <= 'z') ? (c - ('a' - 'A')) : c);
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

void appendJsonEscaped(std::string& out, std::string_view sv) {
  static constexpr char kHex[] = "0123456789abcdef";
  const size_t n = sv.size();
  size_t i = 0;
  while (i < n) {
    const unsigned char c = static_cast<unsigned char>(sv[i]);
    if (c == '"') {
      out += "\\\"";
      ++i;
    } else if (c == '\\') {
      out += "\\\\";
      ++i;
    } else if (c == '\b') {
      out += "\\b";
      ++i;
    } else if (c == '\f') {
      out += "\\f";
      ++i;
    } else if (c == '\n') {
      out += "\\n";
      ++i;
    } else if (c == '\r') {
      out += "\\r";
      ++i;
    } else if (c == '\t') {
      out += "\\t";
      ++i;
    } else if (c < 0x20u) {
      out += "\\u00";
      out.push_back(kHex[(c >> 4) & 0x0Fu]);
      out.push_back(kHex[c & 0x0Fu]);
      ++i;
    } else if (c < 0x80u) {
      out.push_back(static_cast<char>(c));
      ++i;
    } else {
      size_t seq_len = 0;
      if ((c & 0xE0u) == 0xC0u && c >= 0xC2u && i + 1 < n) {
        const unsigned char c1 = static_cast<unsigned char>(sv[i + 1]);
        if ((c1 & 0xC0u) == 0x80u) seq_len = 2;
      } else if ((c & 0xF0u) == 0xE0u && i + 2 < n) {
        const unsigned char c1 = static_cast<unsigned char>(sv[i + 1]);
        const unsigned char c2 = static_cast<unsigned char>(sv[i + 2]);
        const bool overlong = (c == 0xE0u && c1 < 0xA0u);
        const bool surrogate = (c == 0xEDu && c1 >= 0xA0u);
        if (!overlong && !surrogate && (c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u) {
          seq_len = 3;
        }
      } else if ((c & 0xF8u) == 0xF0u && c <= 0xF4u && i + 3 < n) {
        const unsigned char c1 = static_cast<unsigned char>(sv[i + 1]);
        const unsigned char c2 = static_cast<unsigned char>(sv[i + 2]);
        const unsigned char c3 = static_cast<unsigned char>(sv[i + 3]);
        const bool overlong = (c == 0xF0u && c1 < 0x90u);
        const bool out_of_range = (c == 0xF4u && c1 > 0x8Fu);
        if (!overlong && !out_of_range && (c1 & 0xC0u) == 0x80u && (c2 & 0xC0u) == 0x80u &&
            (c3 & 0xC0u) == 0x80u) {
          seq_len = 4;
        }
      }
      if (seq_len > 0) {
        out.append(sv.data() + i, seq_len);
        i += seq_len;
      } else {
        out += "\\ufffd";
        ++i;
      }
    }
  }
}

FieldType parseFieldType(std::string_view s) {
  const std::string low = asciiLowerStr(trimAsciiWs(s));
  if (low == "freetext" || low == "free_text" || low == "free") return FieldType::FreeText;
  if (low == "codeorprompt" || low == "code_or_prompt" || low == "code" || low == "prompt") {
    return FieldType::CodeOrPrompt;
  }
  if (low == "int64") return FieldType::Int64;
  if (low == "uint64") return FieldType::UInt64;
  if (low == "uuid") return FieldType::Uuid;
  if (low == "email") return FieldType::Email;
  if (low == "iso8601datetime" || low == "iso8601_datetime") return FieldType::Iso8601DateTime;
  if (low == "asciialnum" || low == "ascii_alnum") return FieldType::AsciiAlnum;
  if (low == "enum") return FieldType::Enum;
  if (low == "hex") return FieldType::Hex;
  if (low == "ipv4") return FieldType::Ipv4;
  return FieldType::Any;
}

Syntax::SyntaxLang parseLang(std::string_view s) {
  const std::string low = asciiLowerStr(trimAsciiWs(s));
  if (low == "db_sql" || low == "dbsql") return Syntax::SyntaxLang::DbSql;
  if (low == "sql") return Syntax::SyntaxLang::Sql;
  if (low == "xss" || low == "htmljs" || low == "html_js") return Syntax::SyntaxLang::HtmlJs;
  if (low == "cmd" || low == "shell" || low == "shellcmd") return Syntax::SyntaxLang::ShellCmd;
  if (low == "ssti" || low == "template") return Syntax::SyntaxLang::Template;
  if (low == "ssrf" || low == "ssrfurl") return Syntax::SyntaxLang::SsrfUrl;
  if (low == "nosql") return Syntax::SyntaxLang::NoSql;
  if (low == "xxe" || low == "xml") return Syntax::SyntaxLang::Xxe;
  if (low == "deser" || low == "deserproto") return Syntax::SyntaxLang::DeserProto;
  if (low == "proto" || low == "protocolabuse") return Syntax::SyntaxLang::ProtocolAbuse;
  if (low == "mcp" || low == "mcpjsonrpc") return Syntax::SyntaxLang::McpJsonRpc;
  return Syntax::SyntaxLang::Any;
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

std::string encodeUriMinimal(std::string_view sv, bool encode_delims) {
  std::string out;
  out.reserve(sv.size() + 16);
  for (char ch : sv) {
    const unsigned char u = static_cast<unsigned char>(ch);
    if (u <= 0x20u || u == '#' || u == 0x7Fu ||
        (encode_delims && (ch == '&' || ch == '=' || ch == '+' || ch == '%'))) {
      appendPctByte(out, u);
    } else {
      out.push_back(ch);
    }
  }
  return out;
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
    if (!(std::isalnum(c) || c == '_' || c == '-' || c == '.' || c >= 0x80u)) {
      return false;
    }
  }
  return true;
}

bool looksLikeJsonBody(std::string_view sv) {
  const std::string_view t = trimAsciiWs(sv);
  if (t.size() < 2) return false;
  if (t.front() == '{' && t.back() == '}') {
    if (t[1] == '{' || t[1] == '%') return false;
    return t.find(':') != std::string_view::npos || t == "{}";
  }
  return t.front() == '[' && t.back() == ']';
}

bool looksLikeXmlBody(std::string_view sv) {
  const std::string_view t = trimAsciiWs(sv);
  return t.starts_with("<?xml") || t.starts_with("<!DOCTYPE") || t.starts_with("<!doctype") ||
         t.starts_with("<!ENTITY");
}

bool isHttpMethodToken(std::string_view tok) {
  const std::string u = asciiUpperStr(tok);
  return u == "GET" || u == "POST" || u == "PUT" || u == "DELETE" || u == "PATCH" ||
         u == "HEAD" || u == "OPTIONS";
}

bool isHeaderFieldName(std::string_view fn_lower) {
  return fn_lower == "authorization" || fn_lower == "cookie" || fn_lower == "user-agent" ||
         fn_lower == "referer" || fn_lower == "origin" || fn_lower == "x-forwarded-for" ||
         fn_lower.starts_with("x-") || fn_lower.starts_with("sec-");
}

int64_t variantToInt64(const Wge::Common::Variant& v) {
  if (std::holds_alternative<int64_t>(v)) return std::get<int64_t>(v);
  if (std::holds_alternative<std::string_view>(v)) {
    const std::string_view sv = std::get<std::string_view>(v);
    int64_t val = 0;
    std::from_chars(sv.data(), sv.data() + sv.size(), val);
    return val;
  }
  return 0;
}

uint8_t ruleParanoiaLevel(const Wge::Rule& rule) {
  for (std::string_view tag : rule.tags()) {
    if (tag == "paranoia-level/4") return 4;
    if (tag == "paranoia-level/3") return 3;
    if (tag == "paranoia-level/2") return 2;
    if (tag == "paranoia-level/1") return 1;
  }
  return 1;
}

uint16_t ruleAnomalyPoints(const Wge::Rule& rule) {
  switch (rule.severity()) {
  case Wge::Rule::Severity::EMERGENCY:
  case Wge::Rule::Severity::ALERT:
  case Wge::Rule::Severity::CRITICAL:
    return 5;
  case Wge::Rule::Severity::ERROR:
    return 4;
  case Wge::Rule::Severity::WARNING:
    return 3;
  case Wge::Rule::Severity::NOTICE:
    return 2;
  default:
    return 0;
  }
}

size_t currentRssKb() noexcept {
  std::ifstream in("/proc/self/status");
  std::string line;
  while (std::getline(in, line)) {
    if (line.starts_with("VmRSS:")) {
      std::string_view sv(line);
      sv.remove_prefix(6);
      sv = trimAsciiWs(sv);
      size_t kb = 0;
      std::from_chars(sv.data(), sv.data() + sv.size(), kb);
      return kb;
    }
  }
  return 0;
}

std::string detectRepoRoot(const char* argv0) {
  namespace fs = std::filesystem;
  auto hasCrs = [](const fs::path& p) {
    std::error_code ec;
    return fs::exists(p / "test/test_data/engin-setup.conf", ec) &&
           fs::exists(p / "test/test_data/coreruleset/rules/REQUEST-942-APPLICATION-ATTACK-SQLI.conf",
                      ec);
  };
  if (const char* env = std::getenv("WGE_REPO_ROOT"); env && *env) {
    fs::path ep(env);
    if (hasCrs(ep)) return ep.string();
  }
  std::error_code ec;
  fs::path cur = fs::current_path(ec);
  for (int i = 0; i < 6 && !cur.empty(); ++i) {
    if (hasCrs(cur)) return cur.string();
    const fs::path parent = cur.parent_path();
    if (parent == cur) break;
    cur = parent;
  }
  if (argv0 && *argv0) {
    fs::path exe = fs::weakly_canonical(fs::path(argv0), ec);
    fs::path dir = exe.parent_path();
    for (int i = 0; i < 6 && !dir.empty(); ++i) {
      if (hasCrs(dir)) return dir.string();
      const fs::path parent = dir.parent_path();
      if (parent == dir) break;
      dir = parent;
    }
  }
  return ".";
}

// Minimal recursive-descent JSON object parser supporting nested objects/arrays as raw JSON slices
// plus decoded top-level string/scalar fields.
class MiniJsonParser final {
public:
  static bool parseObject(std::string_view src, std::map<std::string, std::string>& kv_out) {
    MiniJsonParser p(src);
    return p.parseObj(kv_out);
  }

private:
  explicit MiniJsonParser(std::string_view s) : s_(s) {}

  void skipWs() {
    while (pos_ < s_.size() &&
           (s_[pos_] == ' ' || s_[pos_] == '\t' || s_[pos_] == '\r' || s_[pos_] == '\n')) {
      ++pos_;
    }
  }

  static void appendUtf8(std::string& out, uint32_t cp) {
    if (cp <= 0x7Fu) {
      out.push_back(static_cast<char>(cp));
    } else if (cp <= 0x7FFu) {
      out.push_back(static_cast<char>(0xC0u | (cp >> 6)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else if (cp <= 0xFFFFu) {
      out.push_back(static_cast<char>(0xE0u | (cp >> 12)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    } else {
      out.push_back(static_cast<char>(0xF0u | (cp >> 18)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 12) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | ((cp >> 6) & 0x3Fu)));
      out.push_back(static_cast<char>(0x80u | (cp & 0x3Fu)));
    }
  }

  bool parseHex4(uint32_t& out) {
    if (pos_ + 4 > s_.size()) return false;
    uint32_t v = 0;
    for (int i = 0; i < 4; ++i) {
      const char c = s_[pos_++];
      v <<= 4;
      if (c >= '0' && c <= '9') v |= static_cast<uint32_t>(c - '0');
      else if (c >= 'a' && c <= 'f') v |= static_cast<uint32_t>(c - 'a' + 10);
      else if (c >= 'A' && c <= 'F') v |= static_cast<uint32_t>(c - 'A' + 10);
      else return false;
    }
    out = v;
    return true;
  }

  bool parseString(std::string& out) {
    out.clear();
    if (pos_ >= s_.size() || s_[pos_] != '"') return false;
    ++pos_;
    while (pos_ < s_.size()) {
      const char c = s_[pos_++];
      if (c == '"') return true;
      if (c == '\\') {
        if (pos_ >= s_.size()) return false;
        const char e = s_[pos_++];
        switch (e) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'b': out.push_back('\b'); break;
        case 'f': out.push_back('\f'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        case 'u': {
          uint32_t cp = 0;
          if (!parseHex4(cp)) return false;
          if (cp >= 0xD800u && cp <= 0xDBFFu && pos_ + 2 <= s_.size() && s_[pos_] == '\\' &&
              s_[pos_ + 1] == 'u') {
            const size_t save = pos_;
            pos_ += 2;
            uint32_t lo = 0;
            if (parseHex4(lo) && lo >= 0xDC00u && lo <= 0xDFFFu) {
              cp = 0x10000u + (((cp - 0xD800u) << 10) | (lo - 0xDC00u));
            } else {
              pos_ = save;
            }
          }
          appendUtf8(out, cp);
          break;
        }
        default:
          out.push_back(e);
          break;
        }
      } else {
        out.push_back(c);
      }
    }
    return false;
  }

  bool skipComposite(char open_ch, char close_ch, std::string& raw_slice) {
    const size_t start = pos_;
    int depth = 0;
    while (pos_ < s_.size()) {
      const char c = s_[pos_];
      if (c == '"') {
        std::string tmp;
        if (!parseString(tmp)) return false;
        continue;
      }
      if (c == open_ch) {
        ++depth;
      } else if (c == close_ch) {
        --depth;
        if (depth == 0) {
          ++pos_;
          raw_slice.assign(s_.data() + start, pos_ - start);
          return true;
        }
      }
      ++pos_;
    }
    return false;
  }

  bool parseValue(std::string& out) {
    skipWs();
    if (pos_ >= s_.size()) return false;
    const char c = s_[pos_];
    if (c == '"') return parseString(out);
    if (c == '{') return skipComposite('{', '}', out);
    if (c == '[') return skipComposite('[', ']', out);
    const size_t start = pos_;
    while (pos_ < s_.size() && s_[pos_] != ',' && s_[pos_] != '}' && s_[pos_] != ']' &&
           s_[pos_] != ' ' && s_[pos_] != '\t' && s_[pos_] != '\r' && s_[pos_] != '\n') {
      ++pos_;
    }
    if (pos_ == start) return false;
    out.assign(s_.data() + start, pos_ - start);
    return true;
  }

  bool parseObj(std::map<std::string, std::string>& kv) {
    kv.clear();
    skipWs();
    if (pos_ >= s_.size() || s_[pos_] != '{') return false;
    ++pos_;
    skipWs();
    if (pos_ < s_.size() && s_[pos_] == '}') {
      ++pos_;
      return true;
    }
    while (pos_ < s_.size()) {
      skipWs();
      std::string key;
      if (!parseString(key)) return false;
      skipWs();
      if (pos_ >= s_.size() || s_[pos_] != ':') return false;
      ++pos_;
      std::string val;
      if (!parseValue(val)) return false;
      kv[std::move(key)] = std::move(val);
      skipWs();
      if (pos_ < s_.size() && s_[pos_] == ',') {
        ++pos_;
        continue;
      }
      if (pos_ < s_.size() && s_[pos_] == '}') {
        ++pos_;
        return true;
      }
      return false;
    }
    return false;
  }

  std::string_view s_;
  size_t pos_{0};
};

class SimL2Client final : public IL2SemanticClient {
public:
  explicit SimL2Client(int mode) : mode_(mode) {}
  L2InspectResponse inspect(const L2InspectRequest&, uint32_t) override {
    L2InspectResponse r;
    if (mode_ == 3) {
      r.status = L2CallStatus::Timeout;
      return r;
    }
    r.status = L2CallStatus::Ok;
    if (mode_ == 1) {
      r.action = L2Action::Allow;
      r.malicious_prob = 0.0189f;
      r.latency_us = 1100;
      r.threat_label = "sim_l2_allow";
    } else {
      r.action = L2Action::Block;
      r.malicious_prob = 0.9240f;
      r.latency_us = 1500;
      r.threat_label = "sim_l2_block";
    }
    return r;
  }

private:
  int mode_;
};

struct GatewayConfig {
  std::string host{"127.0.0.1"};
  uint16_t port{18091};
  size_t workers{4};
  std::string repo_root;
  std::string extra_rules_file;
  std::string l2_url{"http://127.0.0.1:18080/v1/inspect"};
  uint32_t l2_timeout_ms{25};
  bool self_test{false};
};

struct CachedTxIndices {
  std::optional<size_t> pl1;
  std::optional<size_t> pl2;
  std::optional<size_t> pl3;
  std::optional<size_t> pl4;
  std::optional<size_t> thresh;
};

struct ThreadLocalCrsLease {
  uint64_t version{0};
  Wge::EngineSnapshotManager::EnginePtr engine;
  Wge::TransactionPtr tx;
  CachedTxIndices idx;

  void resetAll() noexcept {
    // Destroy tx before releasing engine snapshot reference!
    tx.reset();
    engine.reset();
    version = 0;
    idx = {};
  }

  ~ThreadLocalCrsLease() { resetAll(); }
};

struct GatewayInspectParams {
  std::string req_id;
  std::string route_id{"POST /api/v1/inspect"};
  std::string protocol{"http"};
  std::string field_name{"q"};
  std::string field_type{"Any"};
  std::string lang{"any"};
  std::string crs_mode{"live_pl4"};
  std::string client_ip{"127.0.0.1"};
  std::string session_id;
  uint8_t manual_rule_score{0};
  uint64_t manual_rule_id{0};
  uint16_t probing_60s{0};
  uint16_t error_oracle{0};
  uint16_t id_enum_vel{0};
  int l2_mode{4}; // default 4 = live ONNX INT8 sidecar! (0=none, 1=sim_allow, 2=sim_block, 3=sim_timeout)
  bool fail_closed{false};
  bool enforce_http_status{false};
  std::string dlp_mode{"none"}; // "none" | "static" | "reversible"
  std::string payload;
};

struct GatewayInspectResult {
  int http_status{200};
  bool blocked{false};
  uint64_t snapshot_version{1};
  std::string final_action;
  std::string primary_reason;
  uint32_t total_eval_us{0};
  std::string explain_json;
  std::string response_json;
  std::string dlp_redacted_payload;
  size_t dlp_findings_count{0};
};

class WgeGatewayService final {
public:
  explicit WgeGatewayService(GatewayConfig cfg)
      : cfg_(std::move(cfg)),
        extra_rules_file_(cfg_.extra_rules_file),
        live_l2_client_(HttpL2SemanticClient::parseUrl(cfg_.l2_url)),
        live_l2_dispatcher_(
            &live_l2_client_, &metrics_,
            L2DispatcherConfig{
                .timeout_ms = cfg_.l2_timeout_ms,
                .failure_threshold = 5,
                .cooldown_ms = 5000,
                .block_prob_threshold = 0.75f,
                .failure_policy = L2FailurePolicy::FailOpenToL1,
            }),
        fail_closed_l2_dispatcher_(
            &live_l2_client_, &metrics_,
            L2DispatcherConfig{
                .timeout_ms = cfg_.l2_timeout_ms,
                .failure_threshold = 5,
                .cooldown_ms = 5000,
                .block_prob_threshold = 0.75f,
                .failure_policy = L2FailurePolicy::FailClosed,
            }) {}

  bool init(std::string& err_out) {
    auto res = snapshot_mgr_.reloadFrom([&]() {
      return buildCrsEngine(cfg_.repo_root, extra_rules_file_, dynamic_overlay_seclang_);
    });
    if (!res.has_value()) {
      err_out = res.error();
      return false;
    }
    auto eng = snapshot_mgr_.load();
    if (eng) {
      loaded_rules_count_.store(eng->rules(1).size() + eng->rules(2).size(),
                                std::memory_order_relaxed);
    }
    // Warm up worker evaluation path on main thread
    GatewayInspectParams warm;
    warm.req_id = "gateway-warmup";
    warm.route_id = "GET /warmup";
    warm.field_name = "q";
    warm.l2_mode = 0;
    warm.payload = "hello_stone_rhino";
    (void)inspect(warm, false);
    return true;
  }

  std::expected<uint64_t, std::string> reloadRules(std::string_view append_seclang,
                                                   bool replace_overlay, bool persist_to_extra_file,
                                                   std::string_view new_extra_rules_file,
                                                   uint64_t& elapsed_ms_out) {
    const auto t0 = std::chrono::steady_clock::now();
    std::string candidate_extra_file;
    std::string candidate_overlay;
    {
      std::lock_guard<std::mutex> lk(overlay_mu_);
      candidate_extra_file =
          new_extra_rules_file.empty() ? extra_rules_file_ : std::string(new_extra_rules_file);
      if (replace_overlay) {
        candidate_overlay = std::string(append_seclang);
      } else if (!append_seclang.empty()) {
        candidate_overlay = dynamic_overlay_seclang_;
        if (!candidate_overlay.empty() && candidate_overlay.back() != '\n') {
          candidate_overlay.push_back('\n');
        }
        candidate_overlay.append(append_seclang);
        candidate_overlay.push_back('\n');
      } else {
        candidate_overlay = dynamic_overlay_seclang_;
      }
    }

    auto res = snapshot_mgr_.reloadFrom([&]() {
      return buildCrsEngine(cfg_.repo_root, candidate_extra_file, candidate_overlay);
    });
    elapsed_ms_out = static_cast<uint64_t>(
        std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t0)
            .count());
    if (!res.has_value()) {
      return std::unexpected<std::string>(res.error());
    }

    {
      std::lock_guard<std::mutex> lk(overlay_mu_);
      extra_rules_file_ = candidate_extra_file;
      dynamic_overlay_seclang_ = candidate_overlay;
      if (persist_to_extra_file && !extra_rules_file_.empty() && !append_seclang.empty()) {
        namespace fs = std::filesystem;
        std::error_code ec;
        const fs::path p(extra_rules_file_);
        if (p.has_parent_path()) {
          fs::create_directories(p.parent_path(), ec);
        }
        std::ofstream out(extra_rules_file_,
                          replace_overlay ? std::ios::trunc : (std::ios::out | std::ios::app));
        if (out.is_open()) {
          out << "\n# Published via WGE L3 Control-Plane RCU Hot-Reload (snapshot v" << *res
              << ")\n"
              << append_seclang << "\n";
        }
      }
    }

    if (auto eng = snapshot_mgr_.load()) {
      loaded_rules_count_.store(eng->rules(1).size() + eng->rules(2).size(),
                                std::memory_order_relaxed);
    }
    return *res;
  }

  GatewayInspectResult inspect(const GatewayInspectParams& p, bool record_audit = true) {
    const uint64_t req_seq = req_counter_.fetch_add(1, std::memory_order_relaxed) + 1;
    const std::string req_id =
        p.req_id.empty() ? ("wge-gw-" + std::to_string(req_seq)) : p.req_id;

    uint64_t active_snap_ver = snapshot_mgr_.version();
    CrsEvalInfo crs_info;
    uint8_t eff_rule_score = 0;
    uint64_t eff_rule_id = 0;

    const std::string mode_low = asciiLowerStr(trimAsciiWs(p.crs_mode));
    if (mode_low == "manual") {
      crs_info.present = true;
      crs_info.mode = "manual";
      crs_info.active_pl = 0;
      crs_info.crs_threshold = 70;
      eff_rule_score = std::min<uint8_t>(100u, p.manual_rule_score);
      crs_info.active_raw_score = eff_rule_score;
      crs_info.normalized_score = eff_rule_score;
      crs_info.crs_only_action = (eff_rule_score >= 70u) ? L2Action::Block : L2Action::Allow;
      if (eff_rule_score > 0 && p.manual_rule_id > 0) {
        eff_rule_id = p.manual_rule_id;
        crs_info.matched_count = 1;
        crs_info.matched_rules.push_back(
            {p.manual_rule_id, 0, eff_rule_score, "Caller-supplied manual CRS rule override"});
      }
    } else {
      uint8_t target_pl = 4;
      if (mode_low == "live_pl1" || mode_low == "pl1") target_pl = 1;
      else if (mode_low == "live_pl2" || mode_low == "pl2") target_pl = 2;
      else if (mode_low == "live_pl3" || mode_low == "pl3") target_pl = 3;
      crs_info = evaluateCrsThreadLocal(p.route_id, p.protocol, p.field_name, p.payload, target_pl,
                                        p.client_ip, active_snap_ver);
      eff_rule_score = crs_info.normalized_score;
      if (eff_rule_score > 0 && !crs_info.matched_rules.empty()) {
        eff_rule_id = crs_info.matched_rules.front().id;
      }
    }

    const std::string sess_key = !p.session_id.empty() ? p.session_id : p.client_ip;
    const SessionRiskContext tracked_sess = session_tracker_.snapshot(sess_key);

    TriEngineInput in;
    in.payload = p.payload;
    in.field_type = parseFieldType(p.field_type);
    in.preferred_lang = parseLang(p.lang);
    in.rule_anomaly_score = eff_rule_score;
    in.session.probing_events_60s =
        std::max<uint16_t>(tracked_sess.probing_events_60s, p.probing_60s);
    in.session.error_oracle_count =
        std::max<uint16_t>(tracked_sess.error_oracle_count, p.error_oracle);
    in.session.id_enum_velocity =
        std::max<uint16_t>(tracked_sess.id_enum_velocity, p.id_enum_vel);

    const uint64_t safe_rule_id = (in.rule_anomaly_score > 0 || in.tier1_cve_hit) ? eff_rule_id : 0;

    const auto t0 = std::chrono::steady_clock::now();
    FinalInlineVerdict fv;
    if (p.l2_mode == 4) {
      L2GrayZoneDispatcher& disp =
          p.fail_closed ? fail_closed_l2_dispatcher_ : live_l2_dispatcher_;
      fv = disp.adjudicate(in, req_id, p.route_id, p.field_name);
    } else {
      SimL2Client sim_client(p.l2_mode);
      IL2SemanticClient* client_ptr =
          (p.l2_mode >= 1 && p.l2_mode <= 3) ? &sim_client : nullptr;
      L2DispatcherConfig l2_cfg;
      l2_cfg.timeout_ms = cfg_.l2_timeout_ms;
      l2_cfg.failure_policy =
          p.fail_closed ? L2FailurePolicy::FailClosed : L2FailurePolicy::FailOpenToL1;
      L2GrayZoneDispatcher local_disp(client_ptr, &metrics_, l2_cfg);
      fv = local_disp.adjudicate(in, req_id, p.route_id, p.field_name);
    }
    const auto t1 = std::chrono::steady_clock::now();

    const uint32_t tri_us = static_cast<uint32_t>(
        std::max<int64_t>(1, std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()));
    const uint32_t total_us = crs_info.crs_eval_us + tri_us;

    TransactionStats tx_stats;
    tx_stats.rules_evaluated = crs_info.matched_count;
    metrics_.recordTransaction(tx_stats, fv.action == L2Action::Block, false);

    if (fv.action == L2Action::Block) {
      (void)session_tracker_.recordAnomaly(sess_key, 1u);
    }

    // Optional Ingress/Egress DLP Scanning & Redaction
    const std::string dlp_mode_low = asciiLowerStr(trimAsciiWs(p.dlp_mode));
    DlpScanResult dlp_scan;
    std::string dlp_redacted;
    size_t dlp_token_count = 0;
    if (dlp_mode_low == "static" || dlp_mode_low == "reversible" || dlp_mode_low == "scan") {
      dlp_scan = DlpScanner::scan(p.payload);
      if (dlp_scan.hasFindings()) {
        dlp_findings_total_.fetch_add(dlp_scan.findings.size(), std::memory_order_relaxed);
        if (dlp_mode_low == "static") {
          dlp_redacted =
              DlpScanner::buildRedactionPlan(dlp_scan, true).applyStatic(p.payload).output;
        } else if (dlp_mode_low == "reversible") {
          const RedactionResult rr =
              DlpScanner::buildRedactionPlan(dlp_scan, false).applyReversible(p.payload, true);
          dlp_redacted = rr.output;
          dlp_token_count = rr.token_to_original.size();
        }
      } else if (dlp_mode_low == "static" || dlp_mode_low == "reversible") {
        dlp_redacted = p.payload;
      }
    }

    ExplainConfig ecfg;
    ecfg.level = ExplainLevel::FullTrace;
    ecfg.engine_snapshot_version = active_snap_ver;
    ecfg.max_serialized_bytes = 4096;

    const ExplainRecord rec =
        ExplainBuilder::build(in, fv, ecfg, req_id, p.route_id, p.field_name, p.protocol,
                              safe_rule_id, total_us, {}, &crs_info);
    std::string explain_json = ExplainSerializer::toJson(rec, ecfg.max_serialized_bytes);

    GatewayInspectResult out;
    out.blocked = (fv.action == L2Action::Block);
    out.http_status = (p.enforce_http_status && out.blocked) ? 403 : 200;
    out.snapshot_version = active_snap_ver;
    out.final_action = out.blocked ? "BLOCK" : "ALLOW";
    out.primary_reason = std::string(rec.primary_reason_code);
    out.total_eval_us = total_us;
    out.explain_json = explain_json;
    out.dlp_redacted_payload = dlp_redacted;
    out.dlp_findings_count = dlp_scan.findings.size();

    // Build full gateway JSON envelope embedding exact 4KB `explain` record + `gateway_meta` + `dlp`
    std::string env;
    env.reserve(explain_json.size() + dlp_redacted.size() + 512);
    env += "{\"ok\":true,\"final_action\":\"";
    env += out.final_action;
    env += "\",\"http_status\":";
    env += std::to_string(out.blocked ? 403 : 200);
    env += ",\"snapshot_version\":";
    env += std::to_string(active_snap_ver);
    env += ",\"primary_reason\":\"";
    appendJsonEscaped(env, out.primary_reason);
    env += "\",\"total_eval_us\":";
    env += std::to_string(total_us);
    env += ",\"session_risk\":{\"probing_events_60s\":";
    env += std::to_string(in.session.probing_events_60s);
    env += ",\"error_oracle_count\":";
    env += std::to_string(in.session.error_oracle_count);
    env += ",\"id_enum_velocity\":";
    env += std::to_string(in.session.id_enum_velocity);
    env += "},\"dlp\":{\"mode\":\"";
    appendJsonEscaped(env, dlp_mode_low.empty() ? "none" : dlp_mode_low);
    env += "\",\"findings_count\":";
    env += std::to_string(dlp_scan.findings.size());
    env += ",\"categories_mask\":";
    env += std::to_string(dlp_scan.categories_mask);
    env += ",\"reversible_tokens\":";
    env += std::to_string(dlp_token_count);
    if (dlp_mode_low == "static" || dlp_mode_low == "reversible") {
      env += ",\"redacted_payload\":\"";
      appendJsonEscaped(env, dlp_redacted);
      env += "\"";
    }
    env += "},\"explain\":";
    env += explain_json;
    env += "}";
    out.response_json = std::move(env);

    if (record_audit) {
      std::lock_guard<std::mutex> lk(audit_mu_);
      if (audit_ring_.size() >= kMaxAuditRing) {
        audit_ring_.pop_front();
      }
      audit_ring_.push_back(out.explain_json);
    }
    return out;
  }

  std::string statusJson() const {
    const auto snap = snapshot_mgr_.info();
    const auto m = metrics_.snapshot();
    const bool cb_open = (live_l2_dispatcher_.circuitState() == CircuitState::Open);
    std::string extra_file;
    size_t overlay_bytes = 0;
    {
      std::lock_guard<std::mutex> lk(overlay_mu_);
      extra_file = extra_rules_file_;
      overlay_bytes = dynamic_overlay_seclang_.size();
    }
    std::ostringstream oss;
    oss << "{\"ok\":true,\"service\":\"wge_gateway\",\"engine\":\"stone_rhino_wge_cpp23\","
        << "\"crs_version\":\"OWASP_CRS_v4.3.0\","
        << "\"snapshot_version\":" << snap.version << ","
        << "\"reload_success_count\":" << snap.reload_success_count << ","
        << "\"reload_failure_count\":" << snap.reload_failure_count << ","
        << "\"loaded_rules\":" << loaded_rules_count_.load(std::memory_order_relaxed) << ","
        << "\"extra_rules_file\":\"";
    {
      std::string esc;
      appendJsonEscaped(esc, extra_file);
      oss << esc;
    }
    oss << "\",\"dynamic_overlay_bytes\":" << overlay_bytes << ","
        << "\"l2_url\":\"";
    {
      std::string esc;
      appendJsonEscaped(esc, cfg_.l2_url);
      oss << esc;
    }
    oss << "\",\"l2_timeout_ms\":" << cfg_.l2_timeout_ms << ","
        << "\"l2_circuit_open\":" << (cb_open ? "true" : "false")
        << ",\"workers\":" << cfg_.workers << ","
        << "\"rss_kb\":" << currentRssKb() << ","
        << "\"metrics\":{"
        << "\"transactions_total\":" << m.transactions_total << ","
        << "\"transactions_blocked\":" << m.transactions_interrupted << ","
        << "\"syntax_ast_breakout_total\":" << m.syntax_ast_breakout_total << ","
        << "\"gray_zone_escalated_total\":" << m.gray_zone_escalated_total << ","
        << "\"l2_block_total\":" << m.l2_block_total << ","
        << "\"l2_allow_total\":" << m.l2_allow_total << ","
        << "\"l2_timeout_fallback_total\":" << m.l2_timeout_fallback_total << ","
        << "\"dlp_findings_total\":" << dlp_findings_total_.load(std::memory_order_relaxed)
        << "}}";
    return oss.str();
  }

  std::string prometheusMetrics() const {
    const auto snap = snapshot_mgr_.info();
    const auto m = metrics_.snapshot();
    const bool cb_open = (live_l2_dispatcher_.circuitState() == CircuitState::Open);
    std::ostringstream oss;
    oss << "# HELP wge_snapshot_version Active RCU immutable Engine snapshot generation.\n"
        << "# TYPE wge_snapshot_version gauge\n"
        << "wge_snapshot_version " << snap.version << "\n"
        << "# HELP wge_snapshot_reload_success_total Successful zero-downtime RCU rule reloads.\n"
        << "# TYPE wge_snapshot_reload_success_total counter\n"
        << "wge_snapshot_reload_success_total " << snap.reload_success_count << "\n"
        << "# HELP wge_snapshot_reload_failure_total Atomically rejected SecLang reload attempts.\n"
        << "# TYPE wge_snapshot_reload_failure_total counter\n"
        << "wge_snapshot_reload_failure_total " << snap.reload_failure_count << "\n"
        << "# HELP wge_loaded_rules Active SecLang rules loaded in current snapshot.\n"
        << "# TYPE wge_loaded_rules gauge\n"
        << "wge_loaded_rules " << loaded_rules_count_.load(std::memory_order_relaxed) << "\n"
        << "# HELP wge_transactions_total Total requests inspected by WGE gateway.\n"
        << "# TYPE wge_transactions_total counter\n"
        << "wge_transactions_total " << m.transactions_total << "\n"
        << "# HELP wge_transactions_blocked_total Total requests blocked by WGE gateway.\n"
        << "# TYPE wge_transactions_blocked_total counter\n"
        << "wge_transactions_blocked_total " << m.transactions_interrupted << "\n"
        << "# HELP wge_syntax_ast_breakout_total Total 10-domain deterministic AST breakouts.\n"
        << "# TYPE wge_syntax_ast_breakout_total counter\n"
        << "wge_syntax_ast_breakout_total " << m.syntax_ast_breakout_total << "\n"
        << "# HELP wge_gray_zone_escalated_total L1 gray-zone payloads escalated to ONNX INT8 L2.\n"
        << "# TYPE wge_gray_zone_escalated_total counter\n"
        << "wge_gray_zone_escalated_total " << m.gray_zone_escalated_total << "\n"
        << "# HELP wge_l2_block_total ONNX INT8 L2 sidecar malicious blocks.\n"
        << "# TYPE wge_l2_block_total counter\n"
        << "wge_l2_block_total " << m.l2_block_total << "\n"
        << "# HELP wge_l2_allow_total ONNX INT8 L2 sidecar benign allows.\n"
        << "# TYPE wge_l2_allow_total counter\n"
        << "wge_l2_allow_total " << m.l2_allow_total << "\n"
        << "# HELP wge_l2_timeout_fallback_total L2 timeout/circuit-breaker fallbacks to L1.\n"
        << "# TYPE wge_l2_timeout_fallback_total counter\n"
        << "wge_l2_timeout_fallback_total " << m.l2_timeout_fallback_total << "\n"
        << "# HELP wge_l2_circuit_open Whether L2 semantic sidecar circuit breaker is open (0/1).\n"
        << "# TYPE wge_l2_circuit_open gauge\n"
        << "wge_l2_circuit_open " << (cb_open ? 1 : 0) << "\n"
        << "# HELP wge_dlp_findings_total Checksum-validated DLP secrets/PII detected.\n"
        << "# TYPE wge_dlp_findings_total counter\n"
        << "wge_dlp_findings_total " << dlp_findings_total_.load(std::memory_order_relaxed) << "\n"
        << "# HELP wge_process_rss_kb Resident memory size of wge_gateway in KiB.\n"
        << "# TYPE wge_process_rss_kb gauge\n"
        << "wge_process_rss_kb " << currentRssKb() << "\n";
    return oss.str();
  }

  std::string recentAuditJson(size_t limit = 50) const {
    std::lock_guard<std::mutex> lk(audit_mu_);
    const size_t n = std::min(limit, audit_ring_.size());
    std::string out = "{\"ok\":true,\"count\":" + std::to_string(n) + ",\"records\":[";
    size_t idx = 0;
    for (auto it = audit_ring_.rbegin(); it != audit_ring_.rend() && idx < n; ++it, ++idx) {
      if (idx > 0) out.push_back(',');
      out += *it;
    }
    out += "]}";
    return out;
  }

private:
  static std::expected<std::shared_ptr<Wge::Engine>, std::string>
  buildCrsEngine(const std::string& repo_root, const std::string& extra_rules_file,
                 const std::string& overlay_seclang) {
    auto engine = std::make_shared<Wge::Engine>(spdlog::level::off);
    const std::string setup_engine = repo_root + "/test/test_data/engin-setup.conf";
    const std::string setup_crs = repo_root + "/test/test_data/coreruleset/crs-setup.conf.example";
    const std::string rules_dir = repo_root + "/test/test_data/coreruleset/rules/";

    auto r = engine->loadFromFile(setup_engine);
    if (!r.has_value()) {
      return std::unexpected<std::string>("load engin-setup.conf: " + r.error());
    }
    r = engine->load("SecRuleEngine DetectionOnly");
    if (!r.has_value()) {
      return std::unexpected<std::string>("set DetectionOnly: " + r.error());
    }
    r = engine->load(
        R"(SecAction "id:205,phase:1,nolog,pass,t:none,setvar:tx.blocking_paranoia_level=4,setvar:tx.detection_paranoia_level=4")");
    if (!r.has_value()) {
      return std::unexpected<std::string>("set paranoia_level=4: " + r.error());
    }
    r = engine->loadFromFile(setup_crs);
    if (!r.has_value()) {
      return std::unexpected<std::string>("load crs-setup.conf.example: " + r.error());
    }

    if (!extra_rules_file.empty() && std::filesystem::exists(extra_rules_file)) {
      r = engine->loadFromFile(extra_rules_file);
      if (!r.has_value()) {
        return std::unexpected<std::string>("load extra rules " + extra_rules_file + ": " +
                                            r.error());
      }
    }

    if (!trimAsciiWs(overlay_seclang).empty()) {
      r = engine->load(overlay_seclang);
      if (!r.has_value()) {
        return std::unexpected<std::string>("load dynamic SecLang overlay: " + r.error());
      }
    }

    static const std::array<const char*, 17> kInboundCrsFiles = {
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
    for (const char* f : kInboundCrsFiles) {
      r = engine->loadFromFile(rules_dir + f);
      if (!r.has_value()) {
        return std::unexpected<std::string>(std::string("load ") + f + ": " + r.error());
      }
    }

    engine->init();
    return engine;
  }

  CrsEvalInfo evaluateCrsThreadLocal(std::string_view route_id, std::string_view protocol,
                                     std::string_view field_name, std::string_view payload,
                                     uint8_t active_pl, std::string_view client_ip,
                                     uint64_t& snap_ver_out, uint8_t wge_block_thresh = 70) {
    static thread_local ThreadLocalCrsLease tls;

    const uint64_t cur_ver = snapshot_mgr_.version();
    if (!tls.tx || !tls.engine || tls.version != cur_ver) {
      tls.resetAll();
      auto eng = snapshot_mgr_.load();
      if (eng) {
        auto tx = eng->makeTransaction();
        if (tx) {
          tls.version = snapshot_mgr_.version();
          tls.idx.pl1 = eng->getTxVariableIndex("", "inbound_anomaly_score_pl1");
          tls.idx.pl2 = eng->getTxVariableIndex("", "inbound_anomaly_score_pl2");
          tls.idx.pl3 = eng->getTxVariableIndex("", "inbound_anomaly_score_pl3");
          tls.idx.pl4 = eng->getTxVariableIndex("", "inbound_anomaly_score_pl4");
          tls.idx.thresh = eng->getTxVariableIndex("", "inbound_anomaly_score_threshold");
          tls.engine = std::move(eng);
          tls.tx = std::move(tx);
        }
      }
    }
    snap_ver_out = tls.version;

    CrsEvalInfo info;
    info.present = true;
    info.active_pl = std::clamp<uint8_t>(active_pl, 1, 4);
    info.mode = "live_pl" + std::to_string(info.active_pl);

    if (!tls.tx) {
      info.mode = "unavailable";
      return info;
    }

    const std::string proto_low = asciiLowerStr(trimAsciiWs(protocol));
    const std::string_view rt = trimAsciiWs(route_id);
    const size_t sp = rt.find(' ');
    const std::string_view first_tok = (sp == std::string_view::npos) ? rt : rt.substr(0, sp);
    const bool route_has_http_method = isHttpMethodToken(first_tok);
    if (proto_low == "sql" || asciiUpperStr(first_tok) == "SQL" ||
        (proto_low != "http" && !route_has_http_method)) {
      info.mode = "non_http";
      info.active_pl = 0;
      info.crs_threshold = 5;
      info.crs_only_action = L2Action::Allow;
      return info;
    }

    std::string method = "POST";
    std::string path = "/api/v1/inspect";
    if (route_has_http_method) {
      method = asciiUpperStr(first_tok);
      std::string_view rem =
          (sp == std::string_view::npos) ? std::string_view{} : trimAsciiWs(rt.substr(sp + 1));
      if (!rem.empty()) {
        path = rem.front() == '/' ? std::string(rem) : ("/" + std::string(rem));
      }
    } else if (!rt.empty() && rt.front() == '/') {
      path = std::string(rt);
    }

    const std::string clean_field = field_name.empty() ? "q" : std::string(field_name);
    const std::string field_low = asciiLowerStr(clean_field);

    std::multimap<std::string, std::string> req_headers = {
        {"host", "wge.example.com"},
        {"user-agent", "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 Chrome/124.0.0.0"},
        {"accept", "application/json, text/plain, */*"},
        {"accept-language", "en-US,en;q=0.9"},
    };

    std::string full_uri = path;
    std::string req_body;

    if (isHeaderFieldName(field_low)) {
      req_headers.erase(field_low);
      std::string hdr_val;
      hdr_val.reserve(payload.size());
      for (char c : payload) {
        if (c != '\r' && c != '\n' && c != '\0') hdr_val.push_back(c);
      }
      req_headers.emplace(field_low, std::move(hdr_val));
    } else if (method == "GET" || method == "HEAD" || method == "DELETE" || field_low == "qs" ||
               field_low == "query") {
      const bool already_pct = hasPercentHexEscape(payload);
      const bool multi_kv =
          ((field_low == "qs" || field_low == "query") &&
           payload.find('=') != std::string_view::npos) ||
          (already_pct && payload.find('&') != std::string_view::npos);
      std::string qs;
      if (field_low == "qs" || field_low == "query") {
        if (payload.find('=') != std::string_view::npos) {
          qs = encodeUriMinimal(payload, false);
        } else {
          qs = "q=" + encodeUriMinimal(payload, !already_pct);
        }
      } else if (already_pct || multi_kv) {
        qs = encodeUriMinimal(clean_field, true) + "=" + encodeUriMinimal(payload, false);
      } else {
        qs = encodeUriMinimal(clean_field, true) + "=" + encodeUriMinimal(payload, true);
      }
      full_uri += (full_uri.find('?') == std::string::npos ? "?" : "&") + qs;
    } else {
      if (looksLikeJsonBody(payload)) {
        req_headers.emplace("content-type", "application/json");
        req_body.assign(payload.data(), payload.size());
      } else if (looksLikeXmlBody(payload)) {
        req_headers.emplace("content-type", "application/xml");
        req_body.assign(payload.data(), payload.size());
      } else {
        req_headers.emplace("content-type", "application/x-www-form-urlencoded");
        const bool already_pct = hasPercentHexEscape(payload);
        if (looksLikeMultiFormKv(payload)) {
          req_body.assign(payload.data(), payload.size());
        } else if (already_pct) {
          req_body = encodeFormValue(clean_field) + "=" + std::string(payload);
        } else {
          req_body = encodeFormValue(clean_field) + "=" + encodeFormValue(payload);
        }
      }
      req_headers.emplace("content-length", std::to_string(req_body.size()));
    }

    Wge::HeaderFind hdr_find = [&](const std::string& key) {
      std::vector<std::string_view> out;
      const std::string klow = asciiLowerStr(key);
      auto range = req_headers.equal_range(klow);
      for (auto it = range.first; it != range.second; ++it) {
        out.emplace_back(it->second);
      }
      return out;
    };

    Wge::HeaderTraversal hdr_trav = [&](Wge::HeaderTraversalCallback cb) {
      for (const auto& [k, v] : req_headers) {
        if (!cb(k, v)) break;
      }
    };

    struct CaptureCtx {
      Wge::Transaction* tx{nullptr};
      std::vector<CrsMatchedRule> hits;
    } cap_ctx;

    const auto t0 = std::chrono::steady_clock::now();
    tls.tx->reset();
    cap_ctx.tx = tls.tx.get();

    auto log_cb = +[](const Wge::Rule& rule, void* user_data) {
      const uint64_t rid = rule.id();
      if (rid < 901000 || rid >= 949000) return;
      auto* ctx = static_cast<CaptureCtx*>(user_data);
      const uint8_t pl = ruleParanoiaLevel(rule);
      const uint16_t pts = ruleAnomalyPoints(rule);
      if (pts == 0) return;
      std::string_view msg = rule.msg();
      if (msg.empty() && ctx->tx != nullptr && rule.msgMacro()) {
        msg = ctx->tx->getMsgMacroExpanded();
      }
      for (auto& existing : ctx->hits) {
        if (existing.id == rid) {
          existing.score = static_cast<uint16_t>(std::min<uint32_t>(999u, existing.score + pts));
          return;
        }
      }
      CrsMatchedRule mr;
      mr.id = rid;
      mr.pl = pl;
      mr.score = pts;
      mr.msg_redacted.assign(msg.data(), msg.size());
      ctx->hits.push_back(std::move(mr));
    };

    const std::string ip_str = client_ip.empty() ? "127.0.0.1" : std::string(client_ip);
    tls.tx->processConnection(ip_str, 20000, "127.0.0.1", cfg_.port);
    tls.tx->processUri(full_uri, method, "1.1");
    tls.tx->processRequestHeaders(hdr_find, hdr_trav, req_headers.size(), log_cb, &cap_ctx);
    tls.tx->processRequestBody(req_body, log_cb, &cap_ctx);
    const auto t1 = std::chrono::steady_clock::now();

    info.crs_eval_us = static_cast<uint32_t>(
        std::max<int64_t>(1, std::chrono::duration_cast<std::chrono::microseconds>(t1 - t0).count()));

    const int64_t s_pl1 =
        tls.idx.pl1 ? std::max<int64_t>(0, variantToInt64(tls.tx->getVariable("", *tls.idx.pl1))) : 0;
    const int64_t s_pl2 =
        tls.idx.pl2 ? std::max<int64_t>(0, variantToInt64(tls.tx->getVariable("", *tls.idx.pl2))) : 0;
    const int64_t s_pl3 =
        tls.idx.pl3 ? std::max<int64_t>(0, variantToInt64(tls.tx->getVariable("", *tls.idx.pl3))) : 0;
    const int64_t s_pl4 =
        tls.idx.pl4 ? std::max<int64_t>(0, variantToInt64(tls.tx->getVariable("", *tls.idx.pl4))) : 0;
    const int64_t thresh =
        tls.idx.thresh
            ? std::max<int64_t>(1, variantToInt64(tls.tx->getVariable("", *tls.idx.thresh)))
            : 5;

    info.raw_pl1 = static_cast<uint16_t>(std::min<int64_t>(9999, s_pl1));
    info.raw_pl2 = static_cast<uint16_t>(std::min<int64_t>(9999, s_pl1 + s_pl2));
    info.raw_pl3 = static_cast<uint16_t>(std::min<int64_t>(9999, s_pl1 + s_pl2 + s_pl3));
    info.raw_pl4 = static_cast<uint16_t>(std::min<int64_t>(9999, s_pl1 + s_pl2 + s_pl3 + s_pl4));
    info.crs_threshold = static_cast<uint16_t>(std::min<int64_t>(9999, thresh));

    switch (info.active_pl) {
    case 1: info.active_raw_score = info.raw_pl1; break;
    case 2: info.active_raw_score = info.raw_pl2; break;
    case 3: info.active_raw_score = info.raw_pl3; break;
    default: info.active_raw_score = info.raw_pl4; break;
    }

    std::vector<CrsMatchedRule> filtered;
    filtered.reserve(cap_ctx.hits.size());
    for (auto& h : cap_ctx.hits) {
      if (h.pl <= info.active_pl) {
        filtered.push_back(std::move(h));
      }
    }
    std::sort(filtered.begin(), filtered.end(),
              [](const CrsMatchedRule& a, const CrsMatchedRule& b) {
                if (a.score != b.score) return a.score > b.score;
                if (a.pl != b.pl) return a.pl < b.pl;
                return a.id < b.id;
              });

    info.matched_count = static_cast<uint16_t>(filtered.size());
    info.matched_rules = std::move(filtered);
    info.normalized_score =
        normalizeCrsAnomalyScore(info.active_raw_score, info.crs_threshold, wge_block_thresh);
    info.crs_only_action =
        (info.active_raw_score >= info.crs_threshold) ? L2Action::Block : L2Action::Allow;
    return info;
  }

  static constexpr size_t kMaxAuditRing = 256;

  GatewayConfig cfg_;
  Wge::EngineSnapshotManager snapshot_mgr_;
  SessionRiskTracker session_tracker_;
  EngineMetrics metrics_;
  mutable std::mutex overlay_mu_;
  std::string extra_rules_file_;
  std::string dynamic_overlay_seclang_;
  HttpL2SemanticClient live_l2_client_;
  L2GrayZoneDispatcher live_l2_dispatcher_;
  L2GrayZoneDispatcher fail_closed_l2_dispatcher_;
  std::atomic<size_t> loaded_rules_count_{0};
  std::atomic<uint64_t> req_counter_{0};
  std::atomic<uint64_t> dlp_findings_total_{0};
  mutable std::mutex audit_mu_;
  std::deque<std::string> audit_ring_;
};

// ============================================================================
// Multi-Threaded Bounded Work-Queue HTTP/1.1 Server
// ============================================================================

struct HttpRequest {
  std::string method;
  std::string path;
  std::string query;
  std::map<std::string, std::string> headers;
  std::string body;
  std::string remote_ip;
};

bool readHttpRequest(int fd, HttpRequest& req_out, int timeout_ms = 5000) {
  static constexpr size_t kMaxHeaderBytes = 32768;
  static constexpr size_t kMaxBodyBytes = 1024 * 1024; // 1 MiB max body

  std::string buf;
  buf.reserve(4096);
  size_t hdr_end = std::string::npos;
  const auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeout_ms);

  auto waitReadable = [&]() -> bool {
    const auto now = std::chrono::steady_clock::now();
    if (now >= deadline) return false;
    const int rem = static_cast<int>(
        std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count());
    struct pollfd pfd {};
    pfd.fd = fd;
    pfd.events = POLLIN;
    const int rc = ::poll(&pfd, 1, std::max(1, rem));
    return rc > 0 && (pfd.revents & (POLLIN | POLLHUP)) != 0;
  };

  while (hdr_end == std::string::npos) {
    if (buf.size() >= kMaxHeaderBytes || !waitReadable()) return false;
    char chunk[4096];
    const ssize_t n = ::recv(fd, chunk, sizeof(chunk), 0);
    if (n <= 0) return false;
    buf.append(chunk, static_cast<size_t>(n));
    hdr_end = buf.find("\r\n\r\n");
  }

  const std::string_view hdr_block(buf.data(), hdr_end);
  const size_t line0_end = hdr_block.find("\r\n");
  const std::string_view req_line =
      (line0_end == std::string_view::npos) ? hdr_block : hdr_block.substr(0, line0_end);
  const size_t sp1 = req_line.find(' ');
  if (sp1 == std::string_view::npos) return false;
  const size_t sp2 = req_line.find(' ', sp1 + 1);
  if (sp2 == std::string_view::npos) return false;

  req_out.method = asciiUpperStr(req_line.substr(0, sp1));
  const std::string_view target = req_line.substr(sp1 + 1, sp2 - sp1 - 1);
  const size_t qpos = target.find('?');
  if (qpos == std::string_view::npos) {
    req_out.path.assign(target.data(), target.size());
    req_out.query.clear();
  } else {
    req_out.path.assign(target.data(), qpos);
    req_out.query.assign(target.data() + qpos + 1, target.size() - qpos - 1);
  }

  req_out.headers.clear();
  size_t cur = (line0_end == std::string_view::npos) ? hdr_block.size() : (line0_end + 2);
  while (cur < hdr_block.size()) {
    const size_t next = hdr_block.find("\r\n", cur);
    const std::string_view line = (next == std::string_view::npos)
                                      ? hdr_block.substr(cur)
                                      : hdr_block.substr(cur, next - cur);
    const size_t colon = line.find(':');
    if (colon != std::string_view::npos) {
      req_out.headers[asciiLowerStr(trimAsciiWs(line.substr(0, colon)))] =
          std::string(trimAsciiWs(line.substr(colon + 1)));
    }
    if (next == std::string_view::npos) break;
    cur = next + 2;
  }

  size_t content_len = 0;
  if (auto it = req_out.headers.find("content-length"); it != req_out.headers.end()) {
    std::from_chars(it->second.data(), it->second.data() + it->second.size(), content_len);
  }
  if (content_len > kMaxBodyBytes) {
    return false;
  }

  const size_t body_offset = hdr_end + 4;
  req_out.body.assign(buf.data() + body_offset, buf.size() - body_offset);
  while (req_out.body.size() < content_len) {
    if (!waitReadable()) return false;
    char chunk[8192];
    const size_t need = std::min(sizeof(chunk), content_len - req_out.body.size());
    const ssize_t n = ::recv(fd, chunk, need, 0);
    if (n <= 0) return false;
    req_out.body.append(chunk, static_cast<size_t>(n));
  }
  if (req_out.body.size() > content_len) {
    req_out.body.resize(content_len);
  }
  return true;
}

void writeHttpResponse(int fd, int status_code, std::string_view content_type,
                       std::string_view body,
                       const std::vector<std::pair<std::string, std::string>>& extra_headers = {}) {
  std::string_view reason = "OK";
  if (status_code == 204) reason = "No Content";
  else if (status_code == 400) reason = "Bad Request";
  else if (status_code == 403) reason = "Forbidden";
  else if (status_code == 404) reason = "Not Found";
  else if (status_code == 413) reason = "Payload Too Large";
  else if (status_code == 500) reason = "Internal Server Error";

  std::string resp;
  resp.reserve(256 + body.size());
  resp += "HTTP/1.1 ";
  resp += std::to_string(status_code);
  resp.push_back(' ');
  resp += reason;
  resp += "\r\nContent-Type: ";
  resp += content_type;
  resp += "\r\nContent-Length: ";
  resp += std::to_string(body.size());
  resp += "\r\nAccess-Control-Allow-Origin: *"
          "\r\nAccess-Control-Allow-Methods: GET, POST, OPTIONS"
          "\r\nAccess-Control-Allow-Headers: Content-Type, Authorization, X-Request-Id"
          "\r\nConnection: close";
  for (const auto& [hk, hv] : extra_headers) {
    resp += "\r\n";
    resp += hk;
    resp += ": ";
    resp += hv;
  }
  resp += "\r\n\r\n";
  resp += body;

  size_t sent = 0;
  int flags = 0;
#ifdef MSG_NOSIGNAL
  flags |= MSG_NOSIGNAL;
#endif
  while (sent < resp.size()) {
    const ssize_t n = ::send(fd, resp.data() + sent, resp.size() - sent, flags);
    if (n <= 0) break;
    sent += static_cast<size_t>(n);
  }
}

int parseL2ModeValue(std::string_view v) {
  const std::string low = asciiLowerStr(trimAsciiWs(v));
  if (low.empty() || low == "live" || low == "onnx" || low == "4") return 4;
  if (low == "none" || low == "off" || low == "0") return 0;
  if (low == "sim_allow" || low == "1") return 1;
  if (low == "sim_block" || low == "2") return 2;
  if (low == "sim_timeout" || low == "3") return 3;
  return 4;
}

bool parseBoolStr(std::string_view v, bool def = false) {
  const std::string low = asciiLowerStr(trimAsciiWs(v));
  if (low == "true" || low == "1" || low == "yes") return true;
  if (low == "false" || low == "0" || low == "no") return false;
  return def;
}

template <typename IntT>
IntT parseIntOr(std::string_view sv, IntT def = 0) {
  sv = trimAsciiWs(sv);
  IntT v = def;
  if (!sv.empty()) {
    std::from_chars(sv.data(), sv.data() + sv.size(), v);
  }
  return v;
}

GatewayInspectParams parseInspectJson(const std::map<std::string, std::string>& kv,
                                      const std::string& default_ip) {
  GatewayInspectParams p;
  p.client_ip = default_ip.empty() ? "127.0.0.1" : default_ip;
  auto get = [&](const char* k) -> std::string_view {
    auto it = kv.find(k);
    return (it == kv.end()) ? std::string_view{} : std::string_view(it->second);
  };

  if (auto v = get("req_id"); !v.empty()) p.req_id.assign(v);
  if (auto v = get("route_id"); !v.empty()) p.route_id.assign(v);
  else if (auto m = get("method"); !m.empty()) {
    const std::string_view u = get("uri").empty() ? "/api/v1/inspect" : get("uri");
    p.route_id = asciiUpperStr(m) + " " + std::string(u);
  }
  if (auto v = get("protocol"); !v.empty()) p.protocol.assign(v);
  if (auto v = get("field_name"); !v.empty()) p.field_name.assign(v);
  if (auto v = get("field_type"); !v.empty()) p.field_type.assign(v);
  if (auto v = get("lang"); !v.empty()) p.lang.assign(v);
  if (auto v = get("crs_mode"); !v.empty()) p.crs_mode.assign(v);
  if (auto v = get("client_ip"); !v.empty()) p.client_ip.assign(v);
  if (auto v = get("session_id"); !v.empty()) p.session_id.assign(v);
  if (auto v = get("dlp_mode"); !v.empty()) p.dlp_mode.assign(v);
  if (auto v = get("payload"); !v.empty()) p.payload.assign(v);

  p.manual_rule_score = parseIntOr<uint8_t>(get("rule_score"), 0);
  p.manual_rule_id = parseIntOr<uint64_t>(get("rule_id"), 0);
  p.probing_60s = parseIntOr<uint16_t>(get("probing_60s"), 0);
  p.error_oracle = parseIntOr<uint16_t>(get("error_oracle"), 0);
  p.id_enum_vel = parseIntOr<uint16_t>(get("id_enum_vel"), 0);
  p.l2_mode = parseL2ModeValue(get("l2_mode"));
  p.fail_closed = parseBoolStr(get("fail_closed"), false);
  p.enforce_http_status = parseBoolStr(get("enforce_http_status"), false);
  return p;
}

void handleClientConnection(WgeGatewayService& svc, int client_fd, const std::string& remote_ip) {
  HttpRequest req;
  if (!readHttpRequest(client_fd, req)) {
    return;
  }

  if (req.method == "OPTIONS") {
    writeHttpResponse(client_fd, 204, "text/plain", "");
    return;
  }

  if (req.method == "GET" && (req.path == "/healthz" || req.path == "/v1/status")) {
    writeHttpResponse(client_fd, 200, "application/json; charset=utf-8", svc.statusJson());
    return;
  }

  if (req.method == "GET" && req.path == "/metrics") {
    writeHttpResponse(client_fd, 200, "text/plain; version=0.0.4; charset=utf-8",
                      svc.prometheusMetrics());
    return;
  }

  if (req.method == "GET" && req.path == "/v1/audit/recent") {
    size_t limit = 50;
    if (const size_t lp = req.query.find("limit="); lp != std::string::npos) {
      limit = std::clamp<size_t>(parseIntOr<size_t>(std::string_view(req.query).substr(lp + 6), 50),
                                 1, 256);
    }
    writeHttpResponse(client_fd, 200, "application/json; charset=utf-8",
                      svc.recentAuditJson(limit));
    return;
  }

  if (req.method == "POST" && req.path == "/v1/inspect") {
    std::map<std::string, std::string> kv;
    if (!MiniJsonParser::parseObject(req.body, kv)) {
      writeHttpResponse(client_fd, 400, "application/json; charset=utf-8",
                        "{\"ok\":false,\"error\":\"invalid_json_body\"}");
      return;
    }
    const GatewayInspectParams params = parseInspectJson(kv, remote_ip);
    const GatewayInspectResult res = svc.inspect(params, true);
    writeHttpResponse(
        client_fd, res.http_status, "application/json; charset=utf-8", res.response_json,
        {{"X-WGE-Decision", res.final_action},
         {"X-WGE-Reason", res.primary_reason},
         {"X-WGE-Snapshot-Version", std::to_string(res.snapshot_version)}});
    return;
  }

  // Envoy External Processing (`ext_proc` HTTP/JSON & ExtProc bridge endpoint)
  if (req.method == "POST" && req.path == "/envoy/ext_proc") {
    std::map<std::string, std::string> kv;
    if (!MiniJsonParser::parseObject(req.body, kv)) {
      writeHttpResponse(client_fd, 400, "application/json; charset=utf-8",
                        "{\"ok\":false,\"error\":\"invalid_ext_proc_json\"}");
      return;
    }
    // Supports flat `{method, path, body, field_type, dlp_mode, ...}` as well as nested Envoy
    // `{"request_headers":{"headers":{":method":"POST",":path":"/chat"}},"request_body":{"body":"..."}}`
    std::string method = "POST";
    std::string path = "/api/v1/ext_proc";
    std::string body_payload;
    std::string field_name = "body";
    std::string field_type = "Any";
    std::string dlp_mode = "none";
    std::string req_id;
    std::string client_ip = remote_ip;

    if (auto it = kv.find("request_headers"); it != kv.end()) {
      std::map<std::string, std::string> rh;
      if (MiniJsonParser::parseObject(it->second, rh)) {
        if (auto hi = rh.find("headers"); hi != rh.end()) {
          std::map<std::string, std::string> hmap;
          if (MiniJsonParser::parseObject(hi->second, hmap)) {
            if (auto m = hmap.find(":method"); m != hmap.end()) method = m->second;
            else if (auto m2 = hmap.find("method"); m2 != hmap.end()) method = m2->second;
            if (auto u = hmap.find(":path"); u != hmap.end()) path = u->second;
            else if (auto u2 = hmap.find("path"); u2 != hmap.end()) path = u2->second;
            if (auto xff = hmap.find("x-forwarded-for"); xff != hmap.end()) client_ip = xff->second;
            if (auto rid = hmap.find("x-request-id"); rid != hmap.end()) req_id = rid->second;
          }
        }
      }
    }
    if (auto it = kv.find("request_body"); it != kv.end()) {
      std::map<std::string, std::string> rb;
      if (MiniJsonParser::parseObject(it->second, rb)) {
        if (auto bi = rb.find("body"); bi != rb.end()) body_payload = bi->second;
      } else {
        body_payload = it->second;
      }
    }
    if (auto it = kv.find("method"); it != kv.end() && !it->second.empty()) method = it->second;
    if (auto it = kv.find("path"); it != kv.end() && !it->second.empty()) path = it->second;
    if (auto it = kv.find("uri"); it != kv.end() && !it->second.empty()) path = it->second;
    if (auto it = kv.find("body"); it != kv.end() && body_payload.empty()) body_payload = it->second;
    if (auto it = kv.find("payload"); it != kv.end() && body_payload.empty()) {
      body_payload = it->second;
    }
    if (auto it = kv.find("field_name"); it != kv.end() && !it->second.empty()) {
      field_name = it->second;
    }
    if (auto it = kv.find("field_type"); it != kv.end() && !it->second.empty()) {
      field_type = it->second;
    } else if (path.find("prompt") != std::string::npos || path.find("chat") != std::string::npos ||
               path.find("mcp") != std::string::npos || path.find("llm") != std::string::npos) {
      field_type = "CodeOrPrompt";
    }
    if (auto it = kv.find("dlp_mode"); it != kv.end() && !it->second.empty()) dlp_mode = it->second;
    if (auto it = kv.find("req_id"); it != kv.end() && !it->second.empty()) req_id = it->second;

    // If GET query exists and body is empty, inspect query string
    if (body_payload.empty()) {
      if (const size_t qpos = path.find('?'); qpos != std::string::npos) {
        body_payload = path.substr(qpos + 1);
        path = path.substr(0, qpos);
        field_name = "qs";
      }
    }

    GatewayInspectParams gp;
    gp.req_id = req_id;
    gp.route_id = asciiUpperStr(method) + " " + path;
    gp.protocol = "http";
    gp.field_name = field_name;
    gp.field_type = field_type;
    gp.client_ip = client_ip;
    gp.dlp_mode = dlp_mode;
    gp.l2_mode = parseL2ModeValue(kv.count("l2_mode") ? kv["l2_mode"] : "live");
    gp.payload = body_payload;

    const GatewayInspectResult res = svc.inspect(gp, true);
    std::string ext_resp;
    ext_resp.reserve(res.explain_json.size() + res.dlp_redacted_payload.size() + 512);
    if (res.blocked) {
      ext_resp += "{\"status\":\"IMMEDIATE_RESPONSE\",\"immediate_response\":{\"status\":{\"code\":403},"
                  "\"headers\":{\"set_headers\":["
                  "{\"header\":{\"key\":\"x-wge-decision\",\"raw_value\":\"BLOCK\"}},"
                  "{\"header\":{\"key\":\"x-wge-reason\",\"raw_value\":\"";
      appendJsonEscaped(ext_resp, res.primary_reason);
      ext_resp += "\"}},{\"header\":{\"key\":\"x-wge-snapshot-version\",\"raw_value\":\"";
      ext_resp += std::to_string(res.snapshot_version);
      ext_resp += "\"}}]},\"details\":\"wge_ext_proc_blocked\"},\"explain\":";
      ext_resp += res.explain_json;
      ext_resp += "}";
    } else {
      ext_resp += "{\"status\":\"CONTINUE\",\"request_headers\":{\"response\":{\"status\":\"CONTINUE\","
                  "\"header_mutation\":{\"set_headers\":["
                  "{\"header\":{\"key\":\"x-wge-decision\",\"raw_value\":\"ALLOW\"}},"
                  "{\"header\":{\"key\":\"x-wge-snapshot-version\",\"raw_value\":\"";
      ext_resp += std::to_string(res.snapshot_version);
      ext_resp += "\"}}]}}},\"request_body\":{\"response\":{\"status\":\"CONTINUE\"";
      if (res.dlp_findings_count > 0 && !res.dlp_redacted_payload.empty()) {
        ext_resp += ",\"body_mutation\":{\"body\":\"";
        appendJsonEscaped(ext_resp, res.dlp_redacted_payload);
        ext_resp += "\"}";
      }
      ext_resp += "}},\"explain\":";
      ext_resp += res.explain_json;
      ext_resp += "}";
    }
    writeHttpResponse(client_fd, 200, "application/json; charset=utf-8", ext_resp,
                      {{"X-WGE-Decision", res.final_action},
                       {"X-WGE-Snapshot-Version", std::to_string(res.snapshot_version)}});
    return;
  }

  if (req.method == "POST" && req.path == "/v1/reload") {
    std::map<std::string, std::string> kv;
    if (!req.body.empty() && !MiniJsonParser::parseObject(req.body, kv)) {
      writeHttpResponse(client_fd, 400, "application/json; charset=utf-8",
                        "{\"ok\":false,\"error\":\"invalid_json_body\"}");
      return;
    }
    const std::string append_seclang = kv.count("append_seclang") ? kv["append_seclang"] : "";
    const std::string new_extra = kv.count("extra_rules_file") ? kv["extra_rules_file"] : "";
    const bool replace_overlay =
        parseBoolStr(kv.count("replace_overlay") ? kv["replace_overlay"] : "false", false);
    const bool persist =
        parseBoolStr(kv.count("persist") ? kv["persist"] : "false", false);

    uint64_t reload_ms = 0;
    auto res = svc.reloadRules(append_seclang, replace_overlay, persist, new_extra, reload_ms);
    if (!res.has_value()) {
      std::string err_json = "{\"ok\":false,\"error\":\"";
      appendJsonEscaped(err_json, res.error());
      err_json += "\",\"reload_ms\":" + std::to_string(reload_ms) + "}";
      writeHttpResponse(client_fd, 400, "application/json; charset=utf-8", err_json);
      return;
    }
    std::string ok_json = "{\"ok\":true,\"snapshot_version\":" + std::to_string(*res) +
                          ",\"reload_ms\":" + std::to_string(reload_ms) + "}";
    writeHttpResponse(client_fd, 200, "application/json; charset=utf-8", ok_json);
    return;
  }

  writeHttpResponse(client_fd, 404, "application/json; charset=utf-8",
                    "{\"ok\":false,\"error\":\"not_found\"}");
}

class BoundedFdQueue final {
public:
  struct Item {
    int fd{-1};
    std::string remote_ip;
  };

  explicit BoundedFdQueue(size_t cap = 512) : cap_(cap) {}

  bool push(Item item) {
    std::lock_guard<std::mutex> lk(mu_);
    if (closed_ || q_.size() >= cap_) {
      return false;
    }
    q_.push_back(std::move(item));
    return true;
  }

  bool pop(Item& out) {
    std::lock_guard<std::mutex> lk(mu_);
    if (q_.empty()) return false;
    out = std::move(q_.front());
    q_.pop_front();
    return true;
  }

  void close() {
    std::lock_guard<std::mutex> lk(mu_);
    closed_ = true;
    while (!q_.empty()) {
      ::close(q_.front().fd);
      q_.pop_front();
    }
  }

private:
  size_t cap_;
  std::mutex mu_;
  std::deque<Item> q_;
  bool closed_{false};
};

int runSelfTest(WgeGatewayService& svc) {
  // 1. Attack block verification
  GatewayInspectParams atk;
  atk.req_id = "selftest-sqli";
  atk.route_id = "GET /api/v1/users";
  atk.field_name = "id";
  atk.l2_mode = 0;
  atk.payload = "1' UNION SELECT username,password FROM users--";
  const auto r1 = svc.inspect(atk);
  if (!r1.blocked || r1.final_action != "BLOCK") {
    std::cerr << "[SELF-TEST FAIL] Expected SQLi BLOCK, got " << r1.final_action << "\n";
    return 1;
  }

  // 2. Benign zero-FP verification
  GatewayInspectParams ben;
  ben.req_id = "selftest-benign";
  ben.route_id = "POST /api/v1/notes";
  ben.field_name = "text";
  ben.field_type = "FreeText";
  ben.l2_mode = 0;
  ben.payload = "Please select your shipping address from the dropdown menu before checkout.";
  const auto r2 = svc.inspect(ben);
  if (r2.blocked || r2.final_action != "ALLOW") {
    std::cerr << "[SELF-TEST FAIL] Expected benign ALLOW, got " << r2.final_action << "\n";
    return 1;
  }

  // 3. DLP reversible redaction check
  GatewayInspectParams dlp;
  dlp.req_id = "selftest-dlp";
  dlp.route_id = "POST /v1/chat/completions";
  dlp.field_name = "prompt";
  dlp.field_type = "FreeText";
  dlp.dlp_mode = "reversible";
  dlp.l2_mode = 0;
  dlp.payload = "Summarize account for alice.sec@corp.io using key AKIAIOSFODNN7EXAMPLE.";
  const auto r3 = svc.inspect(dlp);
  if (r3.dlp_findings_count < 2 ||
      r3.dlp_redacted_payload.find("AKIAIOSFODNN7EXAMPLE") != std::string::npos) {
    std::cerr << "[SELF-TEST FAIL] Expected DLP redaction, findings=" << r3.dlp_findings_count
              << "\n";
    return 1;
  }

  // 4. Atomic invalid SecLang rejection + valid RCU snapshot bump
  uint64_t ms = 0;
  auto bad = svc.reloadRules("SecInvalidDirectiveDefinitelyBroken 123", false, false, "", ms);
  if (bad.has_value()) {
    std::cerr << "[SELF-TEST FAIL] Expected invalid SecLang reload to fail atomically\n";
    return 1;
  }
  auto good = svc.reloadRules(
      R"(SecAction "id:199001,phase:1,nolog,pass,t:none")", false, false, "", ms);
  if (!good.has_value() || *good < 2) {
    std::cerr << "[SELF-TEST FAIL] Expected valid RCU reload to bump snapshot >= 2\n";
    return 1;
  }

  std::cout << "WGE_GATEWAY_SELFTEST_OK snapshot_version=" << *good
            << " dlp_findings=" << r3.dlp_findings_count << "\n";
  return 0;
}

} // namespace

int main(int argc, char** argv) {
  GatewayConfig cfg;
  cfg.repo_root = detectRepoRoot(argc > 0 ? argv[0] : nullptr);
  const std::string default_extra = cfg.repo_root + "/deploy/rules/dynamic_l3.conf";
  if (std::filesystem::exists(default_extra)) {
    cfg.extra_rules_file = default_extra;
  }

  for (int i = 1; i < argc; ++i) {
    const std::string_view arg(argv[i]);
    auto nextVal = [&]() -> std::string {
      return (i + 1 < argc) ? std::string(argv[++i]) : std::string{};
    };
    if (arg == "--host") {
      cfg.host = nextVal();
    } else if (arg == "--port") {
      cfg.port = parseIntOr<uint16_t>(nextVal(), 18091);
    } else if (arg == "--workers") {
      cfg.workers = std::clamp<size_t>(parseIntOr<size_t>(nextVal(), 4), 1, 64);
    } else if (arg == "--repo-root") {
      cfg.repo_root = nextVal();
    } else if (arg == "--extra-rules") {
      cfg.extra_rules_file = nextVal();
    } else if (arg == "--l2-url") {
      cfg.l2_url = nextVal();
    } else if (arg == "--l2-timeout-ms") {
      cfg.l2_timeout_ms = std::clamp<uint32_t>(parseIntOr<uint32_t>(nextVal(), 25), 2, 5000);
    } else if (arg == "--self-test") {
      cfg.self_test = true;
    } else if (arg == "--help" || arg == "-h") {
      std::cout << "Usage: wge_gateway [--host 127.0.0.1] [--port 18091] [--workers 4] "
                   "[--repo-root PATH] [--extra-rules FILE] [--l2-url URL] "
                   "[--l2-timeout-ms 25] [--self-test]\n";
      return 0;
    }
  }

  std::signal(SIGINT, handleSignal);
  std::signal(SIGTERM, handleSignal);
#ifdef SIGPIPE
  std::signal(SIGPIPE, SIG_IGN);
#endif

  WgeGatewayService svc(cfg);
  std::string init_err;
  if (!svc.init(init_err)) {
    std::cerr << "[wge_gateway] Engine init failed: " << init_err << "\n";
    return 1;
  }

  if (cfg.self_test) {
    return runSelfTest(svc);
  }

  const int listen_fd = ::socket(AF_INET, SOCK_STREAM, 0);
  if (listen_fd < 0) {
    std::perror("[wge_gateway] socket");
    return 1;
  }
  int one = 1;
  (void)::setsockopt(listen_fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));

  struct sockaddr_in addr {};
  addr.sin_family = AF_INET;
  addr.sin_port = htons(cfg.port);
  if (cfg.host == "0.0.0.0" || cfg.host.empty()) {
    addr.sin_addr.s_addr = htonl(INADDR_ANY);
  } else if (::inet_pton(AF_INET, cfg.host.c_str(), &addr.sin_addr) != 1) {
    std::cerr << "[wge_gateway] Invalid IPv4 bind address: " << cfg.host << "\n";
    ::close(listen_fd);
    return 1;
  }

  if (::bind(listen_fd, reinterpret_cast<struct sockaddr*>(&addr), sizeof(addr)) != 0) {
    std::perror("[wge_gateway] bind");
    ::close(listen_fd);
    return 1;
  }
  if (::listen(listen_fd, 256) != 0) {
    std::perror("[wge_gateway] listen");
    ::close(listen_fd);
    return 1;
  }

  BoundedFdQueue work_q(1024);
  std::vector<std::thread> pool;
  pool.reserve(cfg.workers);
  for (size_t w = 0; w < cfg.workers; ++w) {
    pool.emplace_back([&]() {
      while (!g_stop_requested.load(std::memory_order_relaxed)) {
        BoundedFdQueue::Item item;
        if (!work_q.pop(item)) {
          std::this_thread::sleep_for(std::chrono::milliseconds(1));
          continue;
        }
        handleClientConnection(svc, item.fd, item.remote_ip);
        ::close(item.fd);
      }
    });
  }

  std::cout << "[wge_gateway] Listening on http://" << cfg.host << ":" << cfg.port
            << " workers=" << cfg.workers << " l2_url=" << cfg.l2_url << "\n"
            << std::flush;

  while (!g_stop_requested.load(std::memory_order_relaxed)) {
    struct pollfd pfd {};
    pfd.fd = listen_fd;
    pfd.events = POLLIN;
    const int pr = ::poll(&pfd, 1, 200);
    if (pr <= 0) continue;
    struct sockaddr_in peer {};
    socklen_t plen = sizeof(peer);
    const int cfd = ::accept(listen_fd, reinterpret_cast<struct sockaddr*>(&peer), &plen);
    if (cfd < 0) continue;
    int nodelay = 1;
    (void)::setsockopt(cfd, IPPROTO_TCP, TCP_NODELAY, &nodelay, sizeof(nodelay));
    char ip_buf[INET_ADDRSTRLEN]{};
    const char* ip_ptr = ::inet_ntop(AF_INET, &peer.sin_addr, ip_buf, sizeof(ip_buf));
    const std::string peer_ip = ip_ptr ? std::string(ip_ptr) : "127.0.0.1";
    if (!work_q.push({cfd, peer_ip})) {
      writeHttpResponse(cfd, 500, "application/json", "{\"ok\":false,\"error\":\"busy\"}");
      ::close(cfd);
    }
  }

  work_q.close();
  ::close(listen_fd);
  for (auto& t : pool) {
    if (t.joinable()) t.join();
  }
  return 0;
}
