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
#include <charconv>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mutex>
#include <string>
#include <string_view>

#if !defined(_WIN32)
#include <arpa/inet.h>
#include <cerrno>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <sys/socket.h>
#include <unistd.h>
#endif

#include "l2_semantic_bridge.h"

namespace Wge {
namespace Common {

struct HttpL2ClientConfig {
  std::string host{"127.0.0.1"};
  uint16_t port{18080};
  std::string path{"/v1/inspect"};
};

/**
 * Production zero-dependency POSIX non-blocking HTTP/1.1 client for Stone Rhino's L2 ONNX INT8
 * Semantic Sidecar (`POST /v1/inspect`, `GET /healthz`).
 *
 * Key guarantees:
 * - Enforces a strict end-to-end `timeout_ms` deadline across non-blocking TCP `connect()`,
 *   `send(..., MSG_NOSIGNAL)`, and `recv()` via `poll()` (`TCP_NODELAY` enabled to avoid Nagle
 *   latency on sub-millisecond loopback / sidecar RPCs).
 * - Thread-safe (`inspect()` uses stack/request-local sockets with lock-guarded address cache so
 *   concurrent Envoy/gateway worker threads never contend on I/O).
 * - Sanitizes invalid stray UTF-8 sequences into `\uFFFD` during RFC 8259 JSON encoding so fuzz
 *   or binary payloads never trigger HTTP 400 decode failures or false circuit-breaker trips.
 */
class HttpL2SemanticClient final : public IL2SemanticClient {
public:
  explicit HttpL2SemanticClient(HttpL2ClientConfig cfg = {}) : cfg_(std::move(cfg)) {
    if (cfg_.path.empty() || cfg_.path[0] != '/') {
      cfg_.path = "/v1/inspect";
    }
    (void)resolveEndpoint();
  }

  [[nodiscard]] static HttpL2ClientConfig parseUrl(std::string_view url) {
    HttpL2ClientConfig out;
    std::string_view s = url;
    if (s.starts_with("http://")) {
      s.remove_prefix(7);
    } else if (s.starts_with("https://")) {
      s.remove_prefix(8);
    }
    const size_t slash = s.find('/');
    std::string_view authority = (slash == std::string_view::npos) ? s : s.substr(0, slash);
    if (slash != std::string_view::npos && slash < s.size()) {
      out.path.assign(s.substr(slash));
    }
    if (authority.empty()) {
      return out;
    }
    if (authority.front() == '[') {
      const size_t rb = authority.find(']');
      if (rb != std::string_view::npos) {
        out.host.assign(authority.substr(1, rb - 1));
        if (rb + 2 <= authority.size() && authority[rb + 1] == ':') {
          uint16_t p = 0;
          const auto sv = authority.substr(rb + 2);
          if (std::from_chars(sv.data(), sv.data() + sv.size(), p).ec == std::errc() && p > 0) {
            out.port = p;
          }
        }
        return out;
      }
    }
    const size_t colon = authority.rfind(':');
    if (colon != std::string_view::npos) {
      out.host.assign(authority.substr(0, colon));
      uint16_t p = 0;
      const auto sv = authority.substr(colon + 1);
      if (std::from_chars(sv.data(), sv.data() + sv.size(), p).ec == std::errc() && p > 0) {
        out.port = p;
      }
    } else {
      out.host.assign(authority);
    }
    return out;
  }

  [[nodiscard]] static HttpL2SemanticClient fromUrl(std::string_view url) {
    return HttpL2SemanticClient(parseUrl(url));
  }

  [[nodiscard]] const HttpL2ClientConfig& config() const noexcept { return cfg_; }

  /**
   * Lightweight health check against `GET /healthz`.
   */
  [[nodiscard]] bool healthCheck(uint32_t timeout_ms = 500, std::string* out_body = nullptr) {
#if defined(_WIN32)
    (void)timeout_ms;
    (void)out_body;
    return false;
#else
    std::string req = "GET /healthz HTTP/1.1\r\nHost: ";
    req.append(cfg_.host);
    req.append("\r\nConnection: close\r\nAccept: application/json\r\n\r\n");

    int http_status = 0;
    std::string resp_body;
    uint32_t elapsed_us = 0;
    const L2CallStatus st = executeHttpRoundTrip(req, timeout_ms, http_status, resp_body, elapsed_us);
    if (out_body != nullptr) {
      *out_body = resp_body;
    }
    return st == L2CallStatus::Ok && http_status == 200;
#endif
  }

  L2InspectResponse inspect(const L2InspectRequest& req, uint32_t timeout_ms) override {
    L2InspectResponse out;
#if defined(_WIN32)
    (void)req;
    (void)timeout_ms;
    out.status = L2CallStatus::Unavailable;
    return out;
#else
    const std::string json_body = serializeRequestJson(req);
    std::string http_req;
    http_req.reserve(json_body.size() + 192);
    http_req.append("POST ");
    http_req.append(cfg_.path);
    http_req.append(" HTTP/1.1\r\nHost: ");
    http_req.append(cfg_.host);
    http_req.push_back(':');
    http_req.append(std::to_string(cfg_.port));
    http_req.append("\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: ");
    http_req.append(std::to_string(json_body.size()));
    http_req.append("\r\n\r\n");
    http_req.append(json_body);

    int http_status = 0;
    std::string resp_body;
    uint32_t elapsed_us = 0;
    const L2CallStatus st =
        executeHttpRoundTrip(http_req, std::max<uint32_t>(1u, timeout_ms), http_status, resp_body,
                             elapsed_us);
    out.latency_us = elapsed_us;
    if (st != L2CallStatus::Ok) {
      out.status = st;
      return out;
    }
    if (http_status != 200 || !parseResponseJson(resp_body, out)) {
      out.status = L2CallStatus::Unavailable;
      return out;
    }
    out.status = L2CallStatus::Ok;
    return out;
#endif
  }

  [[nodiscard]] static std::string serializeRequestJson(const L2InspectRequest& req) {
    std::string j;
    j.reserve(req.canonical_payload.size() + 384);
    j.append("{\"request_id\":");
    appendJsonUtf8Safe(j, req.request_id);
    j.append(",\"route_id\":");
    appendJsonUtf8Safe(j, req.route_id);
    j.append(",\"target_model\":\"");
    j.append(req.target_model == L2ModelTarget::PromptGuardMcp ? "prompt_guard_mcp"
                                                               : "web_obfuscation");
    j.append("\",\"field_type\":\"");
    j.append(fieldTypeName(req.field_type));
    j.append("\",\"l1_fused_score\":");
    j.append(std::to_string(static_cast<uint32_t>(req.l1_fused_score)));
    j.append(",\"session_ctx\":{\"probing_events_60s\":");
    j.append(std::to_string(static_cast<uint32_t>(req.session_ctx.probing_events_60s)));
    j.append(",\"error_oracle_count\":");
    j.append(std::to_string(static_cast<uint32_t>(req.session_ctx.error_oracle_count)));
    j.append(",\"id_enum_velocity\":");
    j.append(std::to_string(static_cast<uint32_t>(req.session_ctx.id_enum_velocity)));
    j.append("},\"candidates\":[{\"field_name\":");
    appendJsonUtf8Safe(j, req.field_name);
    j.append(",\"canonical_value\":");
    appendJsonUtf8Safe(j, req.canonical_payload);
    j.append(",\"evasion_layers\":");
    j.append(std::to_string(static_cast<uint32_t>(req.evasion_layers)));
    j.append(",\"syntax_context\":");
    j.append(std::to_string(static_cast<uint32_t>(req.syntax_context)));
    j.append(",\"syntax_flags\":");
    j.append(std::to_string(req.syntax_flags));
    j.append(",\"semantic_signals_mask\":");
    j.append(std::to_string(req.semantic_signals_mask));
    j.append("}]}");
    return j;
  }

  [[nodiscard]] static bool parseResponseJson(std::string_view json, L2InspectResponse& out) {
    std::string action_str;
    if (!extractJsonString(json, "\"action\"", action_str)) {
      return false;
    }
    if (Syntax::detail::iequals(action_str, "BLOCK")) {
      out.action = L2Action::Block;
    } else if (Syntax::detail::iequals(action_str, "CHALLENGE")) {
      out.action = L2Action::Challenge;
    } else if (Syntax::detail::iequals(action_str, "REDACT")) {
      out.action = L2Action::Redact;
    } else if (Syntax::detail::iequals(action_str, "ALLOW")) {
      out.action = L2Action::Allow;
    } else {
      return false;
    }

    double prob = 0.0;
    if (!extractJsonNumber(json, "\"malicious_prob\"", prob) || !std::isfinite(prob)) {
      return false;
    }
    out.malicious_prob = static_cast<float>(std::clamp(prob, 0.0, 1.0));

    std::string label;
    if (extractJsonString(json, "\"threat_label\"", label)) {
      if (label.size() > 128) {
        label.resize(128);
      }
      out.threat_label = std::move(label);
    }
    return true;
  }

private:
  [[nodiscard]] static std::string_view fieldTypeName(FieldType ft) noexcept {
    switch (ft) {
    case FieldType::Int64: return "int64";
    case FieldType::UInt64: return "uint64";
    case FieldType::Uuid: return "uuid";
    case FieldType::Email: return "email";
    case FieldType::Iso8601DateTime: return "iso8601_datetime";
    case FieldType::AsciiAlnum: return "ascii_alnum";
    case FieldType::Enum: return "enum";
    case FieldType::Hex: return "hex";
    case FieldType::Ipv4: return "ipv4";
    case FieldType::FreeText: return "free_text";
    case FieldType::CodeOrPrompt: return "code_or_prompt";
    case FieldType::Any:
    default: return "any";
    }
  }

  static void appendJsonUtf8Safe(std::string& out, std::string_view sv) {
    static constexpr char kHex[] = "0123456789abcdef";
    out.push_back('"');
    const size_t n = sv.size();
    size_t i = 0;
    while (i < n) {
      const unsigned char b0 = static_cast<unsigned char>(sv[i]);
      if (b0 < 0x80u) {
        switch (b0) {
        case '"': out.append("\\\""); break;
        case '\\': out.append("\\\\"); break;
        case '\b': out.append("\\b"); break;
        case '\f': out.append("\\f"); break;
        case '\n': out.append("\\n"); break;
        case '\r': out.append("\\r"); break;
        case '\t': out.append("\\t"); break;
        default:
          if (b0 < 0x20u) {
            char esc[6] = {'\\', 'u', '0', '0', kHex[(b0 >> 4) & 0xFu], kHex[b0 & 0xFu]};
            out.append(esc, 6);
          } else {
            out.push_back(static_cast<char>(b0));
          }
          break;
        }
        ++i;
        continue;
      }
      // Validate UTF-8 multi-byte sequence; replace malformed bytes with \ufffd
      if (b0 >= 0xC2u && b0 <= 0xDFu && i + 1 < n) {
        const unsigned char b1 = static_cast<unsigned char>(sv[i + 1]);
        if ((b1 & 0xC0u) == 0x80u) {
          out.append(sv.data() + i, 2);
          i += 2;
          continue;
        }
      } else if (b0 >= 0xE0u && b0 <= 0xEFu && i + 2 < n) {
        const unsigned char b1 = static_cast<unsigned char>(sv[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(sv[i + 2]);
        const bool valid3 =
            ((b1 & 0xC0u) == 0x80u) && ((b2 & 0xC0u) == 0x80u) &&
            !(b0 == 0xE0u && b1 < 0xA0u) && !(b0 == 0xEDu && b1 >= 0xA0u);
        if (valid3) {
          out.append(sv.data() + i, 3);
          i += 3;
          continue;
        }
      } else if (b0 >= 0xF0u && b0 <= 0xF4u && i + 3 < n) {
        const unsigned char b1 = static_cast<unsigned char>(sv[i + 1]);
        const unsigned char b2 = static_cast<unsigned char>(sv[i + 2]);
        const unsigned char b3 = static_cast<unsigned char>(sv[i + 3]);
        const bool valid4 =
            ((b1 & 0xC0u) == 0x80u) && ((b2 & 0xC0u) == 0x80u) && ((b3 & 0xC0u) == 0x80u) &&
            !(b0 == 0xF0u && b1 < 0x90u) && !(b0 == 0xF4u && b1 >= 0x90u);
        if (valid4) {
          out.append(sv.data() + i, 4);
          i += 4;
          continue;
        }
      }
      out.append("\\ufffd");
      ++i;
    }
    out.push_back('"');
  }

  [[nodiscard]] static size_t findJsonValueStart(std::string_view json,
                                                 std::string_view quoted_key) noexcept {
    size_t pos = 0;
    while ((pos = json.find(quoted_key, pos)) != std::string_view::npos) {
      size_t p = pos + quoted_key.size();
      while (p < json.size() && Syntax::detail::isAsciiSpace(json[p])) ++p;
      if (p < json.size() && json[p] == ':') {
        ++p;
        while (p < json.size() && Syntax::detail::isAsciiSpace(json[p])) ++p;
        return p;
      }
      pos += quoted_key.size();
    }
    return std::string_view::npos;
  }

  [[nodiscard]] static bool extractJsonString(std::string_view json, std::string_view quoted_key,
                                              std::string& out) {
    const size_t p = findJsonValueStart(json, quoted_key);
    if (p == std::string_view::npos || p >= json.size() || json[p] != '"') {
      return false;
    }
    out.clear();
    size_t i = p + 1;
    while (i < json.size()) {
      const char c = json[i];
      if (c == '"') {
        return true;
      }
      if (c == '\\' && i + 1 < json.size()) {
        const char nx = json[++i];
        switch (nx) {
        case '"': out.push_back('"'); break;
        case '\\': out.push_back('\\'); break;
        case '/': out.push_back('/'); break;
        case 'n': out.push_back('\n'); break;
        case 'r': out.push_back('\r'); break;
        case 't': out.push_back('\t'); break;
        default: out.push_back(nx); break;
        }
      } else {
        out.push_back(c);
      }
      ++i;
    }
    return false;
  }

  [[nodiscard]] static bool extractJsonNumber(std::string_view json, std::string_view quoted_key,
                                              double& out) {
    const size_t p = findJsonValueStart(json, quoted_key);
    if (p == std::string_view::npos || p >= json.size()) {
      return false;
    }
    size_t e = p;
    while (e < json.size() &&
           (Syntax::detail::isAsciiDigit(json[e]) || json[e] == '.' || json[e] == '-' ||
            json[e] == '+' || json[e] == 'e' || json[e] == 'E')) {
      ++e;
    }
    if (e == p || e - p > 48) {
      return false;
    }
    char num_buf[64];
    std::memcpy(num_buf, json.data() + p, e - p);
    num_buf[e - p] = '\0';
    char* end_ptr = nullptr;
    const double val = std::strtod(num_buf, &end_ptr);
    if (end_ptr != num_buf + (e - p) || !std::isfinite(val)) {
      return false;
    }
    out = val;
    return true;
  }

#if !defined(_WIN32)
  struct ResolvedAddr {
    sockaddr_storage storage{};
    socklen_t len{0};
    int family{AF_INET};
    bool valid{false};
  };

  [[nodiscard]] bool resolveEndpoint() {
    ResolvedAddr res;
    // Fast path for IPv4 literals (`127.0.0.1`) with zero DNS syscalls
    sockaddr_in v4{};
    v4.sin_family = AF_INET;
    v4.sin_port = htons(cfg_.port);
    if (::inet_pton(AF_INET, cfg_.host.c_str(), &v4.sin_addr) == 1) {
      std::memcpy(&res.storage, &v4, sizeof(v4));
      res.len = sizeof(v4);
      res.family = AF_INET;
      res.valid = true;
      std::lock_guard<std::mutex> lk(addr_mu_);
      cached_addr_ = res;
      return true;
    }

    sockaddr_in6 v6{};
    v6.sin6_family = AF_INET6;
    v6.sin6_port = htons(cfg_.port);
    if (::inet_pton(AF_INET6, cfg_.host.c_str(), &v6.sin6_addr) == 1) {
      std::memcpy(&res.storage, &v6, sizeof(v6));
      res.len = sizeof(v6);
      res.family = AF_INET6;
      res.valid = true;
      std::lock_guard<std::mutex> lk(addr_mu_);
      cached_addr_ = res;
      return true;
    }

    addrinfo hints{};
    hints.ai_family = AF_UNSPEC;
    hints.ai_socktype = SOCK_STREAM;
    addrinfo* list = nullptr;
    const std::string port_str = std::to_string(cfg_.port);
    if (::getaddrinfo(cfg_.host.c_str(), port_str.c_str(), &hints, &list) != 0 || list == nullptr) {
      return false;
    }
    if (list->ai_addrlen <= sizeof(res.storage)) {
      std::memcpy(&res.storage, list->ai_addr, list->ai_addrlen);
      res.len = static_cast<socklen_t>(list->ai_addrlen);
      res.family = list->ai_family;
      res.valid = true;
    }
    ::freeaddrinfo(list);
    if (res.valid) {
      std::lock_guard<std::mutex> lk(addr_mu_);
      cached_addr_ = res;
    }
    return res.valid;
  }

  [[nodiscard]] ResolvedAddr getOrResolveAddr() {
    {
      std::lock_guard<std::mutex> lk(addr_mu_);
      if (cached_addr_.valid) {
        return cached_addr_;
      }
    }
    (void)resolveEndpoint();
    std::lock_guard<std::mutex> lk(addr_mu_);
    return cached_addr_;
  }

  [[nodiscard]] L2CallStatus executeHttpRoundTrip(std::string_view raw_req, uint32_t timeout_ms,
                                                  int& out_http_status, std::string& out_body,
                                                  uint32_t& out_elapsed_us) {
    const auto t0 = std::chrono::steady_clock::now();
    const auto deadline = t0 + std::chrono::milliseconds(timeout_ms);
    auto updateElapsed = [&]() noexcept {
      const auto us = std::chrono::duration_cast<std::chrono::microseconds>(
                          std::chrono::steady_clock::now() - t0)
                          .count();
      out_elapsed_us =
          us > 0 ? static_cast<uint32_t>(std::min<int64_t>(us, 1'000'000'000LL)) : 0u;
    };
    auto remainingMs = [&]() noexcept -> int {
      const auto now = std::chrono::steady_clock::now();
      if (now >= deadline) {
        return 0;
      }
      const auto ms =
          std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
      return static_cast<int>(std::max<int64_t>(1, ms));
    };

    const ResolvedAddr addr = getOrResolveAddr();
    if (!addr.valid) {
      updateElapsed();
      return L2CallStatus::Unavailable;
    }

#if defined(SOCK_NONBLOCK) && defined(SOCK_CLOEXEC)
    const int fd = ::socket(addr.family, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
#else
    const int fd = ::socket(addr.family, SOCK_STREAM, 0);
    if (fd >= 0) {
      const int fl = ::fcntl(fd, F_GETFL, 0);
      if (fl >= 0) (void)::fcntl(fd, F_SETFL, fl | O_NONBLOCK);
      (void)::fcntl(fd, F_SETFD, FD_CLOEXEC);
    }
#endif
    if (fd < 0) {
      updateElapsed();
      return L2CallStatus::Unavailable;
    }
    struct FdGuard {
      int s;
      ~FdGuard() {
        if (s >= 0) ::close(s);
      }
    } guard{fd};

    int one = 1;
    (void)::setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof(one));

    const int rc = ::connect(fd, reinterpret_cast<const sockaddr*>(&addr.storage), addr.len);
    if (rc < 0) {
      if (errno != EINPROGRESS) {
        updateElapsed();
        return L2CallStatus::Unavailable;
      }
      for (;;) {
        if (std::chrono::steady_clock::now() >= deadline) {
          updateElapsed();
          return L2CallStatus::Timeout;
        }
        pollfd pfd{fd, POLLOUT, 0};
        const int pr = ::poll(&pfd, 1, remainingMs());
        if (pr == 0) {
          updateElapsed();
          return L2CallStatus::Timeout;
        }
        if (pr < 0) {
          if (errno == EINTR) continue;
          updateElapsed();
          return L2CallStatus::Unavailable;
        }
        int so_err = 0;
        socklen_t slen = sizeof(so_err);
        if (::getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &slen) < 0 || so_err != 0) {
          updateElapsed();
          return L2CallStatus::Unavailable;
        }
        break;
      }
    }

    // Send HTTP request under deadline without SIGPIPE
    size_t sent = 0;
    while (sent < raw_req.size()) {
      if (std::chrono::steady_clock::now() >= deadline) {
        updateElapsed();
        return L2CallStatus::Timeout;
      }
#if defined(MSG_NOSIGNAL)
      const int send_flags = MSG_NOSIGNAL;
#else
      const int send_flags = 0;
#endif
      const ssize_t n = ::send(fd, raw_req.data() + sent, raw_req.size() - sent, send_flags);
      if (n > 0) {
        sent += static_cast<size_t>(n);
        continue;
      }
      if (n < 0 && errno == EINTR) continue;
      if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
        pollfd pfd{fd, POLLOUT, 0};
        const int pr = ::poll(&pfd, 1, remainingMs());
        if (pr == 0) {
          updateElapsed();
          return L2CallStatus::Timeout;
        }
        if (pr < 0 && errno != EINTR) {
          updateElapsed();
          return L2CallStatus::Unavailable;
        }
        continue;
      }
      updateElapsed();
      return L2CallStatus::Unavailable;
    }

    // Receive HTTP response up to 16KB under deadline
    std::string raw_resp;
    raw_resp.reserve(1024);
    size_t hdr_end = std::string::npos;
    size_t expected_body_len = std::string::npos;
    char buf[2048];

    for (;;) {
      if (hdr_end != std::string::npos && expected_body_len != std::string::npos &&
          raw_resp.size() >= hdr_end + expected_body_len) {
        break;
      }
      if (raw_resp.size() >= 16384u) {
        break;
      }
      if (std::chrono::steady_clock::now() >= deadline) {
        updateElapsed();
        return L2CallStatus::Timeout;
      }
      pollfd pfd{fd, POLLIN, 0};
      const int pr = ::poll(&pfd, 1, remainingMs());
      if (pr == 0) {
        updateElapsed();
        return L2CallStatus::Timeout;
      }
      if (pr < 0) {
        if (errno == EINTR) continue;
        updateElapsed();
        return L2CallStatus::Unavailable;
      }
      const ssize_t n = ::recv(fd, buf, sizeof(buf), 0);
      if (n == 0) {
        break; // Peer closed cleanly
      }
      if (n < 0) {
        if (errno == EINTR) continue;
        if (errno == EAGAIN || errno == EWOULDBLOCK) continue;
        updateElapsed();
        return L2CallStatus::Unavailable;
      }
      raw_resp.append(buf, static_cast<size_t>(n));
      if (hdr_end == std::string::npos) {
        const size_t sep = raw_resp.find("\r\n\r\n");
        if (sep != std::string::npos) {
          hdr_end = sep + 4;
          expected_body_len = parseContentLength(std::string_view(raw_resp.data(), sep));
        }
      }
    }

    updateElapsed();
    if (hdr_end == std::string::npos || raw_resp.size() < 12 || !raw_resp.starts_with("HTTP/1.")) {
      return L2CallStatus::Unavailable;
    }
    const size_t sp = raw_resp.find(' ');
    if (sp == std::string::npos || sp + 4 > hdr_end) {
      return L2CallStatus::Unavailable;
    }
    int status_code = 0;
    if (std::from_chars(raw_resp.data() + sp + 1, raw_resp.data() + sp + 4, status_code).ec !=
        std::errc()) {
      return L2CallStatus::Unavailable;
    }
    out_http_status = status_code;
    const size_t avail_body = raw_resp.size() - hdr_end;
    if (expected_body_len != std::string::npos && avail_body < expected_body_len) {
      return L2CallStatus::Unavailable;
    }
    const size_t copy_len =
        (expected_body_len != std::string::npos) ? expected_body_len : avail_body;
    out_body.assign(raw_resp.data() + hdr_end, copy_len);
    return L2CallStatus::Ok;
  }

  [[nodiscard]] static size_t parseContentLength(std::string_view headers) noexcept {
    size_t pos = 0;
    while (pos < headers.size()) {
      const size_t eol = headers.find("\r\n", pos);
      const std::string_view line =
          (eol == std::string_view::npos) ? headers.substr(pos) : headers.substr(pos, eol - pos);
      if (Syntax::detail::istartsWith(line, "content-length:")) {
        std::string_view v = line.substr(15);
        while (!v.empty() && (v.front() == ' ' || v.front() == '\t')) v.remove_prefix(1);
        size_t len = 0;
        if (std::from_chars(v.data(), v.data() + v.size(), len).ec == std::errc() &&
            len <= 65536u) {
          return len;
        }
      }
      if (eol == std::string_view::npos) break;
      pos = eol + 2;
    }
    return std::string::npos;
  }

  std::mutex addr_mu_;
  ResolvedAddr cached_addr_{};
#endif

  HttpL2ClientConfig cfg_;
};

} // namespace Common
} // namespace Wge
