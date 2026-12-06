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

#include <charconv>
#include <cstdint>
#include <format>
#include <string>
#include <string_view>

#include "operator_base.h"

#include "../common/dlp_scanner.h"

namespace Wge {
namespace Operator {

/**
 * First-class SecLang++ operator (`@detectDlp "<categories>:<min_findings>"`) powered by
 * Common::DlpScanner (checksum-validated Secrets & PII detector).
 *
 * Categories (comma-separated):
 *   any (default), secrets, pii, aws, alibaba, apikey, pem, jwt, cc, cn_id, cn_mobile, email, secret
 * Default min_findings: 1.
 * Emits capture string: "dlp:<count>:0x<categories_mask>"
 */
class DetectDlp final : public OperatorBase {
  DECLARE_OPERATOR_NAME(detectDlp);

public:
  struct ParsedSpec {
    uint32_t categories_mask_{Common::kDlpAllMask};
    uint32_t min_findings_{1};
    bool valid_{true};
  };

public:
  DetectDlp(std::string&& literal_value, bool is_not, std::string_view curr_rule_file_path)
      : OperatorBase(std::move(literal_value), is_not) {
    (void)curr_rule_file_path;
    spec_ = parseSpec(literal_value_);
  }

  DetectDlp(std::unique_ptr<Macro::MacroBase>&& macro, bool is_not,
            std::string_view curr_rule_file_path)
      : OperatorBase(std::move(macro), is_not) {
    (void)curr_rule_file_path;
  }

public:
  static ParsedSpec parseSpec(std::string_view raw) {
    ParsedSpec spec;
    auto trim = [](std::string_view sv) {
      while (!sv.empty() &&
             (sv.front() == ' ' || sv.front() == '\t' || sv.front() == '"' || sv.front() == '\'')) {
        sv.remove_prefix(1);
      }
      while (!sv.empty() &&
             (sv.back() == ' ' || sv.back() == '\t' || sv.back() == '"' || sv.back() == '\'')) {
        sv.remove_suffix(1);
      }
      return sv;
    };

    std::string_view s = trim(raw);
    if (s.empty()) {
      return spec;
    }

    std::string_view cats_part = s;
    std::string_view min_part;
    if (const size_t colon = s.find(':'); colon != std::string_view::npos) {
      cats_part = trim(s.substr(0, colon));
      min_part = trim(s.substr(colon + 1));
    }

    if (!cats_part.empty()) {
      uint32_t mask = Common::kDlpNone;
      size_t pos = 0;
      while (pos <= cats_part.size()) {
        const size_t comma = cats_part.find(',', pos);
        const std::string_view tok =
            trim(comma == std::string_view::npos ? cats_part.substr(pos)
                                                 : cats_part.substr(pos, comma - pos));
        using Common::Syntax::detail::iequals;
        if (iequals(tok, "any") || iequals(tok, "all")) mask |= Common::kDlpAllMask;
        else if (iequals(tok, "secrets")) mask |= Common::kDlpSecretsMask;
        else if (iequals(tok, "pii")) mask |= Common::kDlpPiiMask;
        else if (iequals(tok, "aws")) mask |= Common::kDlpAwsKey;
        else if (iequals(tok, "alibaba") || iequals(tok, "aliyun")) mask |= Common::kDlpAlibabaKey;
        else if (iequals(tok, "apikey")) mask |= Common::kDlpApiSecretKey;
        else if (iequals(tok, "pem") || iequals(tok, "private_key")) mask |= Common::kDlpPrivateKeyPem;
        else if (iequals(tok, "jwt")) mask |= Common::kDlpJwtToken;
        else if (iequals(tok, "cc") || iequals(tok, "card")) mask |= Common::kDlpCreditCard;
        else if (iequals(tok, "cn_id") || iequals(tok, "idcard")) mask |= Common::kDlpCnIdCard;
        else if (iequals(tok, "cn_mobile") || iequals(tok, "mobile")) mask |= Common::kDlpCnMobile;
        else if (iequals(tok, "email")) mask |= Common::kDlpEmail;
        else if (iequals(tok, "secret") || iequals(tok, "password")) mask |= Common::kDlpSecretAssignment;
        else if (!tok.empty()) {
          spec.valid_ = false;
          return spec;
        }
        if (comma == std::string_view::npos) break;
        pos = comma + 1;
      }
      if (mask != Common::kDlpNone) {
        spec.categories_mask_ = mask;
      }
    }

    if (!min_part.empty()) {
      uint32_t val = 0;
      auto [ptr, ec] = std::from_chars(min_part.data(), min_part.data() + min_part.size(), val);
      if (ec != std::errc{} || ptr != min_part.data() + min_part.size() || val == 0) {
        spec.valid_ = false;
        return spec;
      }
      spec.min_findings_ = val;
    }

    return spec;
  }

  void evaluate(Transaction& t, const Common::Variant& operand, Results& results) const override {
    performComparison<std::string_view, std::string_view>(
        t, operand, literal_value_, results,
        [](Transaction& tx, std::string_view left_operand, std::string_view right_operand,
           Results& results, void* user_data) {
          const auto* obj = reinterpret_cast<const DetectDlp*>(user_data);
          ParsedSpec active_spec = obj->macro_ ? parseSpec(right_operand) : obj->spec_;
          if (!active_spec.valid_ || left_operand.empty()) {
            results.emplace_back(false);
            return;
          }

          if (tx.evaluationBudget().enabled()) [[unlikely]] {
            const uint64_t cost = 1u + static_cast<uint64_t>(left_operand.size() >> 12);
            if (!tx.evaluationBudget().consume(cost, static_cast<int8_t>(tx.getCurrentPhase())))
                [[unlikely]] {
              results.emplace_back(obj->isNot());
              return;
            }
          }

          Common::DlpScanConfig cfg;
          cfg.enabled_categories = active_spec.categories_mask_;
          const Common::DlpScanResult res = Common::DlpScanner::scan(left_operand, cfg);
          if (res.findings.size() >= active_spec.min_findings_) {
            std::string capture =
                std::format("dlp:{}:0x{:x}", res.findings.size(), res.categories_mask);
            std::string_view interned = tx.internString(std::move(capture));
            results.emplace_back(true, interned);
          } else {
            results.emplace_back(false);
          }
        },
        const_cast<DetectDlp*>(this));
  }

private:
  ParsedSpec spec_;
};

} // namespace Operator
} // namespace Wge
