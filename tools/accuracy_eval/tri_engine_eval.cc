// Held-out accuracy harness for the WGE Tri-Engine (standalone, no CRS rules).
//
// Build:  g++ -std=c++23 -O2 -Isrc tools/accuracy_eval/tri_engine_eval.cc -o /tmp/tri_engine_eval
// Run:    /tmp/tri_engine_eval heldout.tsv > results.tsv
//
// Input TSV (from build_heldout_corpus.py): id, src, cls, label, field, contam, hex(payload)
// Each sample is evaluated under:
//   * its natural field type (any/free/code), and
//   * FieldType::Any (no schema) for benign free/code samples, to expose what the Anti-FP
//     field annotation is buying; and FieldType::FreeText for xss/ssti/ssrf/prompt attacks, to
//     check that annotated FreeText fields still catch domain attacks.
// Output TSV columns:
//   id src cls label contam field route fused syn_lang syn_ctx syn_conf l1 l1_top flags
// where route: 0=pass 1=gray 2=block; syn_ctx: 0 pure 1 suspicious 2 breakout 3 exfil;
// l1 is the field-aware L1 score used by the fusion (FreeText = xss/ssrf/ssti/prompt/mcp only).
#include <cstdio>
#include <iostream>
#include <sstream>
#include <string>
#include <vector>

#include "common/tri_engine_decision.h"

using namespace Wge::Common;

static std::string unhex(const std::string& h) {
  std::string out;
  out.reserve(h.size() / 2);
  auto v = [](char c) -> int {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return 0;
  };
  for (size_t i = 0; i + 1 < h.size(); i += 2) out.push_back(char(v(h[i]) * 16 + v(h[i + 1])));
  return out;
}

static FieldType parseField(const std::string& f) {
  if (f == "free") return FieldType::FreeText;
  if (f == "code") return FieldType::CodeOrPrompt;
  return FieldType::Any;
}

static const char* fieldName(FieldType t) {
  switch (t) {
  case FieldType::FreeText:
    return "free";
  case FieldType::CodeOrPrompt:
    return "code";
  default:
    return "any";
  }
}

int main(int argc, char** argv) {
  if (argc < 2) {
    std::fprintf(stderr, "usage: %s heldout.tsv\n", argv[0]);
    return 2;
  }
  FILE* fp = std::fopen(argv[1], "r");
  if (!fp) return 2;
  std::string line;
  char buf[1 << 16];
  std::vector<std::string> cols;
  std::ios::sync_with_stdio(false);
  std::cout << "id\tsrc\tcls\tlabel\tcontam\tfield\troute\tfused\tsyn_lang\tsyn_ctx\tsyn_conf\tl1\tl1_"
               "top\tflags\n";
  while (true) {
    line.clear();
    bool got = false;
    while (std::fgets(buf, sizeof(buf), fp)) {
      got = true;
      line += buf;
      if (!line.empty() && line.back() == '\n') break;
    }
    if (!got) break;
    if (!line.empty() && line.back() == '\n') line.pop_back();
    cols.clear();
    std::stringstream ss(line);
    std::string c;
    while (std::getline(ss, c, '\t')) cols.push_back(c);
    if (cols.size() < 7) continue;
    const std::string payload = unhex(cols[6]);
    const int label = std::stoi(cols[3]);
    const FieldType natural = parseField(cols[4]);
    std::vector<FieldType> fields{natural};
    if (label == 0 && natural != FieldType::Any) fields.push_back(FieldType::Any);
    if (label == 1 && natural == FieldType::Any &&
        (cols[2] == "xss" || cols[2] == "ssti" || cols[2] == "ssrf" || cols[2] == "prompt")) {
      fields.push_back(FieldType::FreeText);
    }
    for (FieldType ft : fields) {
      TriEngineInput in;
      in.payload = payload;
      in.field_type = ft;
      const TriEngineDecision d = TriEngineDecisionMatrix::evaluate(in);
      const uint8_t l1 =
          ft == FieldType::FreeText
              ? std::max({d.semantic.xss.score, d.semantic.ssrf.score, d.semantic.ssti.score,
                          d.semantic.prompt_injection.score, d.semantic.mcp_tool_abuse.score})
              : d.semantic.max_score;
      int route = d.route == TriEngineRoute::BlockHighConfidence ? 2
                  : d.route == TriEngineRoute::GrayZoneEscalateL2 ? 1
                                                                  : 0;
      std::cout << cols[0] << '\t' << cols[1] << '\t' << cols[2] << '\t' << label << '\t' << cols[5]
                << '\t' << fieldName(ft) << '\t' << route << '\t' << int(d.fused_score) << '\t'
                << int(d.syntax.lang) << '\t' << int(d.syntax.context) << '\t'
                << int(d.syntax.confidence) << '\t' << int(l1) << '\t'
                << int(d.semantic.top_category) << '\t' << d.reason_flags << '\n';
    }
  }
  std::fclose(fp);
  return 0;
}
