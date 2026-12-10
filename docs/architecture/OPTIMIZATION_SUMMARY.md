# WGE Unified Architecture, Optimization & Production Go-Live Summary

This document summarizes the complete set of safety, concurrency, throughput, 11-language AST, 8-domain L1 micro-semantics, quantized ONNX INT8 L2 sidecar, checksum DLP, Explainability Raw ABI v1, automated L3 governance, and C++23 production gateway capabilities unified in Stone Rhino WGE (on top of upstream `stone-rhino/wge` `e7033ac`).

---

## 1. End-to-End Production Architecture

```mermaid
flowchart LR
    REQ["HTTP / API / DB / AI-MCP / Envoy ext_proc"] --> GW["wge_gateway (Multi-Threaded C++23)<br/>EngineSnapshotManager (Lock-Free RCU)"]
    GW --> GATE["PhaseRuleGate + ByteMask256 / SSE2 Fast Path"]
    GATE --> R1["Layer 1: OWASP CRS v4.3.0 / SecLang++"]
    GATE --> CANON["AutoCanonicalize + Head/Tail/Mid-512KB Windowing"]
    CANON --> R2["Layer 2: 11-Lang Zero-Alloc AST (@syntaxAst)"]
    CANON --> R3["Layer 3: 8-Domain L1 Micro-Semantics (@semanticScore)"]
    CANON --> DLP["Checksum DLP & Reversible AI Tokenization (@detectDlp)"]
    R1 & R2 & R3 --> FUSE["TriEngineDecisionMatrix + SessionRiskTracker"]
    FUSE -->|"PassFast (0.8 ns Explain Off)"| ALLOW["ALLOW (200 / CONTINUE)"]
    FUSE -->|"BlockHighConfidence"| BLOCK["BLOCK (403) + 4KB ExplainRecord v1"]
    FUSE -->|"GrayZone [20..69]"| L2["HttpL2SemanticClient -> ONNX INT8 Sidecar<br/>PromptGuard INT8 + WebGrayZone INT8"]
    L2 --> EXPLAIN["ExplainSerializer v1 (122 Signals) -> SOC Platform (:18090)"]
    L3PIPE["L3 Closed-Loop Governance Pipeline"] -->|"POST /v1/reload (Zero-Downtime RCU)"| GW
```

---

## 2. Core Modules & Production Asset Map

| Capability | Key Source Files | Production Binaries / Companion Assets |
|---|---|---|
| **Core CRS Perf, RCU & Safety** | `src/engine.{h,cc}`, `src/transaction.{h,cc}`, `src/transaction_pool.h`, `src/engine_snapshot.h`, `src/common/{evaluation_budget,engine_metrics}.h` | `LocalTransactionPool`, `EngineSnapshotManager` (atomic RCU hot-reload + rollback), `EvaluationBudget` |
| **11-Language Zero-Alloc AST Engine** | `src/common/syntax/{syntax_types,syntax_engine,sql_syntax_analyzer,xss_syntax_analyzer,cmd_ssti_syntax_analyzer,ssrf_syntax_analyzer,nosql_xxe_syntax_analyzer,deser_proto_syntax_analyzer,mcp_syntax_analyzer}.h` | `@syntaxAst` (`sql`, `db_sql`, `xss`, `cmd`, `ssti`, `ssrf`, `nosql`, `xxe`, `deser`, `proto`, `mcp`, `any`), two-anchor SSE2 SIMD + `TrigramBloom1024` + `512KB` interior density windowing |
| **8-Domain L1 Micro-Semantics & Auto-Decode** | `src/common/auto_canonicalize.h`, `src/common/semantic_scorer.h`, `src/common/field_contract.h` | `t:autoDecode` (incl. zero-width UTF-8 stripping & zero-alloc Base64 arg inspection), `@semanticScore` |
| **Tri-Engine Fusion, Session Risk & HTTP/ONNX L2** | `src/common/tri_engine_decision.h`, `src/common/session_risk_tracker.h`, `src/common/l2_semantic_bridge.h`, `src/common/l2_http_client.h` | `tools/l2_sidecar/{server.py,features.py,train_quantize_onnx.py}`, `models/{wge_prompt_guard_int8.onnx,wge_web_grayzone_int8.onnx,model_manifest.json}` |
| **Checksum DLP & Reversible AI Redaction** | `src/common/dlp_scanner.h`, `src/common/redaction.h`, `src/operator/detect_dlp.h` | `@detectDlp`, `tools/dlp_dbsql_eval/dlp_dbsql_bench.cc` (`24,000`-sample benchmark: ISO/IEC 7812 IIN+Luhn, GB 11643-1999 CN ID, Stripe/GitHub/OpenAI/AWS/Alibaba keys, JWT, PEM) |
| **Explainability Raw ABI v1 & SOC Platform** | `src/common/explainability.h`, `proto/wge_explain_v1.proto`, `tools/explain_kit/{wge_explain_cli.cc,validate_explain_samples.py}` | `signal_dictionary_v1.json` (**122 signals**), `tools/soc_platform/{server.py,static/index.html}` |
| **Production Gateway, L3 Pipeline & Deployment** | `tools/wge_gateway/wge_gateway.cc`, `tools/l3_control_plane/pipeline.py`, `tools/schema_compiler/*.py`, `tools/fp_triage/generate_exemption.py` | `deploy/{Dockerfile,docker-compose.yml,envoy.yaml,start_live_stack.sh,smoke_test_stack.py}` |

---

## 3. Verified Linux CI & Production Benchmark Matrix

Environment: Intel Xeon 6975P-C, Ubuntu 24.04, GCC 13, C++23 (`-O3 -DNDEBUG` Release & `100%` unfiltered ASan+UBSan+LSan).

### 3.1 Throughput & Latency Benchmarks

| Workload | Baseline | Production Go-Live | Result |
|---|---:|---:|---|
| **OWASP CRS v4.3.0 (`c=4, n=50000`, glibc / TCMalloc)** | `10,239` / `11,527 QPS` | **`18,750` / `19,983 QPS`** | **+83.1% / +73.4%** vs upstream |
| **`4KB` Long-Text Prompt (`CodeOrPrompt >=2KB`, `n=821`)** | `P50 465.3 µs` / `P99 1,347.6 µs` | **`P50 83.2 µs` / `P99 273.2 µs`** | **5.6× faster, `< 300 µs` P99 SLA** |
| **`20,000`-Sample Checksum DLP + Reversible Redaction** | `53.6 µs / 4KB` | **`P50 0.30 µs` / `P99 1.91 µs`** | **`100.00%` Recall, `0.00%` Hard-Neg FPR, `0` leaks** |
| **`4,000`-Sample DB Full-SQL AST (`SyntaxLang::DbSql`)** | — | **`P50 0.82 µs` / `P99 2.92 µs`** | **`100.00%` Recall, `0.00%` OLTP/BI FPR** |
| **Quantized ONNX INT8 L2 Sidecar (`MatMulInteger`, ~787 KB)** | — | **`P50 0.39–1.87 ms` / `P99 1.44–5.56 ms`** | **3.98× compression, `< 15 ms` SLA** |

### 3.2 Held-Out External Cold Accuracy & Sanitizer Gates

- **Unit, Integration & Fuzzing**: **`521 / 521` GTests PASS** across 60 suites in **both Release and `100%` unfiltered ASan+UBSan+LSan** (`500,000` structured fuzz iterations, `0` leaks, `0` UB).
- **External Unseen Web/API Cold Suite (`20` OSS repos, `n=4,896`, `overlap=0`)**:
  - WGE Standalone Inline: **`88.73%`** (surpassing OWASP CRS-PL2 `83.4%` while cutting benign tech-doc FPR from `45.2%` to `0.5%`, and `0.0%` on GoTestWAF & Nemesida official FP suites).
  - CRS-PL2 + WGE Joint (`Blk + Gray/L2`): **`97.24%`** (`94.89%` end-to-end on strict 30% held-out slice with `wge_web_grayzone_int8.onnx`, ROC-AUC **`0.9935`**).
- **Wild Narrative LLM Jailbreaks (`verazuo/jailbreak_llms` CCS 2024, strict 30% held-out `n=419`)**:
  - Deterministic L1 alone `21.24%` -> **End-to-End L1 + `wge_prompt_guard_int8.onnx` = `69.69%`** (ROC-AUC **`0.9602`**, clean held-out prompt FPR **`0.42%`**).
- **Live 3-Service Stack Smoke & Concurrency Gate (`deploy/smoke_test_stack.py`)**: All **10/10** production gates green (CRS + Tri-Engine + `128KB` mid-body windowing + ONNX INT8 HTTP escalation + DLP reversible/static redaction + Envoy `/envoy/ext_proc` + atomic invalid-rule rollback + L3 automated governance RCU snapshot bump + 64-request multi-threaded burst).
