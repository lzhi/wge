# WGE Unified Architecture & Optimization Summary (Wave 1–4)

This document summarizes the complete set of safety, concurrency, throughput, Tri-Engine detection, DLP, Explainability ABI, and Envoy production-hardening upgrades unified on `main` (92+ commits on top of upstream `stone-rhino/wge` `e7033ac`).

---

## 1. Architecture Overview

```mermaid
flowchart LR
    REQ["HTTP / API / DB / AI-MCP Traffic"] --> POOL["TransactionPool / EngineSnapshotManager (RCU)"]
    POOL --> GATE["PhaseRuleGate + ByteMask256 / SWAR Fast Path"]
    GATE --> R1["Layer 1: OWASP CRS / SecLang++ Rules"]
    GATE --> CANON["AutoCanonicalize (Single-Pass, LUT)"]
    CANON --> R2["Layer 2: 11-Lang Zero-Alloc AST Engine (@syntaxAst)"]
    CANON --> R3["Layer 3: 8-Domain L1 Micro-Semantics (@semanticScore)"]
    CANON --> DLP["Checksum DLP & Reversible AI Redaction (@detectDlp)"]
    R1 & R2 & R3 --> FUSE["TriEngineDecisionMatrix + SessionRiskTracker"]
    FUSE -->|"PassFast (0.8 ns Explain Off)"| ALLOW["Allow"]
    FUSE -->|"BlockHighConfidence"| BLOCK["Block + Lazy ExplainRecord v1"]
    FUSE -->|"GrayZone (1-5%)"| L2["L2GrayZoneDispatcher (CAS HalfOpen, 15ms SLA)"]
    L2 --> EXPLAIN["ExplainSerializer v1 (JSON / Protobuf, 83 Signals)"]
```

---

## 2. Core Modules & File Map

| Capability | Key Source Files | SecLang++ / Companion Assets |
|---|---|---|
| **Core CRS Perf & Safety** | `src/engine.{h,cc}`, `src/transaction.{h,cc}`, `src/transaction_pool.h`, `src/engine_snapshot.h`, `src/rule.{h,cc}`, `src/common/ragel/{query_param,uri_parser,xml,multi_part,json}.{rl,h,cc}` | `LocalTransactionPool`, `TransactionPool` (`shared_ptr<const Engine>` pinned), `PhaseRuleGate`, `EvaluationBudget`, `EngineMetrics` |
| **11-Language Zero-Alloc AST Engine** | `src/common/syntax/{syntax_types,syntax_engine,sql_syntax_analyzer,xss_syntax_analyzer,cmd_ssti_syntax_analyzer,ssrf_syntax_analyzer,nosql_xxe_syntax_analyzer,deser_proto_syntax_analyzer,mcp_syntax_analyzer}.h` | `@syntaxAst` (`sql`, `db_sql`, `xss`, `cmd`, `ssti`, `ssrf`, `nosql`, `xxe`, `deser`, `proto`, `mcp`, `any`) |
| **8-Domain L1 Micro-Semantics & Auto-Decode** | `src/common/auto_canonicalize.h`, `src/common/semantic_scorer.h`, `src/common/field_contract.h` | `t:autoDecode`, `@semanticScore` |
| **Tri-Engine Fusion, Session Risk & L2 Bridge** | `src/common/tri_engine_decision.h`, `src/common/session_risk_tracker.h`, `src/common/l2_semantic_bridge.h` | `proto/tri_engine_l2.proto`, `tools/l2_sidecar/server.py` |
| **Checksum DLP & Reversible AI Redaction** | `src/common/dlp_scanner.h`, `src/operator/detect_dlp.h` | `@detectDlp` (Phase 2 inbound & Phase 4 outbound; GB 11643-1999 CN ID, MIIT mobile, Luhn CC incl. Mastercard 2-series, AWS/Alibaba/API keys, JWT, PEM) |
| **Lazy Explainability Raw ABI v1** | `src/common/explainability.h`, `proto/wge_explain_v1.proto` | [Explainability Integration Kit](../explainability_integration_kit/INTEGRATION_GUIDE.md), `signal_dictionary_v1.json` (83 signals), `sample_explain_records_v1.jsonl` |
| **Schema Compiler & Ops Tooling** | `tools/schema_compiler/{compile_contracts,infer_from_traffic}.py`, `tools/fp_triage/generate_exemption.py`, `tools/explain_kit/validate_explain_samples.py` | Safe C++/SecLang codegen, passive traffic contract inference, automated exemption drafting |
| **Benchmarks & Test Suites** | `benchmarks/wge/main.cc` (`--pool` + P50/P95/P99), `benchmarks/tri_engine_bench.cc`, `test/common/wave4_*.cc`, `test/integration/08..13_*.cc` | 467 GTests (54 suites), 500k structured fuzz iterations, ASan/UBSan + TSan clean |

---

## 3. Verified Linux CI & Benchmark Results

Environment: Intel Xeon 6975P-C (4 vCPU), Ubuntu 24.04, GCC 13, 3-round interleaved A/B.

### 3.1 OWASP CRS v4.3.0 Throughput (`c=4, n=50000`)

| Allocator | Upstream `main` (`e7033ac`) | Unified `--pool` (`5c24634`) | Speedup vs Upstream | Latency (P50 / P95 / P99) |
|---|---:|---:|---:|---:|
| **glibc** | 10,239.4 QPS | **18,749.5 QPS** | **+83.11%** | `169.3 / 341.5 / 792.0 µs` |
| **TCMalloc** | 11,527.0 QPS | **19,983.2 QPS** (peak **20,041.6**) | **+73.36%** | `162.5 / 313.4 / 759.1 µs` |

### 3.2 Tri-Engine / AST / DLP / Explainability Micro-Benchmarks (`benchmarks/tri_engine_bench.cc`)

| Benchmark | Pre-Wave-4 (`1439887`) | Unified (`5c24634`) | Speedup |
|---|---:|---:|---:|
| `dlp_4kb_benign` / `dlp_64kb_benign` | `53.6 µs` / `813.1 µs` | **`10.8 µs` / `164.9 µs`** | **4.96× / 4.93×** |
| `dlp_4kb_secrets` | `47.7 µs` | **`11.4 µs`** | **4.19×** |
| `tri_engine_benign` / `tri_engine_attack` | `4.42 µs` / `6.58 µs` | **`1.88 µs` / `3.09 µs`** | **2.36× / 2.13×** |
| `semantic_benign` / `semantic_attack` | `3.63 µs` / `2.79 µs` | **`1.68 µs` / `1.46 µs`** | **2.16× / 1.91×** |
| `syntax_any_benign` / `auto_canon_benign` | `4.15 µs` / `113.4 ns` | **`2.28 µs` / `76.5 ns`** | **1.82× / 1.48×** |
| `explain_off_check` / `explain_build_json` | `0.8 ns` / `3.88 µs` | **`0.8 ns` / `3.83 µs`** | **0-overhead / 1.01×** |

### 3.3 Verification Matrix

- **Unit & Integration**: **467 / 467 GTests PASS** across 54 suites (including 12-class schema-less coverage matrix `TPR=100% / FPR=0%`, 200-sample Tri-Engine accuracy `TPR=100% / INLINE_FPR=0%`, and 43 red-team FN + 13 production FP regression vectors).
- **Fuzzing**: **500,000 deterministic structured fuzz iterations** (Anti-DoS parsers, 11-lang AST, SSRF IPv6/URL, Explainability, DLP) with **0 crashes / 0 timeouts**.
- **Sanitizers**: Full suite + 4-thread CRS & Tri-Engine stress clean under **ASan + UBSan** and **TSan** (0 leaks, 0 UB, 0 data races, 0 new `thread_local`).

---

## 4. Deep-Dive Architecture Docs

- [Tri-Engine Detection Blueprint](./tri_engine_blueprint.md)
- [Explainability Raw ABI v1 Design](./explainability_raw_abi.md)
- [Global Web / API / DB / AI-MCP Security Tech Radar](./global_tech_radar.md)
- [Explainability Visualization Integration Kit](../explainability_integration_kit/INTEGRATION_GUIDE.md)
