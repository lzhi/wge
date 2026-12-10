# WGE 项目全栈生产上线状态与架构验收总表

- **更新时间**：2026-12-10
- **代码仓库**：https://github.com/lzhi/wge
- **原始上游基线**：`stone-rhino/wge`（`e7033ac`，标准 ModSecurity v3 / SecLang C++20 WAF 引擎）
- **生产上线分支**：`feat/production-golive-v1`（已与 `origin/main` 完整对齐并完成三层在线生产栈全链路验收）

---

## 一、生产上线闭环总览（Claude 评审建议 100% 落地对照）

针对外部客观评审（Claude Review Section 5）与前期路线图列出的 **P0 / P1 / P2 全部待办事项**，本轮已完成从底层 C++23 引擎算法到 ONNX INT8 语义模型侧车、多线程 C++ 生产网关、L3 自动化治理闭环、容器化 SOC 平台及 Docker/Envoy 一键部署的**全量入库与在线联调**：

| 原评审风险 / 待办项 | 本轮落地方案与入库代码路径 | 实测验收结果 |
|---|---|---|
| **1. `4KB` 长文本 Prompt P99 延迟偏高 (`1.61 ms`)** | `src/common/syntax/syntax_types.h`（双锚点 SSE2 SIMD `icontains` + `1024-bit` 三元组 `TrigramBloom1024`）+ `mcp_syntax_analyzer.h` / `deser_proto_syntax_analyzer.h` 单遍归一化预筛 | `>=2KB` 长文本 `CodeOrPrompt` (`n=821`) **P50 `465.3 µs -> 83.2 µs` (5.6×)，P99 `1,347.6 µs -> 273.2 µs` (`< 300 µs` SLA 达成)** |
| **2. `128KB` 大包正中央藏匿载荷盲区** | `src/common/syntax/syntax_engine.h` (`findInteriorAttackWindow` `O(n)` 512B 符号密度与多样性滑窗，最大 `512KB`) + `tri_engine_decision.h` 双引擎中段窗口与字节偏移钳制 | `64KB 'A' + SQLi/RCE + 64KB 'A'` **100% 检出拦截**，纯 `128KB 'A'` 正常大包 **`PassFast` 零误报**，Explain 偏移 `0` 越界 |
| **3. 外部冷测残余长尾子类 (`nemesida` / `ssti`)** | `sql_syntax_analyzer.h`（`[expr]` 数组键注入 + Mode 5 `","` 跨引号关键字去碎片）、`ssrf_syntax_analyzer.h`（`url=///` & `[::ffff:...]`）、`deser_proto_syntax_analyzer.h`（数字前缀 CRLF）、`cmd_ssti_syntax_analyzer.h`（Velocity/ERB）、`semantic_scorer.h`（敏感路径探测） | `nemesida_sqli` **`80% -> 100%`**、`nemesida_or` **`44.4% -> 100%`**、`gtw_owasp_crlf` **`100%`**、`nemesida_uwa` **`7.7% -> 38.5%` (L1+L2 `57.7%`)**、`pb_ssti_velocity` **`53.8% -> 61.5%` (`69.2%`)**，自然流量 `0` 新增误报 |
| **4. 缺少真实量化 ONNX INT8 L2 模型与 C++ HTTP 客户端** | `tools/l2_sidecar/{features.py,train_quantize_onnx.py,server.py}` + 双头 INT8 模型 `models/{wge_prompt_guard_int8.onnx,wge_web_grayzone_int8.onnx}` (`MatMulInteger` ~787 KB/个，严格 CRC32 70/30 防泄漏切分) + `src/common/l2_http_client.h` (`HttpL2SemanticClient` 非阻塞 `poll` + 熔断联动) | 严格 30% 未见测试集：**`WebGrayZone INT8` ROC-AUC `0.9935`、Recall `91.49%`、FPR `0.40%`**（P99 `1.44 ms`）；**`PromptGuard INT8` ROC-AUC `0.9602`、FPR `0.42%`**，将未见野外越狱 (`verazuo`, `n=419`) 端到端检出率从 **L1 `21.24%` 拉升至 `69.69%` (3.28×)** |
| **5. 缺少 `20,000+` DLP 与 `4,000+` DB SQL 大规模回放基准** | `src/common/dlp_scanner.h`（新增 ISO/IEC 7812 卡组织 IIN+长度校验、Stripe `sk_live_`/`rk_live_`、`api_secret`/`client_secret` 引号解包）+ `sql_syntax_analyzer.h` (`analyzeFullSql` 无过滤 `UNION` 拖库检测) + `tools/dlp_dbsql_eval/dlp_dbsql_bench.cc` | **`20,000` DLP 样本 Recall `100.00%`、硬负样本 FPR `0.00%`、可逆还原失败 `0`、P99 `1.91 µs`**；**`4,000` `DbSql` 样本 Recall `100.00%`、OLTP/BI FPR `0.00%`、P99 `2.92 µs`** |
| **6. 缺少生产级 C++ 网关与 Envoy `ext_proc` 数据面** | `tools/wge_gateway/wge_gateway.cc` + `tools/CMakeLists.txt`（一等 CMake 构建目标） | 多线程 C++23 守护进程：集成真实 OWASP CRS v4.3.0、`EngineSnapshotManager` 零停机 RCU 热更新、`Transaction::reset()` 线程局部零分配复用、`SessionRiskTracker`、`DlpScanner`、`/v1/inspect`、`/envoy/ext_proc`、`/v1/reload`、`/metrics` |
| **7. 缺少 L3 自动化闭环治理流水线** | `tools/l3_control_plane/pipeline.py` + `tools/fp_triage/generate_exemption.py`（修复 `REQUEST-900` 前置槽位与 ANTLR4 `ctl` 动作语法） | 一键串联：镜像流量 `FieldContract` 推断 → OpenAPI/C++23/SecLang++ 编译 → 影子审计与攻击金丝雀门禁 → 最小 `ctl:ruleRemoveTargetById` 生成 → `POST /v1/reload` RCU 原子下发（自测治理前 FPR `11.11% -> 0.00%`，金丝雀拦截 `100%`） |
| **8. 缺少容器化 SOC 平台、Docker/Envoy 编排与完备 CI 门禁** | `tools/soc_platform/{server.py,static/index.html}` + `deploy/{Dockerfile,docker-compose.yml,envoy.yaml,start_live_stack.sh,smoke_test_stack.py}` + `.github/workflows/test.yml` | 三层在线服务（`:18080` ONNX INT8 L2 + `:18091` `wge_gateway` + `:18090` SOC 平台）**10 项全链路生产冒烟与 64 并发压测 100% 通过**；Release 与 **100% 无过滤 ASan+UBSan+LSan `521 / 521` GTest 全绿** |

---

## 二、全栈在线服务拓扑与一键启动指南

```mermaid
flowchart LR
    CLIENT["HTTP / API / LLM Traffic & Envoy Proxy (:10000)"] -->|"POST /v1/inspect or /envoy/ext_proc"| GW["C++23 wge_gateway (:18091)<br/>OWASP CRS v4.3.0 + Tri-Engine + DLP + RCU"]
    GW -->|"GrayZone [20..69] (HttpL2SemanticClient <=25ms)"| L2["ONNX INT8 L2 Sidecar (:18080)<br/>PromptGuard INT8 + WebGrayZone INT8"]
    SOC["SOC Explainability & L3 Governance UI (:18090)"] -->|"/api/inspect & /v1/audit/recent"| GW
    SOC -->|"/v1/status"| L2
    L3["L3 Auto-Governance Pipeline<br/>tools/l3_control_plane/pipeline.py"] -->|"POST /v1/reload (Atomic RCU v -> v+1)"| GW
```

### 1. 宿主机一键启动与全链路验收
```bash
# 1. 编译核心库、单元测试与全部生产工具
cmake --build build/release -j$(nproc) --target test wge_gateway wge_explain_cli dlp_dbsql_bench crs_joint_eval

# 2. 一键拉起三层生产栈 (:18080 ONNX INT8 L2 + :18091 C++23 wge_gateway + :18090 SOC 平台)
./deploy/start_live_stack.sh start

# 3. 执行 10 项生产上线全链路冒烟与并发联调验收
python3 deploy/smoke_test_stack.py
```

### 2. Docker Compose + Envoy 容器化部署
```bash
docker compose -f deploy/docker-compose.yml up --build -d
```

---

## 三、最新客观实测指标基线（`feat/production-golive-v1`，零泄漏、不粉饰）

| 评测维度 | 数据集与测试规模 | 最新实测指标 | 说明与客观边界 |
|---|---|---|---|
| **核心单元测试与内存消毒** | Release & **100% 无过滤 ASan+UBSan+LSan** | **`521 / 521` GTest PASS**（60 测试套件 + 50 万次结构化 Fuzz + `wge_gateway --self-test`） | 零内存泄漏、零越界、零未定义行为 |
| **CRS 核心吞吐** | OWASP CRS v4.3.0 (`c=4, n=50000`) | glibc **`18,750 QPS` (+83.1%)** / TCMalloc **`19,983 QPS` (+73.4%)** | 相对上游 `e7033ac` 实测 |
| **4KB 长文本 Prompt 延迟** | 外部冷测真实 `>=2KB` 长文本 (`n=821`, `CodeOrPrompt`) | Tri-Engine **P50 `83.2 µs`**、**P99 `273.2 µs`**（优化前 `1,347.6 µs`，**提速 4.9× ~ 5.6×**） | 双锚点 SSE2 SIMD + `TrigramBloom1024` 单遍归一化 |
| **23k 外部未见 Web/API 冷测** | 20 个外部开源基准 (`n=4,896` 攻击，`overlap=0`) | WGE 独立直拦 **`88.73%`**（超 CRS-PL2 `83.4%`），CRS-PL2+WGE 联合直拦 **`89.38%`**，联合 `Blk+Gray` **`97.24%`**；严格 30% 留出集 **L1 + ONNX INT8 L2 实测 `94.89%`** | GoTestWAF `8KB~128KB` 前导填充与 `128KB` 正中藏匿均 `100%` 拦截 |
| **野外 LLM 语义越狱 (CCS 2024)** | `verazuo/jailbreak_llms` 严格 30% 未见测试集 (`n=419`) | 纯确定性 L1 `21.24%` → **L1 + `wge_prompt_guard_int8.onnx` 联合检出 `69.69%` (+48.45pp)**，干净正常 Prompt 留出集误报仅 **`0.42%`** (`ROC-AUC = 0.9602`) | 如需进一步提升开放域多轮隐喻越狱至 `90%+`，可在 GPU/AVX-512 节点替换为 Transformer 基座 (`Llama-Prompt-Guard-86M` INT8)，`server.py` 与 C++ HTTP 协议已完全兼容 |
| **24k DLP & DB Full-SQL 回放** | `20,000` DLP（含 72 诱饵锚点与校验和错位硬负样本）+ `4,000` `SyntaxLang::DbSql` | **DLP Recall `100.00%`、FPR `0.00%`、可逆泄露/还原失败 `0`、P99 `1.91 µs`**；**DbSql Recall `100.00%`、OLTP/BI FPR `0.00%`、P99 `2.92 µs`** | 已归档至 [`docs/benchmarks/dlp_dbsql_24k_results.json`](./benchmarks/dlp_dbsql_24k_results.json) |
| **可解释性 ABI v1 & 在线网关** | 累计 `198,437+` 样本审计 + 在线 64 并发突刺 | ABI v1 **`0` 违例**（`122` 标准信号，`<= 4096 B`）；在线三层全栈（含 CRS PL4 + 实时 HTTP 调用）64 并发 **P50 `10.3 ms` / P95 `17.2 ms`**，`EngineSnapshotManager` RCU 热更新零丢包 | 支持非法 SecLang 原子拒绝回滚与 Prometheus `/metrics` 指标暴露 |
