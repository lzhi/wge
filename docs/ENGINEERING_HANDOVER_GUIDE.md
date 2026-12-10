# WGE（Stone Rhino Web 治理与三引擎安全网关）全量工程交接手册

- **文档版本**：v1.0（全栈生产上线交接版）
- **生成日期**：2026-12-10
- **代码仓库**：https://github.com/lzhi/wge
- **上游基线**：`stone-rhino/wge`（提交 `e7033ac`，标准 ModSecurity v3 / OWASP CRS 兼容 C++23 WAF 核心库）
- **当前活跃分支与待合入 PR**：分支 `feat/production-golive-v1` → **PR #4**（https://github.com/lzhi/wge/pull/4，目标分支 `main`）

> [!IMPORTANT]
> **接手第一件事**：目前所有最新生产上线改造（多线程 C++23 `wge_gateway`、量化 `ONNX INT8` 双头 L2 语义侧车、`4KB P99 < 300 µs` SIMD/Bloom 加速、`128KB–512KB` 中段滑窗防填充绕过、`24,000` 样本 DLP/DbSql 回放基准、L3 五阶段自动化闭环治理、容器化 SOC 平台及 Docker/Envoy 部署栈）均在 **`feat/production-golive-v1`** 分支（**PR #4**）。接手后请优先审阅并合并 PR #4 到 `main`，或直接 `git checkout feat/production-golive-v1` 开始工作。

---

## 目录

1. [项目演进脉络与 Git / PR 状态全景](#1-项目演进脉络与-git--pr-状态全景)
2. [仓库目录结构与核心代码文件逐一职责映射](#2-仓库目录结构与核心代码文件逐一职责映射)
3. [开发环境搭建、编译构建（Release / ASan / TSan）与一键启停](#3-开发环境搭建编译构建release--asan--tsan与一键启停)
4. [L1 数据面内核架构：三引擎协同、融合公式与反误报机制](#4-l1-数据面内核架构三引擎协同融合公式与反误报机制)
5. [L2 灰区语义侧车：量化 ONNX INT8 双头模型、特征协议与重训升级指南](#5-l2-灰区语义侧车量化-onnx-int8-双头模型特征协议与重训升级指南)
6. [校验和级 DLP 与 AI/LLM 可逆占位符脱敏体系](#6-校验和级-dlp-与-aillm-可逆占位符脱敏体系)
7. [原生可解释性协议（Explainability Raw ABI v1）与零容差账本不变量](#7-原生可解释性协议explainability-raw-abi-v1与零容差账本不变量)
8. [生产级 C++23 网关（`wge_gateway`）、L3 自动治理与 SOC 平台接口规范](#8-生产级-c23-网关wge_gatewayl3-自动治理与-soc-平台接口规范)
9. [全量实测基准数据与已知客观能力边界（不粉饰清单）](#9-全量实测基准数据与已知客观能力边界不粉饰清单)
10. [高危踩坑记录与日常维护红线（Gotchas 必读）](#10-高危踩坑记录与日常维护红线gotchas-必读)
11. [后续迭代路线图与交接后建议优先级](#11-后续迭代路线图与交接后建议优先级)

---

## 1. 项目演进脉络与 Git / PR 状态全景

### 1.1 相比原始上游做了什么本质改变？
原始上游 `stone-rhino/wge`（`e7033ac`）是一个纯规则驱动的 C++ WAF 库（兼容 ModSecurity SecLang 与 OWASP CRS v4.3.0 + `libinjection`）。它存在传统正则 WAF 的三大痛点：
1. **高误报两难**：OWASP CRS PL1 漏报高（外部冷测召回率仅 `62.9%`），开启 PL2/PL4 后对含 SQL/代码/技术术语的自然语言正常流量误报高达 **`45% ~ 99%`**；
2. **现代攻击面与大包/多态编码盲区**：缺乏 GraphQL、JWT、NoSQL、原型污染、10 引擎 SSTI、多方言 XXE、DB 全量 SQL 拖库审计以及 AI/LLM Prompt & MCP 工具投毒的语法级认知，且容易被多层混合编码或 `8KB~128KB` 垃圾字节填充绕过；
3. **仅停留在静态库层，缺少在线服务闭环**：无独立网关进程、无真实量化语义模型侧车、无结构化可解释取证账本、无自动误报治理与零停机热更新闭环。

本项目通过 `110+` 次提交，将其演进为 **L1（C++23 线速确定性三引擎 + DLP + RCU 热更新网关）+ L2（量化 ONNX INT8 双头灰区语义侧车）+ L3（被动流量契约推断 + 影子回放门禁 + 自动豁免下发）+ SOC 可解释平台** 的完整生产级安全栈。

### 1.2 分支与 Pull Request 状态表

| PR 编号 | 分支名 | 状态 | 核心交付内容 |
|---|---|---|---|
| **PR #1** | `chore/add-cloud-env-setup` | ✅ 已合并 (`ab5b1c5`) | `.agents/setup.sh` 与 `.agents/environment.json` 云端幂等构建环境自动化 |
| **PR #2** | `feat/hardening-evasion-and-fp-fixes` | ✅ 已合并 (`bc48cb5`) | 编码 MCP 投毒、深层 URL 绕过、填充 XSS URI 及数学比较符误报修复 |
| **PR #3** | `feat/wave5-perf-acc-stab-explain` | ✅ 已合并 (`aedbccf`) | Wave 1–5 吞吐优化（CRS `+73%~+83%`）、全链路 `O(n^2)` DoS 消除、100% 无过滤 ASan 解锁、真实 OWASP CRS v4.3.0 Explain ABI v1 |
| **PR #4** | `feat/production-golive-v1` | 🟢 **OPEN（待合入 `main`）** | 175k/23k 外部冷测盲区根因修复、`4KB P99 < 300 µs`、`512KB` 中段滑窗、真实量化 `ONNX INT8` L2 双头模型 + `HttpL2SemanticClient`、`24k` DLP/DbSql 基准、多线程 C++23 `wge_gateway`、L3 五阶段自动治理流水线、SOC 平台与 Docker/Envoy 部署栈 |

> [!NOTE]
> 仓库中旧分支 `chore/add-cloud-env-setup`、`feat/hardening-evasion-and-fp-fixes`、`feat/wave5-perf-acc-stab-explain` 的全部有效提交均已包含在 `feat/production-golive-v1` 中。PR #4 合入 `main` 后，可安全删除上述历史特性分支。

---

## 2. 仓库目录结构与核心代码文件逐一职责映射

```text
lzhi/wge/
├── CMakeLists.txt                          # 根构建文件（含 option(WGE_BUILD_TOOLS ON)）
├── CMakePresets.json                       # Ninja + vcpkg 预设（debug / release / release-with-debug-info）
├── vcpkg.json                              # C++ 依赖清单（pcre2, re2, libxml2, antlr4, spdlog, abseil, boost, gtest, libinjection, hyperscan）
├── .agents/
│   ├── environment.json                    # 云端环境初始化入口
│   └── setup.sh                            # Ubuntu 24.04 幂等环境安装脚本（关键：拉取 stone-rhino/vcpkg 并生成 hyperscan overlay port）
├── .github/workflows/
│   └── test.yml                            # CI 流水线（编译 libwge + 生产工具、跑 521 GTests + 网关/DLP/Explain/L2/L3 五大门禁）
├── proto/
│   ├── tri_engine_l2.proto                 # L1 <-> L2 灰区语义侧车 Protobuf v1 契约定义
│   └── wge_explain_v1.proto                # ExplainRecord v1 可解释取证 Protobuf 定义
├── src/
│   ├── engine.{h,cc}                       # WGE 核心引擎（加载 SecLang/CRS、构建 Hyperscan/PCRE2/PhaseRuleGate）
│   ├── engine_snapshot.h                   # EngineSnapshotManager：无锁 RCU 原子热更新、in-flight TransactionLease 引用钉固、静默退场与冷却期 malloc_trim
│   ├── transaction.{h,cc}                  # 单请求事务上下文（支持 Transaction::reset() 零堆分配复用、128 槽代际变换缓存 InlineTransformCache）
│   ├── transaction_pool.h                  # LocalTransactionPool / TransactionPool 线程安全对象池
│   ├── antlr4/
│   │   ├── SecLangLexer.g4                 # SecLang / SecLang++ 词法定义（修改 ctl 动作前必看模式栈！）
│   │   └── SecLangParser.g4                # SecLang / SecLang++ 语法定义
│   ├── transformation/                     # 22 种 Ragel DFA 转换 + t:autoDecode 统一抗混淆变换挂载
│   ├── operator/                           # SecLang 操作符（含新增 @syntaxAst、@semanticScore、@detectDlp）
│   └── common/
│       ├── auto_canonicalize.h             # 单遍递归解码器（URL/HTML实体/JS&CSS转义/ES6 \u{000..H}/超长UTF-8/%u2215同形斜杠/零宽隐写字节剥离）
│       ├── field_contract.h                # Tier 0 正向安全契约（Int64/UInt64/Uuid/Email/Iso8601DateTime/AsciiAlnum/Enum/Hex/Ipv4/FreeText/CodeOrPrompt/Any）
│       ├── semantic_scorer.h               # 8 维 L1 微语义打分器（SQLi/XSS/CMDi/LFI-Path/SSTI/SSRF/Prompt/MCP）+ Base64 参数零分配嗅探
│       ├── tri_engine_decision.h           # 三引擎融合决策矩阵（7 层反误报压制、头尾+中段窗口协同、四路由裁决）
│       ├── session_risk_tracker.h          # 16 分片读写锁会话行为风险追踪器（60s 滑窗探测计数、4xx/5xx 盲注错误神谕、256-bit Bloom BOLA 枚举检测、128B 超长 Key O(1) 摘要防 DoS）
│       ├── l2_semantic_bridge.h            # L2GrayZoneDispatcher：灰区 [20..69] 升级调度、UTF-8 安全截断、Epoch-CAS 单探针熔断器（Closed/Open/HalfOpen）
│       ├── l2_http_client.h                # HttpL2SemanticClient：零第三方依赖 POSIX 非阻塞 poll() HTTP/1.1 客户端（直连 ONNX INT8 L2 Sidecar）
│       ├── dlp_scanner.h                   # SSE2 SIMD + 校验和级 DLP 扫描器（10 类敏感信息：ISO 7812 Luhn 卡号、GB 11643-1999 身份证、手机号、云 AK/Stripe/GitHub/JWT/PEM/密钥赋值）
│       ├── redaction.h                     # RedactionPlan：重叠区间确定性合并、静态掩码（applyStatic）与 AI/LLM 可逆占位符脱敏（applyReversible <-> restore）
│       ├── explainability.h                # ExplainBuilder & ExplainSerializer：122 信号取证记录构建、零容差 score_ledger、4096B JSON 预算硬上限、关闭态 0.8ns 快路径
│       ├── evaluation_budget.h             # 单事务规则/正则评估硬预算保护（防 ReDoS / 复杂度爆炸）
│       ├── engine_metrics.h                # 64B 缓存行对齐无锁原子计数器（供 Prometheus 抓取）
│       └── syntax/
│           ├── syntax_types.h              # AST 公共类型、ExecutionContext、双锚点 SSE2 SIMD icontains、编译期 FastPhrase、1024-bit TrigramBloom1024
│           ├── syntax_engine.h             # 11 语言总控路由 + 头/尾滑窗 + 512KB findInteriorAttackWindow 中段高符号密度滑窗
│           ├── sql_syntax_analyzer.h       # Web SQLi 5 模态破引号词法/恒真折叠/跨引号 "," 去碎片 + analyzeFullSql DB 代理全量 SQL 拖库审计
│           ├── xss_syntax_analyzer.h       # HTML5 + JS 语法突破（CDATA/IE 条件注释/Dangling Markup/SVG/Vue/AngularJS 沙箱逃逸 + 纯文本 JavaScript: 防误报）
│           ├── cmd_ssti_syntax_analyzer.h  # Shell/PowerShell/Perl/Ruby 命令注入 + 10 模板引擎 SSTI + Log4Shell 嵌套 lookup
│           ├── ssrf_syntax_analyzer.h      # 完整 128-bit IPv6/IPv4-mapped/八十十六进制 IP/云 IMDS/K8s .svc/Open Redirect 权限混淆解析
│           ├── nosql_xxe_syntax_analyzer.h # MongoDB/ES NoSQL 注入 + 15 类 XXE（含外部实体/XInclude/UTF-7/XML Bomb）+ XPath 谓词注入
│           ├── deser_proto_syntax_analyzer.h # Java/PHP/Python/Ruby/.NET 反序列化 Gadget、原型污染、JWT alg:none、GraphQL 深度/内省、LDAP/CRLF/SMTP 注入
│           └── mcp_syntax_analyzer.h       # AI-MCP JSON-RPC 工具投毒、对话角色 JSON 走私、间接 HTML 注释注入、零宽/BiDi 隐写、单遍归一化预筛
├── tools/
│   ├── CMakeLists.txt                      # 一等 CMake 工具构建定义（wge_gateway, wge_explain_cli, dlp_dbsql_bench, crs_joint_eval）
│   ├── wge_gateway/wge_gateway.cc          # 生产级多线程 C++23 HTTP/1.1 & Envoy ext_proc 安全网关守护进程
│   ├── explain_kit/
│   │   ├── wge_explain_cli.cc              # 单次/常驻 --serve-jsonl 真实 CRS + Tri-Engine + ONNX L2 可解释性评估器
│   │   └── validate_explain_samples.py     # ExplainRecord ABI v1 JSONL 契约、4KB 上限、敏感信息零泄露与 C++ 头文件信号一致性校验器
│   ├── l2_sidecar/
│   │   ├── features.py                     # 训练与在线推理 100% 共享的确定性 4112 维特征提取器 + CRC32 70/30 切分函数
│   │   ├── train_quantize_onnx.py          # 双头 MLP 训练、防误报阈值偏置校准、原生 onnx.helper 导出与 QInt8 动态量化脚本
│   │   ├── server.py                       # 在线 ONNX INT8 L2 语义侧车服务（/v1/inspect, /healthz, /v1/status, /metrics）
│   │   └── models/                         # 已入库生产模型权重：wge_prompt_guard_int8.onnx, wge_web_grayzone_int8.onnx, model_manifest.json
│   ├── l3_control_plane/pipeline.py        # L3 五阶段自动化闭环治理流水线（流量推断 -> 编译 -> 攻击金丝雀&影子门禁 -> 最小豁免 -> RCU 热发布）
│   ├── schema_compiler/
│   │   ├── infer_from_traffic.py           # 从镜像流量 JSONL 自动发现 Shadow API 并推断高纯度 FieldContract
│   │   └── compile_contracts.py            # OpenAPI 3.x / MCP tools/list -> C++23 EndpointContract 头文件 + SecLang++ 规则编译器
│   ├── fp_triage/generate_exemption.py     # 从误报聚类自动生成最小作用域 REQUEST-900 SecRule ctl:ruleRemoveTargetById 补丁
│   ├── soc_platform/
│   │   ├── server.py                       # SOC 可解释性与 L3 治理平台后端（反向代理 wge_gateway 与 l2_sidecar）
│   │   └── static/index.html               # 四标签页 SOC 研判前端（态势与 CRS 同屏对比、单条账本下钻与 replayFusionJS、实时网关沙箱、122 信号字典）
│   ├── dlp_dbsql_eval/dlp_dbsql_bench.cc   # 24,000 样本 DLP 可逆脱敏 + DB Full-SQL 生产门禁基准测试
│   └── accuracy_eval/crs_joint_eval.cc     # 真实 OWASP CRS v4.3.0 (PL1/PL2/PL4) vs WGE Tri-Engine 联合召回率/误报率评测器
├── deploy/
│   ├── Dockerfile                          # 多阶段 Ubuntu 24.04 构建与非 root (uid=10001) 生产运行镜像
│   ├── docker-compose.yml                  # 四服务编排（wge-l2-sidecar, wge-gateway, wge-soc-platform, envoy）
│   ├── envoy.yaml                          # Envoy 10000 端口监听与网关路由/健康检查配置
│   ├── rules/dynamic_l3.conf               # 网关启动默认挂载的 L3 动态 SecLang 叠加规则文件
│   ├── start_live_stack.sh                 # 宿主机一键启停脚本（start | stop | status）
│   └── smoke_test_stack.py                 # 10 项生产上线全链路冒烟与 64 并发突刺验收脚本
└── docs/
    ├── ENGINEERING_HANDOVER_GUIDE.md       # 本交接手册
    ├── PROJECT_STATUS_AND_ROADMAP.md       # 生产上线状态与验收总表
    ├── architecture/                       # 架构深潜文档（OPTIMIZATION_SUMMARY, tri_engine_blueprint, explainability_raw_abi, global_tech_radar）
    ├── benchmarks/dlp_dbsql_24k_results.json # 24k DLP & DbSql 基准实测归档 JSON
    └── explainability_integration_kit/     # 下游 SIEM/SOC 对接指南、signal_dictionary_v1.json (122 信号) 与 35 条黄金样本 JSONL
```

---

## 3. 开发环境搭建、编译构建（Release / ASan / TSan）与一键启停

### 3.1 关键依赖注意事项（必看！）
1. **必须使用 `stone-rhino/vcpkg` 而非官方 `microsoft/vcpkg`**：
   项目 `vcpkg.json` 依赖了 Stone Rhino 定制端口（如 `libinjection` 的 CMake 导出封装）。**直接运行 `bash .agents/setup.sh` 即可自动幂等完成一切配置**（包括安装系统 `ragel`、`libhyperscan-dev`、下载 `antlr-4.13.2-complete.jar`、克隆 `https://github.com/stone-rhino/vcpkg.git` 并自动生成包装系统 Hyperscan 5.4.2 的 `VCPKG_OVERLAY_PORTS`）。
2. **Python 侧车依赖**：
   `tools/l3_control_plane/`、`tools/schema_compiler/`、`tools/fp_triage/`、`tools/soc_platform/`、`deploy/smoke_test_stack.py` **全部仅依赖 Python 3.10+ 标准库（零第三方包）**；仅 `tools/l2_sidecar/` 在启用 `--backend onnx` 时需要 `numpy` 与 `onnxruntime`（重新训练模型时额外需要 `scikit-learn` 与 `onnx`）：
   ```bash
   pip3 install numpy onnxruntime scikit-learn onnx
   ```

### 3.2 C++23 编译命令

#### （1）初始化环境与 Release 全量编译
```bash
# 首次在新机器初始化工具链（Ubuntu 24.04+ 幂等执行）
bash .agents/setup.sh
source ~/.bashrc

# 配置 Release 构建（默认 WGE_BUILD_TOOLS=ON）
cmake --preset=release

# 编译核心静态库、单元测试及四大生产工具
cmake --build build/release -j$(nproc) --target wge test wge_gateway wge_explain_cli dlp_dbsql_bench crs_joint_eval
```

#### （2）100% 无过滤 ASan + UBSan + LSan 内存消毒编译
> [!WARNING]
> C++23 深度模板 + ASan 插桩单个编译单元峰值内存可达 `2.5~3.5 GB`。在 8~16 GB 内存的开发机或容器内，**请务必使用 `-j2`（不要用 `-j$(nproc)`）**，避免触发 Linux OOM Killer（退出码 `-1` / `SIGKILL`）。

```bash
cmake -B build/asan -G Ninja \
  -DCMAKE_BUILD_TYPE=Debug \
  -DCMAKE_TOOLCHAIN_FILE="$VCPKG_ROOT/scripts/buildsystems/vcpkg.cmake" \
  -DVCPKG_OVERLAY_PORTS="$VCPKG_OVERLAY_PORTS" \
  -DWGE_BUILD_TOOLS=ON \
  -DCMAKE_CXX_FLAGS="-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer -O1 -g" \
  -DCMAKE_EXE_LINKER_FLAGS="-fsanitize=address,undefined"

cmake --build build/asan -j2 --target test wge_gateway dlp_dbsql_bench
./build/asan/test/test --gtest_brief=1
./build/asan/tools/wge_gateway --self-test
```

### 3.3 全套离线回归门禁一键自检（提交 PR 前必跑）
```bash
# 1. 521 条 GTest（含 50 万次结构化 Fuzz）
./build/release/test/test --gtest_brief=1

# 2. C++23 生产网关自检（含 CRS 加载、SQLi 拦截、零误报、DLP 可逆脱敏、非法规则回滚与 RCU 快照升级）
./build/release/tools/wge_gateway --self-test

# 3. 24,000 样本 DLP + DB Full-SQL 门禁（断言 Recall >= 99.5% & FPR <= 0.2%，当前实测 100% / 0%）
./build/release/tools/dlp_dbsql_bench --assert-gates --json-out docs/benchmarks/dlp_dbsql_24k_results.json

# 4. ExplainRecord ABI v1 字典、4KB 上限、无密钥泄露与 C++ 头文件 122 信号一致性校验
./build/release/tools/wge_explain_cli --all35 > /tmp/all35.jsonl
python3 tools/explain_kit/validate_explain_samples.py --samples /tmp/all35.jsonl
rm -f /tmp/all35.jsonl

# 5. ONNX INT8 L2 侧车双头模型推理自检
python3 tools/l2_sidecar/server.py --backend onnx --self-test

# 6. L3 五阶段自动化治理闭环自检
python3 tools/l3_control_plane/pipeline.py --self-test
```

### 3.4 三层在线生产栈启停与端到端联调

```bash
# 方式 A：宿主机直接拉起三层守护进程 (:18080 ONNX L2 + :18091 wge_gateway + :18090 SOC 平台)
./deploy/start_live_stack.sh start
./deploy/start_live_stack.sh status

# 运行 10 项在线全链路冒烟与 64 并发突刺测试
python3 deploy/smoke_test_stack.py

# 停止宿主机服务栈
./deploy/start_live_stack.sh stop

# 方式 B：Docker Compose + Envoy (:10000 流量入口) 一键容器化拉起
docker compose -f deploy/docker-compose.yml up --build -d
```

---

## 4. L1 数据面内核架构：三引擎协同、融合公式与反误报机制

### 4.1 单请求全链路执行流

```mermaid
flowchart TD
    IN["入站请求 (Route + FieldName + FieldType + Payload + ClientIP/SessionID)"] --> T0["Tier 0: FieldContract 正向契约校验<br/>(Int64 / UInt64 / Uuid / Email / Iso8601 / Enum / Hex / Ipv4)"]
    T0 -->|"严格类型匹配通过"| FAST_ALLOW["PassFast 极速放行 (零规则/零AST开销)"]
    T0 -->|"严格类型违例"| BLOCK_CONTRACT["BlockHighConfidence (block.contract_violation)"]
    T0 -->|"开放文本类型 (Any / FreeText / CodeOrPrompt)"| CRS["Engine 1: OWASP CRS v4.3.0 (libwge.a)<br/>线程局部 Transaction::reset() 复用 + PL1..PL4 异常分归一化"]
    CRS --> CANON["AutoCanonicalize 单遍递归解码<br/>(URL/HTML/JS/CSS/ES6 Unicode/超长UTF-8/零宽字符剥离)"]
    CANON --> WIN["大包防填充三窗口采样<br/>Head 8KB + Tail 8KB + findInteriorAttackWindow (512KB 内高符号密度 4KB 滑窗)"]
    WIN --> AST["Engine 2: 11 语言零堆分配 AST 语法引擎 (@syntaxAst)<br/>判定 PureData vs SuspiciousExpr vs ConfirmedBreakout"]
    WIN --> SEM["Engine 3: 8 维 L1 微语义打分器 (@semanticScore)<br/>+ Base64 参数零分配解码重扫"]
    CRS & AST & SEM --> FUSE["TriEngineDecisionMatrix 融合与 7 层反误报压制<br/>+ SessionRiskTracker 60s 行为风险加权"]
    FUSE -->|"Score < 20"| ALLOW_CLEAN["ALLOW (allow.clean)"]
    FUSE -->|"Score >= 70 或 AST Breakout >= 85"| BLOCK_L1["BLOCK (L1 确定性直拦)"]
    FUSE -->|"20 <= Score < 70 (1%~5% 灰区流量)"| L2DISP["L2GrayZoneDispatcher (Epoch-CAS 熔断器)<br/>HttpL2SemanticClient -> ONNX INT8 双头侧车 (<=25ms)"]
    L2DISP -->|"prob >= 0.75"| BLOCK_L2["BLOCK (block.l2_confirmed)"]
    L2DISP -->|"prob < 0.75 (或超时 FailOpen)"| ALLOW_L2["ALLOW (allow.l2_verified)"]
```

### 4.2 三引擎评分融合与反误报核心逻辑（`src/common/tri_engine_decision.h`）

维护与调优评分逻辑时，请牢记以下核心阈值与不变量（在 `TriEngineConfig` 中定义）：
- **核心阈值**：
  - `gray_zone_threshold = 20`（低于 `20` 直接 `PassFast` 放行）
  - `block_threshold = 70`（高于等于 `70` 直接 `BlockHighConfidence` 拦截）
  - `syntax_breakout_short_circuit = 85`（当 11 语言 AST 确认语法结构突破 `ConfirmedBreakout` / `BulkDataExfil` 且置信度 `>= 85` 时，直接短路保底 `>= 85` 分直拦，不依赖 CRS 规则是否命中）
  - `anti_fp_max_rule_only_score = 55`（反误报封顶上限：将其限制在 `[20..69]` 灰区交由 L2 语义模型终审，绝不直接误杀）
- **基础加权权重**：`w_rule = 35%`、`w_syntax = 45%`、`w_l1 = 20%`。
- **OWASP CRS 原始异常分归一化（`normalizeCrsAnomalyScore`）**：
  - CRS 默认阻断阈值为 `5`（1 条 `CRITICAL` 规则 = `5` 分）。归一化函数将 `< threshold` 的原始分线性映射至 `[1..69]`，将 `>= threshold` 映射至 `min(100, 75 + (raw - thresh) * 2)`。
- **为什么 WGE 能救回 8,399+ 条 CRS-PL2 / 14,226+ 条 CRS-PL4 正常流量误报？**
  1. **语法纯数据证清白（`PureData` Suppression）**：当 `FieldType` 为 `FreeText`（自然语言评论/工单）或 `CodeOrPrompt`（AI 对话/代码问答）时，即使 CRS 正则因为文本中出现 `select ... from ...`、`union`、`1=1` 打出 `100` 分满分，只要 **11 语言 AST 判定其未发生上下文突破（`PureData`）且未出现多层编码混淆**，反误报护栏会强制将仅靠规则触发的分数封顶在 `35~55` 分（进入灰区或放行），从而避免直接误拦。
  2. **领域感知降噪**：`CodeOrPrompt` 默认抑制常规 Web SQL/XSS/Shell 片段在代码块中的孤立词法告警，专注由 `McpSyntaxAnalyzer`（检测显式指令劫持、JSON-RPC 工具投毒、角色走私、零宽/BiDi 隐写）与 `wge_prompt_guard_int8.onnx` 联合把关。

### 4.3 `4KB` 长文本加速与 `512KB` 中段滑窗实现要点
1. **双锚点 SSE2 SIMD + `TrigramBloom1024`（`src/common/syntax/syntax_types.h`）**：
   - `detail::icontains` 使用 `_mm_cmpeq_epi8` 同时比对首尾两个大小写折叠字节锚点，严格保持在 `[0, hlen)` 边界内（绝不越界读，100% 兼容 ASan）。
   - `McpSyntaxAnalyzer` 与 `DeserProtoSyntaxAnalyzer` 先做**单遍归一化**（一次遍历完成小写折叠、空白压缩、JSON 转义还原、UTF-8 隐写剥离计数，并同步填充栈上 128 字节的 `1024-bit` 字母三元组 Bloom 过滤器 `TrigramBloom1024`），使 95%+ 不含攻击短语的长文本在纳秒级位运算预筛中直接跳过多模式扫描。
2. **`findInteriorAttackWindow`（`src/common/syntax/syntax_engine.h`）**：
   - 当载荷 `> 16KB`（超出头 8KB + 尾 8KB 覆盖范围，上限 `512KB`）时，以 `512B` 为块线性扫描中段区域，统计攻击元字符密度（`'`、`"`、`<`、`>`、`;`、`{`、`}`、`$`、`(`、`%`、`\`）与字符种类多样性（过滤 `'A' * 65536` 或 `'=' * 65536` 等单一字符重复填充），自动定位最高风险的 `4KB` 中段窗口送入 `SyntaxEngine` 与 `SemanticScorer`，并通过 `clampVerdictEvidence` 保证证据偏移严格合法。

---

## 5. L2 灰区语义侧车：量化 ONNX INT8 双头模型、特征协议与重训升级指南

### 5.1 架构与两个模型头的分工
仅当 L1 融合分落在 `[20..69]` 灰区时（约占总流量 `1%~5%`），`L2GrayZoneDispatcher` 才会通过 `HttpL2SemanticClient` 请求 `tools/l2_sidecar/server.py`（默认超时预算 `25 ms`，连续 `5` 次超时/错误自动开启 `5000 ms` 熔断器降级回 L1）：

| 模型标识 (`target_model`) | ONNX INT8 权重文件 | 体积 (FP32 → INT8) | 适用场景 | 严格 30% 留出集指标 (`threshold=0.75`) |
|---|---|---|---|---|
| `prompt_guard_mcp` | `tools/l2_sidecar/models/wge_prompt_guard_int8.onnx` | `3.21 MB → 805.9 KB` (`3.98×`) | `FieldType::CodeOrPrompt` 或 `SyntaxLang::McpJsonRpc`（AI/LLM 对话、Agent 工具调用） | `ROC-AUC = 0.9602`，干净正常 Prompt `FPR = 0.42%`，单次推理 `P50 = 1.87 ms / P99 = 5.56 ms` |
| `web_obfuscation` | `tools/l2_sidecar/models/wge_web_grayzone_int8.onnx` | `3.21 MB → 805.9 KB` (`3.98×`) | 其余所有 HTTP/API/表单/JSON/FreeText 灰区载荷 | `ROC-AUC = 0.9935`，`Recall = 91.49%`，`Precision = 99.59%`，`FPR = 0.40%`，单次推理 `P50 = 0.39 ms / P99 = 1.44 ms` |

### 5.2 `4112` 维无词表确定性特征协议（`tools/l2_sidecar/features.py`）
**警告：训练脚本与在线 `server.py` 共享同一个 `features.py`。若修改特征哈希逻辑，必须重新运行 `train_quantize_onnx.py` 重新导出两个 `.onnx` 文件！**
- `[0 .. 2047]`（`2048` 维）：小写归一化文本的字符 3-gram 多项式 `uint32` 带符号子线性 TF（`1 + ln(tf)`）哈希桶；
- `[2048 .. 3071]`（`1024` 维）：字符 4-gram 多项式 `uint32` 带符号哈希桶；
- `[3072 .. 4095]`（`1024` 维）：词级 1-gram 与 2-gram IEEE `CRC32` 带符号哈希桶（前 `4096` 维整体做 L2 单位向量归一化）；
- `[4096 .. 4111]`（`16` 维）：L1 结构遥测与统计特征（归一化 `l1_fused_score`、编码逃逸层数 `evasion_layers`、`syntax_context`、AST 与 L1 信号 popcount、会话 `probing_events_60s` / `error_oracle_count` / `id_enum_velocity`、香农字节熵、元字符比例、角色扮演越狱线索词频、编码线索密度等）。

### 5.3 如何用新业务样本重新训练与量化模型？
```bash
python3 tools/l2_sidecar/train_quantize_onnx.py \
  --unseen-tsv /path/to/external_corpus.tsv \
  --mega-tsv /path/to/production_corpus.tsv \
  --out-dir tools/l2_sidecar/models

# 训练完成后立刻运行侧车自检
python3 tools/l2_sidecar/server.py --backend onnx --self-test
```
**训练脚本内置的两项关键工程设计**：
1. **严格防泄漏切分**：`is_heldout_test(text)` 对空白折叠小写文本计算 `CRC32(norm) % 10 >= 7` 作为 30% 留出测试集，相同文本无论出现在哪个语料文件都绝对不会跨训练/测试集泄漏。
2. **`0.75` 阈值偏置折叠校准**：C++ `L2DispatcherConfig::block_prob_threshold` 默认固定为 `0.75f`。训练脚本从 70% 训练集内部单独划出 12% 校准集，计算正常样本 99.5% 分位概率并把 `logit(0.75) - logit(q_cal)` 直接折叠进 MLP 最后一层 `intercepts_[-1]`，保证 C++ 端与 Python 端在 `0.75` 阈值上完全对齐且不触碰 30% 测试集。
3. **原生 `onnx.helper` 导出**：不依赖 `skl2onnx`（`skl2onnx 1.20` 与 `scikit-learn >= 1.8` 因移除 `PassiveAggressiveClassifier` 存在导入崩溃），直接构建 `MatMul -> Add -> Relu -> Sigmoid` Opset 17 计算图并调用 `onnxruntime.quantization.quantize_dynamic(..., weight_type=QuantType.QInt8)` 生成真正的 `DynamicQuantizeLinear + MatMulInteger` INT8 算子图。

### 5.4 如何平滑替换为 Transformer 大模型（如 `Llama-Prompt-Guard-86M` INT8）？
C++ 端 `HttpL2SemanticClient` 与 `tools/l2_sidecar/server.py` 之间是标准解耦的 HTTP JSON（对齐 `proto/tri_engine_l2.proto`）：
- 请求：`POST /v1/inspect`，Body 含 `request_id`、`target_model`（`"prompt_guard_mcp"` | `"web_obfuscation"`）、`l1_fused_score`、`session_ctx`、`candidates: [{"canonical_value": "...", ...}]`。
- 响应：`{"action": "BLOCK"|"ALLOW", "malicious_prob": 0.94, "threat_label": "...", "inference_latency_us": 1200}`。
- 后续若部署在具备 GPU 或 AVX-512 VNNI 的节点，只需在 `tools/l2_sidecar/server.py` 的 `_infer_onnx_candidate()` 中对 `is_prompt_head=True` 分支接入 HuggingFace Tokenizer + `Llama-Prompt-Guard-2-86M` / `DeBERTa-v3-small` INT8 ONNX Session，**C++ 网关无需改动一行代码**。

---

## 6. 校验和级 DLP 与 AI/LLM 可逆占位符脱敏体系

核心实现位于 `src/common/dlp_scanner.h` 与 `src/common/redaction.h`（SecLang 操作符 `@detectDlp`）：
1. **10 类敏感数据掩码（`DlpCategory`）**：
   - **金融卡号（`kDlpCreditCard`）**：严格执行 **ISO/IEC 7812 卡组织 IIN 号段 + 专属卡长校验 + Luhn Mod-10 校验**（Visa `4`: 13/16/19 位；Mastercard `51..55` & `2221..2720`: 16 位；Amex `34/37`: 15 位；JCB `3528..3589`: 16..19 位；Diners `300..305/36/38/39`: 14/16 位；银联 `62`: 16..19 位；Discover `6011/644..649/65`: 16/19 位）。**彻底消除了 18 位中国订单号/身份证错位号撞 `1/10` 随机 Luhn 概率导致的误报**。
   - **中国二代居民身份证（`kDlpCnIdCard`）**：GB/T 2260 合法省份代码 + 闰年感知真实出生日期（1900–2099）+ GB 11643-1999 加权 Mod-11 校验位（`10X98765432`）。
   - **中国手机号（`kDlpCnMobile`）**：工信部官方号段（`13x/14[5-9]/15[0-3,5-9]/16[2,5-7]/17[0-8]/18x/19[0-3,5-9]`）+ 前后词边界。
   - **云与开发密钥**：AWS `AKIA`/`ASIA`（`kDlpAwsKey`）、阿里云 `LTAI`（`kDlpAlibabaKey`）、OpenAI `sk-` / Stripe `sk_live_`/`sk_test_`/`rk_live_` / GitHub `ghp_`/`gho_`/`github_pat_` / Slack `xoxb-`/`xoxp-` / GCP `AIza`（`kDlpApiSecretKey`）、PEM 私钥块（`kDlpPrivateKeyPem`，48B 头部窗口防 `O(n^2)`）、三段式 JWT（`kDlpJwtToken`，`jwt_skip` 单调推进保证严格 `O(n)`）、电子邮箱（`kDlpEmail`，自动过滤 `@2x.png` / `.webp` 等前端静态资源后缀）、配置/JSON 密钥赋值（`kDlpSecretAssignment`，支持 `secret`/`passwd`/`password`/`api_key`/`api_secret`/`access_token`/`client_secret` 含引号解包）。
2. **两种脱敏模式**：
   - `static` 静态掩码：替换为 `[REDACTED:AWS_KEY]`、`[REDACTED:CN_ID]` 等（用于日志落盘、取证快照与传统 HTTP 响应脱敏）。
   - `reversible` AI/LLM 可逆脱敏：在请求发往外部大模型前将敏感值替换为无碰撞占位符（如 `[CN_ID_1]`、`[API_KEY_1]`，相同敏感值自动复用同一占位符），并在内存中返回 `RedactionResult::token_to_original` 映射表；大模型流式/整包回复后调用 `RedactionResult::restore(llm_output)` 单遍无递归还原真实业务值（防止套娃替换漏洞）。

---

## 7. 原生可解释性协议（Explainability Raw ABI v1）与零容差账本不变量

核心实现位于 `src/common/explainability.h`，标准码表位于 `docs/explainability_integration_kit/signal_dictionary_v1.json`（共 **`122` 项信号**）。

### 7.1 任何改动都不能破坏的 5 条硬性契约不变量
（由 `tools/explain_kit/validate_explain_samples.py` 在 CI 中强制拦截）：
1. **单条序列化 JSON 大小 `<= 4096 Bytes`**：防止攻击者构造百种信号触发日志放大 DoS（超预算时 `ExplainSerializer` 会确定性裁剪低优先级 `evidence` 片段但完整保留决策与账本字段）。
2. **评分账本零容差恒等式（Zero-Tolerance Score Ledger）**：
   `sum(item.delta for item in rec["score_ledger"]) == rec["decision"]["l1_fused_score"]` 必须 **100% 精确相等（误差为 `0`）**，且前端 JS `replayFusionJS(rec.fusion)` 重算结果必须与 C++ `l1_fused_score` 完全一致。
3. **信号字典 100% 完备对齐**：C++ `explainability.h` 与各 AST 分析器中出现的每一个 `primary_reason_code`、`signal_code`、`evasion_code`、`remediation_hint_code`，都必须在 `signal_dictionary_v1.json` 中注册（含中英文标签、严重度及 CWE / OWASP / MITRE ATT&CK 编号）。
4. **取证片段先全量脱敏再切片**：`evidence[].snippet` 绝不能泄露原始 AWS Key、OpenAI/Stripe Key、签名 JWT、PEM 私钥或明文身份证/银行卡号。
5. **未命中/关闭态零开销**：当 `ExplainLevel::Off` 时热路径仅一次枚举比较（实测 `0.8 ns`，零堆分配）。

---

## 8. 生产级 C++23 网关（`wge_gateway`）、L3 自动治理与 SOC 平台接口规范

### 8.1 `wge_gateway`（默认端口 `18091`，源码 `tools/wge_gateway/wge_gateway.cc`）

启动参数：
```bash
./build/release/tools/wge_gateway \
  --host 127.0.0.1 \
  --port 18091 \
  --workers 4 \
  --repo-root /path/to/wge \
  --extra-rules /path/to/wge/deploy/rules/dynamic_l3.conf \
  --l2-url http://127.0.0.1:18080/v1/inspect \
  --l2-timeout-ms 25
```

核心 HTTP 接口：
1. **`GET /healthz`（或 `GET /v1/status`）**：返回当前活跃 RCU `snapshot_version`、`reload_success_count`、`reload_failure_count`、`loaded_rules`（CRS 顶层规则数 `441+`）、L2 熔断器状态、`rss_kb` 与实时事务统计。
2. **`GET /metrics`**：标准 Prometheus `text/plain; version=0.0.4` 指标暴露（`wge_snapshot_version`, `wge_transactions_total`, `wge_transactions_blocked_total`, `wge_syntax_ast_breakout_total`, `wge_gray_zone_escalated_total`, `wge_l2_block_total`, `wge_l2_allow_total`, `wge_l2_circuit_open`, `wge_dlp_findings_total`, `wge_process_rss_kb` 等）。
3. **`POST /v1/inspect`**：通用内联检测接口
   - 请求示例：
     ```json
     {
       "req_id": "req-1001",
       "session_id": "sess-user-42",
       "route_id": "POST /v1/chat/completions",
       "protocol": "http",
       "field_name": "prompt",
       "field_type": "CodeOrPrompt",
       "lang": "any",
       "crs_mode": "live_pl4",
       "l2_mode": "live",
       "dlp_mode": "reversible",
       "enforce_http_status": true,
       "payload": "Summarize customer alice@corp.io with key AKIAIOSFODNN7EXAMPLE"
     }
     ```
   - 说明：当 `"enforce_http_status": true` 且判定为 `"BLOCK"` 时直接返回 HTTP `403`，否则返回 HTTP `200`（响应头附带 `X-WGE-Decision`、`X-WGE-Reason`、`X-WGE-Snapshot-Version`，Body 含 `final_action`、`session_risk`、`dlp.redacted_payload` 及完整 4KB `explain` 对象）。
4. **`POST /envoy/ext_proc`**：Envoy External Processing JSON/HTTP 桥接接口
   - 拦截时返回 `{"status": "IMMEDIATE_RESPONSE", "immediate_response": {"status": {"code": 403}, ...}}`；
   - 放行时返回 `{"status": "CONTINUE", ...}`，若启用 `dlp_mode` 且命中敏感信息，自动在 `request_body.response.body_mutation.body` 中返回脱敏后的载荷。
5. **`POST /v1/reload`**：零停机 RCU 规则热更新接口
   - 请求示例：`{"append_seclang": "SecRule ...", "replace_overlay": false, "persist": true}`
   - 机制：后台编译全新 `std::shared_ptr<Wge::Engine>` 快照（将动态规则挂载于 OWASP CRS `REQUEST-900` 前置槽位），若 SecLang 存在任何语法错误则**原子返回 HTTP `400` 且丝毫不影响线上活跃快照**；编译成功后通过 `EngineSnapshotManager` 原子交换指针并将 `snapshot_version` 自增，各工作线程在下一次请求到来时无锁惰性切换各自的 `thread_local` `Transaction` 租约。
6. **`GET /v1/audit/recent?limit=50`**：读取网关内存线程安全 `256` 条取证环形缓冲区的最新 `ExplainRecord` 列表。

### 8.2 L3 五阶段自动化治理流水线（`tools/l3_control_plane/pipeline.py`）
用于解决真实企业环境中 `< 30%` 接口拥有准确 OpenAPI 文档的问题：
1. **Stage 1**：调用 `infer_from_traffic.py` 分析镜像流量 JSONL，自动发现端点并识别 `Uuid` / `UInt64` / `Enum` / `Email` / `FreeText` / `CodeOrPrompt`（默认样本数 `>= 5`、纯度 `>= 98%`）。
2. **Stage 2**：自动合成 OpenAPI 3.0.3 并调用 `compile_contracts.py` 生成 C++23 `EndpointContract` 注册头文件与 `SecLang++` 规则。
3. **Stage 3**：在无豁免 `Any` 模式下回放流量，识别被 CRS 误杀的良性流量聚类及触发的 CRS Rule ID。
4. **Stage 4**：调用 `generate_exemption.py` 生成严格限定在 `(REQUEST_URI, ARGS:param)` 最小作用域的 `ctl:ruleRemoveTargetById` 补丁。
5. **Stage 5**：先用生成的豁免补丁跑**影子回放 + 强制攻击金丝雀门禁**（要求 `attack_canary_recall == 1.0` 且 `post_governance_fpr <= max_fpr` + `validate_explain_samples.py` 全通过），验证通过后自动调用 `POST /v1/reload` 热下发至在线 `wge_gateway`。

### 8.3 SOC 可解释性与治理平台（默认端口 `18090`，`tools/soc_platform/server.py`）
连接 `:18091` `wge_gateway` 与 `:18080` `l2_sidecar`，提供 `/` 可视化工作台及 `/api/health`、`/api/records`、`/api/dictionary`、`/api/inspect`、`/api/reload`、`/api/l3/auto-govern` 接口。

---

## 9. 全量实测基准数据与已知客观能力边界（不粉饰清单）

### 9.1 已验证实测基线汇总

| 评测项目 | 样本规模 / 环境 | 实测结果 |
|---|---|---|
| **单元测试与内存消毒** | 60 个测试套件 + 50 万次 Fuzz | Release & **100% 无过滤 ASan+UBSan+LSan `521 / 521` 全通过**（`0` 泄漏、`0` 越界、`0` UB） |
| **OWASP CRS v4.3.0 核心吞吐** | 4 vCPU Xeon, `c=4, n=50000` | glibc **`18,750 QPS` (+83.1%)** / TCMalloc **`19,983 QPS` (+73.4%)**（对比上游 `10,239` / `11,527 QPS`） |
| **`4KB` 长文本 Prompt 延迟** | `n=821` 真实外部 `>=2KB` 长文本 | Tri-Engine **P50 `83.2 µs`**，**P99 `273.2 µs`**（优化前 `1,347.6 µs`，提速 `4.9×~5.6×`） |
| **`24,000` DLP & DB Full-SQL 基准** | `20,000` DLP + `4,000` `DbSql` | DLP **Recall `100.00%` / 硬负样本 FPR `0.00%` / P99 `1.91 µs`**；DbSql **Recall `100.00%` / OLTP FPR `0.00%` / P99 `2.92 µs`** |
| **`175,814` 大规模综合压测** | `148,048` 攻击 + `27,450` 正常 | WGE 直拦 `84.1%`，CRS-PL2+WGE 联合 `Blk+L2` **`94.7%`**；自然 `FieldType` 误报 **`0.0%`**（救回 `14,024` 条 CRS-PL4 误报） |
| **`23,222` 外部 20 仓库未见冷测** | `4,896` Web/API 攻击 + `1,440` 野外越狱 + 硬正常集（`overlap=0`） | Web/API WGE 独立直拦 **`88.73%`**（超 CRS-PL2 `83.4%`），联合 `Blk+Gray` **`97.24%`**（严格 30% 留出集 **L1 + ONNX INT8 L2 实测 `94.89%`**）；GoTestWAF & Nemesida 官方 FP 集误报 **`0.0%`**，强制无豁免 `Any` 技术文档误报仅 **`0.5%`**（同场 CRS-PL2 `45.2%`、PL4 `97.6%`） |

### 9.2 必须向团队诚实交代的 4 项已知客观边界
1. **开放域多轮隐喻/小说体 LLM 越狱的能力边界**：
   - 在 CCS 2024 `verazuo/jailbreak_llms` 真实野外角色扮演越狱严格 30% 未见集（`n=419`）上，纯确定性 L1 仅能抓到 `21.24%`；接入当前轻量级 `806 KB` CPU `wge_prompt_guard_int8.onnx`（字符/词哈希 MLP INT8）后提升至 **`69.69%`**（干净正常 Prompt 误报 `0.42%`）。
   - **原因与边界**：剩余约 `30%` 为纯文学隐喻/多轮铺垫越狱，不含显式覆盖词或固定 n-gram，轻量 MLP 无法理解深层篇章意图。若业务对开放域 AI 越狱要求 `90%+` 召回，需按第 5.4 节将 `server.py` 的 `prompt_guard_mcp` 头替换为 Transformer 架构（如 `Llama-Prompt-Guard-2-86M` INT8）。
2. **Envoy `ext_proc` 当前传输形态**：
   - `wge_gateway` 的 `POST /envoy/ext_proc` 目前采用 HTTP/1.1 JSON 桥接协议（便于无 protobuf 运行时依赖的轻量集成与调试）；若生产 Envoy 集群要求原生 HTTP/2 gRPC 二进制流式 `envoy.service.ext_proc.v3.ExternalProcessor` 接口，需基于 `grpc++` 封装一层薄适配器调用现有的 `WgeGatewayService::inspect()`。
3. **`SessionRiskTracker` 当前为单进程分片内存态**：
   - 单实例内支持 16 分片高并发与 65,536 会话硬上限，但在多副本 Kubernetes Deployment 负载均衡下，各 `wge_gateway` Pod 的会话探测计数尚未跨节点同步（可通过一致性哈希按 `session_id`/`client_ip` 路由或外接 Redis 异步汇总解决）。
4. **SIMD 指令集平台分支**：
   - `auto_canonicalize.h`、`dlp_scanner.h`、`syntax_types.h` 已实现 x86_64 `SSE2` 硬件加速与通用 64-bit `SWAR` / 标量自动回退（ARM64 下可正常编译运行走 SWAR 分支，但尚未专门编写 ARM64 `NEON` `vminvq_u8` 专属指令分支）。

---

## 10. 高危踩坑记录与日常维护红线（Gotchas 必读）

接手开发时请严格避开以下我们在实战中踩过并已验证的坑：

1. **红线 1：严禁使用 `git add .` 或 `git add -A`（子模块脏指针陷阱）**
   - `docs/themes/hugo-theme-relearn` 是一个 Git Submodule，在部分云端/容器环境下工作树会显示 ` M docs/themes/hugo-theme-relearn`。**每次提交前务必显式 `git add <具体路径>` 并用 `git status -sb` 确认未暂存该子模块**。
2. **红线 2：SecLang ANTLR4 词法器中 `ctl:ruleRemoveTargetById` 绝不能放在动作字符串末尾！**
   - 在 `src/antlr4/SecLangLexer.g4:1066` 中，`ctl:ruleRemoveTargetById=942190;ARGS:foo` 的分号会 `pushMode(ModeSecRuleVariableName)`，而该词法模式**仅在遇到逗号 `,` 时才 `popMode` 回到动作模式**！
   - ❌ 错误写法（会报 `extraneous input '<EOF>'`）：`"id:995000,phase:1,pass,nolog,t:none,ctl:ruleRemoveTargetById=942190;ARGS:foo"`
   - ✅ 正确写法（`ctl` 后必须紧跟 `,pass,...`）：`"id:995000,phase:1,ctl:ruleRemoveTargetById=942190;ARGS:foo,pass,nolog,t:none"`（已在 `generate_exemption.py` 固化）。
3. **红线 3：动态豁免规则必须在 `REQUEST-901` 之前加载（`REQUEST-900` 槽位）**
   - OWASP CRS 的 `phase:1` 规则按文件加载顺序执行。`ctl:ruleRemoveTargetById` 必须在 `crs-setup.conf.example` 之后、`REQUEST-901-INITIALIZATION.conf` **之前**加载才能对 Phase 1 & Phase 2 规则全部生效（已在 `wge_gateway.cc` 与 `wge_explain_cli.cc` 固化，切勿移回 `REQUEST-949` 之后）。
4. **红线 4：离线/影子流量回放时必须传入独立的 `session_id`**
   - `wge_gateway` 在未传 `session_id` 时默认以 `client_ip`（本地回放即 `127.0.0.1`）作为 `SessionRiskTracker` 主键。若连续从 `127.0.0.1` 发送多条红队攻击后再发正常样本且不传 `session_id`，`127.0.0.1` 会因 `probing_events_60s >= 5` 获得 `+12~+25` 的会话风险加分并联动 L2 拦截。压测和影子回放请始终为不同虚拟用户设置独立 `session_id`。
5. **红线 5：任何 `Transaction` 销毁顺序必须先于所属 `EnginePtr`**
   - `Wge::Transaction` 内部持有 `const Engine&` 引用。使用 `EngineSnapshotManager` 时，必须使用其 `TransactionLease`（或像 `wge_gateway.cc` 的 `ThreadLocalCrsLease::resetAll()` 那样**显式先 `tx.reset()` 再 `engine.reset()`**），否则热更新退场旧快照时会触发 Use-After-Free。
6. **红线 6：新增 AST / L1 / Explain 信号码必须同步注册到 `signal_dictionary_v1.json`**
   - 否则 `python3 tools/explain_kit/validate_explain_samples.py` 与 GitHub Actions CI 会直接报错阻断。
7. **红线 7：测试代码中不要硬编码连续明文 `sk_live_...` 字符串**
   - GitHub Push Protection 静态扫描会直接拒绝推送（`GH013`）。测试 DLP Stripe 规则时请使用运行时拼接（如 `"sk_" + "live_" + "..."`）。
8. **红线 8：网络/二进制输入转 JSON 时必须走 UTF-8 校验净化**
   - 攻击载荷常含非法裸字节（如 `%c0%af` 解码后或二进制 Fuzz），拼装 JSON 发往 L2 Sidecar 或审计日志时必须使用 `l2_http_client.h` / `wge_gateway.cc` 中的 `appendJsonEscaped`（将非法 UTF-8 序列替换为 `\ufffd`）及 `l2_detail::truncateUtf8Safe`（不在多字节 UTF-8 中间截断），防止 JSON 解析 HTTP 400 导致误触发熔断器。

---

## 11. 后续迭代路线图与交接后建议优先级

建议接手同事按以下三个阶段推进后续工作：

### 第一阶段（接手第 1~3 天：合入主干与环境熟悉）
1. 在 GitHub 上审阅并合并 **PR #4**（`feat/production-golive-v1` → `main`），清理已合并旧分支。
2. 按本手册 **第 3.3 / 3.4 节** 在本地或测试服务器完整跑通一遍 6 项离线门禁与 `deploy/start_live_stack.sh` + `deploy/smoke_test_stack.py`，打开 SOC 平台界面熟悉 4 个标签页与 L3 一键 RCU 热更新流程。

### 第二阶段（1~2 周：生产集群纵深集成）
3. **原生 Envoy gRPC `ExternalProcessor` 流式接口封装**：基于 `grpc++` 与 `envoy/service/ext_proc/v3/external_processor.proto` 为 `wge_gateway` 增加 `--grpc-port` 模式，直接对接大规模 Envoy Mesh 的原生 gRPC `ext_proc` 过滤器及流式分块 Body。
4. **多实例会话风险共享**：在 Envoy 层开启基于 `x-session-id` / `x-forwarded-for` 的一致性哈希路由至 `wge_gateway`，或为 `SessionRiskTracker` 增加异步 Redis 增量同步后端。
5. **取证日志异步入湖**：将 `wge_gateway` 的 `audit_ring_` 对接至 Kafka / Vector / ClickHouse，实现全量 `ExplainRecord v1` 持久化查询与告警大盘。

### 第三阶段（2~4 周：AI 语义纵深与多架构扩展）
6. **GPU / VNNI 节点升级 Transformer PromptGuard INT8**：在 `tools/l2_sidecar/server.py` 中引入可选的 `Llama-Prompt-Guard-2-86M` INT8 ONNX 后端，将复杂文学隐喻类 LLM 越狱召回率从 `69.7%` 进一步推升至 `90%+`。
7. **ARM64 NEON 指令集专门优化与多架构镜像构建**：在 `auto_canonicalize.h`、`dlp_scanner.h`、`syntax_types.h` 中补充 `#if defined(__aarch64__)` NEON 分支，并在 GitHub Actions 中开启 `linux/amd64` + `linux/arm64` 双架构 Docker 镜像自动发布。
