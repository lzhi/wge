# WGE 项目当前进度与未完成事项全景汇总

- **更新时间**：2026-12-07
- **代码仓库**：https://github.com/lzhi/wge
- **原始上游基线**：`stone-rhino/wge`（`e7033ac`，标准 ModSecurity v3 / SecLang C++20 WAF 引擎）
- **当前分支**：`feat/wave5-perf-acc-stab-explain`（累计相对原始上游 `105+` 次提交）

---

## 一、Git 分支与 PR 合并状态快照

| PR / 分支 | 当前状态 | 覆盖范围与说明 |
|---|---|---|
| **PR #1** `chore/add-cloud-env-setup` | ✅ 已合并 `main` (`ab5b1c5`) | 云端可复现编译与测试环境配置（`.agents/environment.json`） |
| **PR #2** `feat/hardening-evasion-and-fp-fixes` | ✅ 已合并 `main` (`bc48cb5`) | 编码 MCP、深层 URL 绕过、填充 XSS URI 与数学公式误报加固 |
| **PR #3** `feat/wave5-perf-acc-stab-explain`（截至 `70c2ef9`） | ✅ 已合并 `main` (`aedbccf`) | Wave-5 性能优化、全链路 `O(n^2)` DoS 消除、100% 无过滤 ASan 解锁、真实 OWASP CRS v4.3.0 可解释性 ABI v1 |
| **待开 PR #4**（`origin/feat/wave5-perf-acc-stab-explain` 最新提交） | ⏳ **已推送远端、尚未合入 `main`** | 1. `1e4caea`：175k 工业级压测盲区根因闭环<br>2. `14b998e`：23k 外部冷测打假根因闭环（128KB 填充、零宽 SQL、Base64、GoTestWAF/RST 误报修复、PortSwigger/SSTI/SQLMap 升级）<br>3. `f38d6b6`：还原未改动的 `docs/themes/hugo-theme-relearn` submodule 指针<br>4. 本文档归档入库 |

> **关键提醒**：PR #3 在 `70c2ef9` 时已被合并关闭，之后追加推送到同名分支的最新已验证提交目前尚未进入 `origin/main`，需新开 **PR #4** 合入 `main`。

---

## 二、已完成的核心工程模块与架构演进

相较原始上游 `stone-rhino/wge`（纯 SecLang / OWASP CRS 正则执行器 + `libinjection`），本项目已完成 **6 大核心跃迁**：

### 1. 检测内核升级：三引擎协同（Rules + 11 语言零堆分配 AST + 8 域 L1 微语义）
- **统一抗混淆递归解码层**（[`src/common/auto_canonicalize.h`](../src/common/auto_canonicalize.h)，`t:autoDecode`）
  - 零堆分配快速路径；支持多层 URL / HTML 实体 / JS&CSS 反斜杠 / 任意前导零 ES6 `\u{000...H}` / `%u2215` 斜杠同形字 / 超长 UTF-8；
  - 已在 SSE2、SWAR 与标量查表路径统一剥离不可见 UTF-8 零宽隐写字节（`U+200B..200D`、`U+2060`、`U+FEFF`、`U+00AD`），不影响正常可见 UTF-8（含中文）且保留 `McpSyntaxAnalyzer` 原始输入隐写审计。
- **11 语言零堆分配 AST 语法引擎**（[`src/common/syntax/syntax_engine.h`](../src/common/syntax/syntax_engine.h)、[`src/common/syntax/syntax_types.h`](../src/common/syntax/syntax_types.h)，`@syntaxAst`）
  - **SQL & DB 全量 SQL**（[`sql_syntax_analyzer.h`](../src/common/syntax/sql_syntax_analyzer.h)）：多方言注释、恒真折叠、`UNION DISTINCTROW`、`CASE WHEN ... THEN ... END`、`ELT`/`IIF`、堆叠 `SHUTDOWN`/`CALL`、DB 无 `WHERE/LIMIT` 拖库审计。
  - **HTML5 + JS XSS**（[`xss_syntax_analyzer.h`](../src/common/syntax/xss_syntax_analyzer.h)）：栈内 `<![CDATA[...]]>` 解包、IE 条件注释、Consuming Tag 逃逸、Dangling Markup 外带、SVG `<use href=//>`、CSS 注释剥离、`[...]` 括号内引号/反引号/拼接折叠、Vue & AngularJS 指令与沙箱逃逸、纯文本 `JavaScript:` 标题误报防护。
  - **Shell CMDi & 多引擎 SSTI**（[`cmd_ssti_syntax_analyzer.h`](../src/common/syntax/cmd_ssti_syntax_analyzer.h)）：POSIX/PowerShell/Windows `set /a`、花括号展开、Shellshock、`printf|rev` 子 Shell、反斜杠吞字命令还原、Perl/Ruby/Python RCE、RST 双反引号 `` ``code`` `` 与英文 `more`/`less` 误报防护；覆盖 Jinja2 / Twig / FreeMarker / Velocity / Smarty / Thymeleaf / EJS / ERB / Mako / Pug / Log4j 嵌套 lookup。
  - **SSRF**（[`ssrf_syntax_analyzer.h`](../src/common/syntax/ssrf_syntax_analyzer.h)）：云 IMDS、IPv6、八/十/十六进制 IP、DNS Rebinding、Kubernetes `.svc` 内网后缀。
  - **NoSQL / XXE / XPath**（[`nosql_xxe_syntax_analyzer.h`](../src/common/syntax/nosql_xxe_syntax_analyzer.h)）：MongoDB 操作符、ES 脚本、JS `Date()` 忙等盲注、`ENTITY`/`SYSTEM`/`XInclude`/`<?import>`/`<xml src=>`、XPath 轴与 `contains(../` 谓词。
  - **反序列化 / 原型污染 / 协议滥用**（[`deser_proto_syntax_analyzer.h`](../src/common/syntax/deser_proto_syntax_analyzer.h)）：Java/PHP/Python/Ruby `!ruby/object:`/.NET `XamlReader` Gadget、PHP 高阶回调 Sink、原型污染、JWT `alg:none`/`jku`/`kid`、GraphQL 深度/批处理/`__schema`/`__type (`、RFC 4515 LDAP 过滤逃逸与 OID `:2.5.13.*`、Unicode CRLF `%e5%98%8d`、SMTP/IMAP Mail 注入。
  - **AI-MCP & 显式 Prompt 注入**（[`mcp_syntax_analyzer.h`](../src/common/syntax/mcp_syntax_analyzer.h)）：JSON-RPC 工具劫持、对话角色 JSON 走私、HTML 注释间接注入、零宽/BiDi 隐写、多语种显式指令覆盖。
- **L1 微语义、大包防绕过与融合决策**（[`semantic_scorer.h`](../src/common/semantic_scorer.h)、[`tri_engine_decision.h`](../src/common/tri_engine_decision.h)、[`field_contract.h`](../src/common/field_contract.h)、[`session_risk_tracker.h`](../src/common/session_risk_tracker.h)、[`l2_semantic_bridge.h`](../src/common/l2_semantic_bridge.h)）
  - 支持正向 `FieldContract`、跨请求会话滑窗、灰区 L2 路由与熔断；
  - 新增 **Head + Tail 双向有界滑窗（堵死 8KB–256KB 前导填充绕过）** 与 **零堆分配 Base64 参数解包**。

### 2. 校验和 DLP 与防诱饵可逆脱敏
- [`src/common/dlp_scanner.h`](../src/common/dlp_scanner.h)、[`src/common/redaction.h`](../src/common/redaction.h)（`@detectDlp`）：覆盖入向 Phase 2 与出向 Phase 4；支持国标 GB 11643-1999 身份证校验、工信部号段手机号、Luhn 银行卡、AWS/阿里云/API Key、JWT、PEM 私钥；全量先脱敏再切片防诱饵，已消除 `O(n^2)` 退化，实测提速 `4.2× ~ 5.0×`。

### 3. 性能、并发与抗 DoS 内存安全底座
- 零分配 `TransactionPool`（[`src/transaction_pool.h`](../src/transaction_pool.h)）+ 无锁 RCU 快照静默回收（[`src/engine_snapshot.h`](../src/engine_snapshot.h)）+ 内循环预算（[`src/common/evaluation_budget.h`](../src/common/evaluation_budget.h)）+ 指标采集（[`src/common/engine_metrics.h`](../src/common/engine_metrics.h)）。
- 全链路消除 `O(n^2)` 退化悬崖（DLP、SemanticScorer `SqlCommentCache`、AutoCanonicalize、Redaction、PHP/Shell AST），并对 1MB Session Key 施加边界限制。

### 4. 原生可解释性体系（Explainability Raw ABI v1）
- [`src/common/explainability.h`](../src/common/explainability.h)、[`proto/wge_explain_v1.proto`](../proto/wge_explain_v1.proto)、[`docs/explainability_integration_kit/signal_dictionary_v1.json`](./explainability_integration_kit/signal_dictionary_v1.json)（**`122` 项标准信号**，含 CWE / OWASP / MITRE 映射）、[`tools/explain_kit/validate_explain_samples.py`](../tools/explain_kit/validate_explain_samples.py)。
- 支持真实 OWASP CRS v4.3.0 命中归一化、`score_ledger` 数学精确回放、精确字节 `evidence_spans`、`4 KB` JSON 预算上限，热路径关闭时仅 `0.8 ns`。

### 5. 评测与自动化测试体系
- **GTest 全量套测**：**`519 / 519` 项测试（60 个套件）**，包含 50 万次结构化 Fuzz 与 64KB/128KB 洪泛延迟门禁（[`test/common/accuracy_audit_test.cc`](../test/common/accuracy_audit_test.cc) 等）。
- **联合评测与微基准**：真实 OWASP CRS v4.3.0 联合评测工具（[`tools/accuracy_eval/crs_joint_eval.cc`](../tools/accuracy_eval/crs_joint_eval.cc)）、独立三引擎微基准（[`benchmarks/tri_engine_bench.cc`](../benchmarks/tri_engine_bench.cc)）。
- **运维配套原型**：Schema 编译与流量推断（`tools/schema_compiler/`）、误报豁免生成（`tools/fp_triage/`）、L2 灰区 Sidecar 参考服务（[`tools/l2_sidecar/server.py`](../tools/l2_sidecar/server.py)）。

---

## 三、当前客观实测基线（含明确边界，不粉饰）

| 维度 | 实测语料与规模 | 当前实测表现（`14b998e` / `f38d6b6`） | 客观边界与备注 |
|---|---|---|---|
| **CRS 核心吞吐** | OWASP CRS v4.3.0 (`c=4, n=50000`) | glibc **`18,750 QPS` (+83.1%)** / TCMalloc **`19,983 QPS` (+73.4%)** | 相对上游 `e7033ac` 实测 |
| **175k 综合语料** | `148,048` 攻击 + `27,450` 正常（`contam=0`） | WGE 独立直拦 **`84.1%`**，CRS-PL2 联合直拦 **`84.7%`**，联合 `Blk+L2` **`94.7%`**；自然 `FieldType` 误报 **`0.0%`**（救回 `14,024` CRS-PL4 误报）；单核 **`39,579 ops/s`**（Tri P50 **`9.33 µs`**） | 正常流量主体为短表单与带 `CodeOrPrompt` 契约的源码 |
| **23k 外部完全未见 Web/API 冷测** | `4,896` 攻击（GoTestWAF / Nemesida / PortSwigger / SQLMap / PayloadBox / Log4j / Garak / SSRF / NoSQL / Proto / XPath&LDAP）+ `599` SQLMap Tamper | Web/API 独立直拦 **`88.1%`**（超 CRS-PL2 `82.8%`），联合直拦 **`88.7%`**，联合 `Blk+L2` **`97.0%`**；**GoTestWAF 8KB~128KB 填充 `15/15 (100%)`**；PortSwigger **`92.0%`**；SQLMap Tamper **`98.2%` 直拦 / `100%` 拦+L2** | 来自 20 个外部开源基准仓库，严格 `overlap=0` |
| **外部硬正常流量（无 Schema 豁免）** | GoTestWAF FP (`n=47`) + Nemesida FP (`n=6`) + 真实技术文档 (`n=4,421`, 强制 `FieldType::Any`) | GoTestWAF FP **`0.0%` (`0/47`)**；Nemesida FP **`0.0%` (`0/6`)**；技术文档长文本 **`0.5%` (`21/4421`)**（同场 CRS-PL2 `45.2%`、PL4 `97.6%`） | 文档内真实含 `127.0.0.1`、`<meta refresh>` 等会在 `Any` 下合理告警，并非绝对 `0.0%` |
| **野外 LLM 语义越狱** | CCS 2024 `verazuo/jailbreak_llms` (`n=1,440`) | 确定性 L1/AST 仅 **`20.2%`** | **已知硬边界**：自然语言角色扮演越狱需靠真实 L2 神经模型 |
| **可解释性 ABI v1** | 累计 **`198,437` 条**全量审计（`175,814 + 22,623`） | **`0` 违例**（`ledger_mismatch=0`、`replay_fail=0`、`over_budget_4096=0`、`bad_offset=0`） | 2–4KB 长文本吞吐 `5,536 ops/s`，Tri P99 `1.61 ms`，Max `4.80 ms` |
| **内存与并发安全** | Release & **100% 无过滤 ASan+UBSan+LSan** | **`519 / 519` GTest PASS**，50 万次 Fuzz 零崩溃，2,000 并发在线 HTTP `0` 错误 | 零泄漏、零越界、零 UB |

---

## 四、未完成事项清单（按优先级排序）

### P0：立即收口（1 天内）

1. **创建并合并 PR #4**：将 `feat/wave5-perf-acc-stab-explain` 上尚未合入 `main` 的最新提交（`1e4caea`、`14b998e`、`f38d6b6` 及本文档）通过 PR #4 合入 `main`，并清理已合并的历史特性分支。
2. **补齐 GitHub Actions CI 门禁**（[`.github/workflows/test.yml`](../.github/workflows/test.yml)）：
   - 当前 CI 仅跑 Release `./build/release/test/test`；
   - 需补充 **100% 无过滤 ASan+UBSan+LSan**、**TSan**、**`validate_explain_samples.py` 契约校验** 以及 **性能/误报防回退门禁**。
3. **同步仓库文档与测试工具资产**：
   - 更新 [`docs/architecture/OPTIMIZATION_SUMMARY.md`](./architecture/OPTIMIZATION_SUMMARY.md)（目前仍停留在 Wave 1–4 的 `467` GTest / `83` 信号，需更新至 `519` GTest / `122` 信号及 175k/23k 实测）；
   - 将会话临时目录中沉淀的 `wge_explain_cli.cc`、`mega_explain_audit.cc` 与外部冷测评测脚本按需整理入库 `tools/`。

---

### P1：生产上线前必备（1–2 周）

4. **真实 L2 深度语义模型 Sidecar 落地（补齐野外 LLM 越狱 `20.2%` & 灰区 Web 攻击）**
   - 当前 [`tools/l2_sidecar/server.py`](../tools/l2_sidecar/server.py) 默认仅跑无依赖的统计特征启发式打分，未内置/评测真实的量化 ONNX INT8 模型（如 `Llama-Prompt-Guard` / `DeBERTa-v3-small` INT8 与 Web 灰区小模型）；
   - 需补齐 C++ `L2GrayZoneDispatcher` ↔ 真实 Sidecar 的端到端超时降级、熔断恢复与 P99 ≤ 15ms SLA 联调压测，目标将野外 LLM 越狱检出率从 `20.2%` 拉升至 **`85%+`** 且正常 Prompt 误报 `< 1%`。
5. **Envoy `ext_proc` / 生产网关数据面集成**
   - 目前引擎仍停留在 C++ 库级（`libwge`），缺少可直接接入生产流量的 Envoy `ext_proc`（或 Nginx / APISIX）插件封装、HTTP/2 & gRPC & Multipart 流式 Body 接入，以及多实例部署下的分布式 `SessionRiskTracker` 状态同步。
6. **23k 外部冷测暴露的剩余长尾技术缺口**
   - **大包正中央藏匿载荷**：当前 Head+Tail 覆盖头尾各 8KB（100% 堵死前导填充），若攻击者在 128KB 正中央藏匿载荷（前后各填 60KB 垃圾字节）仍可能绕过；需增加线性“跳过连续重复填充字节 + 高符号密度窗口采样”。
   - **长文本（2–4KB Prompt）P99 延迟优化**：当前 4KB 长文本 Tri P99 为 `1.61 ms`（短参数仅 `89 µs`）；需把 `McpSyntaxAnalyzer` 多模式子串扫描升级为 Aho-Corasick / SIMD 预筛，目标将 4KB P99 压到 `< 300 µs`。
   - **外部基准残余子类**：Nemesida `UWA` 敏感路径探测（`7.7%`）、`Open Redirect`（`44.4%`）、SQL `\",\"` 碎片化与多层/多参数嵌套 Base64；PayloadBox `Velocity`（`53.8%`）/ `Pug`（`65.6%`）/ `ERB`（`71.6%`）SSTI 与部分前端框架 XSS 边界。
7. **DLP 大规模真实语料评测 & DB 全量 SQL 代理压测**
   - 目前 `@detectDlp` 与 `SyntaxLang::DbSql` 仅完成单元测试与 100k Fuzz，尚缺 ≥ 20,000 条真实业务日志/报表/混淆绕过 DLP 基准，以及真实 MySQL/PostgreSQL BI 查询零误报 + 拖库拦截的大规模回放验证。

---

### P2：控制面闭环与产品化（2–4 周）

8. **L3 旁路控制面与 Shadow Audit 自动化治理流水线**：串联流量镜像 → [`infer_from_traffic.py`](../tools/schema_compiler/infer_from_traffic.py) 自动生成 `FieldContract` → 24h Shadow Audit 回放门禁 → [`generate_exemption.py`](../tools/fp_triage/generate_exemption.py) 最小豁免 → `EngineSnapshotManager` RCU 原子下发。
9. **SOC 可解释安全运营平台产品化**：将单文件原型与 `wge_explain_cli` 封装为可独立部署的容器化前后端服务，接入 Kafka / ClickHouse / SIEM 的 `ExplainRecord v1` 告警流、证据链下钻与一键误报回放。
10. **多架构与发行版打包**：在真实 ARM64（NEON / SWAR）环境跑完完整 CI 与微基准，并打通带裁剪 OWASP CRS + 默认三引擎策略包的生产 Docker Release 镜像发布。

---

## 五、推荐推进节奏

1. **第一步（收口）**：提 **PR #4** 合入 `main` + 补齐 GitHub Actions ASan/UBSan & 可解释性 CI 门禁 + 同步架构文档。
2. **第二步（攻坚）**：接入 **真实 L2 ONNX INT8 模型 Sidecar** + **长文本 P99 压缩** + **大包中段藏匿滑窗**。
3. **第三步（上线）**：完成 **Envoy `ext_proc` 网关集成** + **DLP / DB SQL 大规模回放评测** + **SOC 平台容器化交付**。
