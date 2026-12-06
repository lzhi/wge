# WGE → 独立可视化 / 可解释性平台对接手册（v1）

本对接包用于让 **独立的安全可视化 / 告警研判 / CISO 决策台项目** 与 **WGE C++23 内联引擎（含 OWASP CRS v4.3.0 实跑对比）** 完全解耦、并行开发。

---

## 1. 交付契约清单

| 文件 | 用途 | 消费方式 |
| :--- | :--- | :--- |
| `proto/wge_explain_v1.proto` | Protobuf v3 强类型线协议（含 `FusionTrace` 与可选 `CrsEvalInfo`） | `protoc` 直接生成 Go / Java / Python / TS Struct |
| `docs/explainability_integration_kit/signal_dictionary_v1.json` | 全量 121 信号码 / 16 主因码 / 13 绕过码 / 5 调优提示码 / 10 DLP 字典 | 前端/后端启动加载，按码渲染中英文文案与 CWE/OWASP/ATT&CK 标签 |
| `docs/explainability_integration_kit/sample_explain_records_v1.jsonl` | 由真实 C++23 `libwge.a`（OWASP CRS v4.3.0 + Tri-Engine + `ExplainBuilder`）生成的 11 条典型企业场景样例 | 直接作为前端 Storybook / 后端单元测试 Fixture |
| `tools/explain_kit/validate_explain_samples.py` | 自动化契约一致性校验器（账本零误差、偏移边界、CRS 一致性、零敏感泄露） | 接入 CI 校验任何新增字段、码表同步与零敏感泄露 |

---

## 2. 数据面接入方式（零阻塞热路径）

1. **热路径零损耗**：生产环境在 Envoy Filter 配置 `ExplainConfig.level = ExplainLevel::OnGrayOrBlock`。95%+ `PassFast` 请求不会构造 `ExplainRecord`，0 堆分配。
2. **异步发射**：宿主 Envoy 实现 `Wge::Common::IExplainSink::emit(const ExplainRecord&)`，将 `ExplainSerializer::toJson(record, 4096)` 或 Protobuf 字节写入无锁 RingBuffer，由后台 IO 线程批量发往 **Kafka / ClickHouse / OpenTelemetry**。
3. **内置 DLP 脱敏与 4 KB 硬上限**：所有 `preview`、`snippet` 与可选 `crs_eval.matched_rules[].msg` 在离开 WGE 前均强制经过 `DlpScanner + RedactionPlan`（自动打码 JWT、AWS/阿里云/API Key、PEM 私钥、Luhn 银行卡、GB 11643 中国身份证、密码赋值），且单条 JSON 严控 `<= 4096 B`（超限时通过 O(1) 指针回滚优雅裁剪可选段落），防日志放大 DoS。

---

## 3. 前端可视化六大核心组件渲染配方

| 组件 | 消费字段 | 呈现给安全负责人的决策价值 |
| :--- | :--- | :--- |
| **1. 裁决主卡 & 反事实整数重放** | `decision.*`、`fusion`（1:1 整数重放参数） | 一眼看懂“为什么拦了”或“**为什么没误杀**”，支持无损调整阻断阈值、关闭 Anti-FP 或关闭 Session 提权实时重放 |
| **2. 传统 CRS 单引擎 vs WGE 对比回放** | `crs_eval`（`mode` / `raw_pl1..4` / `active_raw` / `crs_only_action` / `matched_rules[]`） | 同屏对比传统 OWASP CRS v4.3.0 单引擎裁决与 WGE Tri-Engine 裁决，直观呈现 **CRS 误报被 WGE 救回** 与 **CRS 0 分盲区（AI-MCP / DB-SQL / GraphQL 批处理 / JWT alg:none / 原型链污染）被 WGE 捕获** |
| **3. 剥洋葱解码视图** | `decode_lineage[]` + `evasion_codes[]` | 逐层展开 `L0 → L1 urlDecode → L2 urlDecode → AST`，直观展示攻击者故意构造的多层对抗意图 |
| **4. 六层引擎共识矩阵** | `cross_matrix`（`rule` / `ast_conf` / `l1_max` / `l2_prob` / `l2_label`） | 展示三引擎是否达成共识（全票一致 = 高置信真攻击；仅传统规则命中且 AST 为 `PureData` = 高概率误报） |
| **5. 零误差评分账本 & 字节级锚点** | `score_ledger[]`（严格保证 `Σdelta == l1_fused_score`）+ `evidence[].offset/length/snippet_start/snippet` | 在已脱敏的上下文窗口上按 `[offset - snippet_start, length)` 精确 UTF-8 字节标红，同时展示每层加减分贡献 |
| **6. 一键闭环操作栏** | `hints[]` + `snapshot_version` + `fingerprint.hash` | 按 `fingerprint.hash` 聚合同类告警；对真实 CRS 误报救回样本自动生成防注入的精确作用域 SecLang 豁免补丁与正向 `FieldContract` 建议 |

---

## 4. Schema 演进规范
- `schema_version = 1` 期间只允许新增可选字段（如 `fusion`、`crs_eval`）和新增码表条目，**禁止修改或删除已有信号码含义**；
- 上层平台遇到未知 `signal_code` 时应优雅降级展示原始短码 + `cwe`/`mitre` 通用标签，不得崩溃。
