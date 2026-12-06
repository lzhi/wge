# WGE → 独立可视化 / 可解释性平台对接手册（v1）

本对接包用于让 **独立的安全可视化 / 告警研判 / CISO 决策台项目** 与 **WGE C++23 内联引擎**完全解耦、并行开发。

---

## 1. 交付契约清单

| 文件 | 用途 | 消费方式 |
| :--- | :--- | :--- |
| [wge_explain_v1.proto](file:///Users/liuzhi/Downloads/AI/wge/proto/wge_explain_v1.proto) | Protobuf v3 强类型线协议 | `protoc` 直接生成 Go / Java / Python / TS Struct |
| [signal_dictionary_v1.json](file:///Users/liuzhi/Downloads/AI/wge/docs/explainability_integration_kit/signal_dictionary_v1.json) | 全量信号码 / 主因码 / 绕过码 / 调优提示码 / DLP 字典 | 前端/后端启动加载，按码渲染中英文文案与 CWE/ATT&CK 标签 |
| [sample_explain_records_v1.jsonl](file:///Users/liuzhi/Downloads/AI/wge/docs/explainability_integration_kit/sample_explain_records_v1.jsonl) | 由真实 C++23 `ExplainBuilder` 生成的 8 大典型企业场景样例 | 直接作为前端 Storybook / 后端单元测试 Fixture |
| [validate_explain_samples.py](file:///Users/liuzhi/Downloads/AI/wge/tools/explain_kit/validate_explain_samples.py) | 自动化契约一致性校验器 | 接入 CI 校验任何新增字段、码表同步与零敏感泄露 |

---

## 2. 数据面接入方式（零阻塞热路径）

1. **热路径零损耗**：生产环境在 Envoy Filter 配置 `ExplainConfig.level = ExplainLevel::OnGrayOrBlock`。95%+ `PassFast` 请求不会构造 `ExplainRecord`，0 堆分配。
2. **异步发射**：宿主 Envoy 实现 `Wge::Common::IExplainSink::emit(const ExplainRecord&)`，将 `ExplainSerializer::toJson(record, 4096)` 或 Protobuf 字节写入无锁 RingBuffer，由后台 IO 线程批量发往 **Kafka / ClickHouse / OpenTelemetry**。
3. **内置 DLP 脱敏与 4 KB 硬上限**：所有 `preview`、`snippet` 在离开 WGE 前已强制经过 `DlpScanner + RedactionPlan`（自动打码 JWT、AWS/阿里云/API Key、PEM 私钥、Luhn 银行卡、GB 11643 中国身份证、密码赋值），且单条 JSON 严控 `<= 4096 B`，防日志放大 DoS。

---

## 3. 前端可视化五大核心组件渲染配方

| 组件 | 消费字段 | 呈现给安全负责人的决策价值 |
| :--- | :--- | :--- |
| **1. 裁决主卡 & 反事实徽章** | `decision.final_action`、`decision.primary_reason_code`、`decision.anti_fp_capped`、`decision.counterfactuals` | 一眼看懂“为什么拦了”或“**为什么没误杀**（老规则打了 85 分，AST 证明是纯文本且 L2=1.8% 救回）” |
| **2. 剥洋葱解码视图** | `decode_lineage[]` + `evasion_codes[]` | 逐层展开 `L0 → L1 urlDecode → L2 urlDecode → AST`，直观展示攻击者故意构造的多层对抗意图 |
| **3. 六层引擎共识矩阵** | `cross_matrix`（`rule` / `ast_conf` / `l1_max` / `l2_prob`） | 展示三引擎是否达成共识（全票一致 = 高置信真攻击；仅老规则命中 = 高概率误报） |
| **4. 得分瀑布图 & 源码红框高亮** | `score_ledger[]`（含负向 `AntiFpSuppression`）+ `evidence[].offset/length/snippet` + `cwe/owasp/mitre` | 在已脱敏的上下文切片上按 `[offset, length)` 精确标红，同时展示每层加减分贡献 |
| **5. 一键闭环操作栏** | `hints[]` + `snapshot_version` + `fingerprint.hash` | 按 `fingerprint.hash` 聚合同类告警；出现 `hint.candidate_fp_exemption` 时亮起“一键生成豁免补丁”按钮（直连 `tools/fp_triage/generate_exemption.py`） |

---

## 4. Schema 演进规范
- `schema_version = 1` 期间只允许新增可选字段和新增码表条目，**禁止修改或删除已有信号码含义**；
- 上层平台遇到未知 `signal_code` 时应优雅降级展示原始短码 + `cwe`/`mitre` 通用标签，不得崩溃。
