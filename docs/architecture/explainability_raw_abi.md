# WGE 安全可解释性原始能力接口设计（Explainability Raw ABI v1）

> **定位**：WGE（C++23 内联数据面）只负责在微秒级热路径上产出**机器可读、精确到字节、版本可溯源、已脱敏的原始证据账本（`ExplainRecord`）**；人类可读文案、攻击高亮可视化、多语言解释、LLM 研判报告、工单/策略调优全部交给独立的上层平台完成。

---

## 1. 架构分层评估与两条必须守住的工程红线

### 1.1 客观评估：方向完全正确
把**可解释性**提升到与**性能、稳定性、准确性**并列的第四大指标，并坚持 **「WGE 只吐原始能力接口，可视化/解释层独立拆出」**，在架构上是**唯一可持续的生产级解耦方案**：
- WGE 运行在 Envoy Worker 线程内联热路径（18k+ QPS / P50 ~170 µs），绝不能承担 i18n 文案渲染、HTML/图表生成、威胁情报查表、LLM 叙事或数据库写入；
- 上层可解释性平台迭代频率远高于 C++ 数据面，靠强 Schema 版本（`schema_version`）解耦后，UI/AI 改版零需重编 WGE。

### 1.2 两条必须立刻补齐的工程纠偏（否则上层平台“巧妇难为无米之炊”）

> [!WARNING]
> **红线 1：热路径必须「惰性物化（Lazy Materialization）」，95% 正常流量 0 开销**  
> 绝不能对每次请求都构建 `ExplainRecord`！必须通过 `ExplainLevel` 开关控制：默认 `OnGrayOrBlock` 模式下，95% 的 `PassFast` 流量**零堆分配、零字符串拷贝、仅一次分支预测**，彻底守住 18k+ QPS 性能红线。

> [!WARNING]
> **红线 2：解码谱系（Decode Lineage）与决策反事实（Counterfactuals）必须在 WGE 内捕获，不能甩给下游反推**  
> 如果 WGE 只吐 `{rule_id: 942100, blocked: true, score: 85}`，下游可视化平台**绝对无法**向安全负责人解释清楚下面三件事：
> 1. **为什么说这是绕过？**（经过了几层 `AutoCanonicalize` 解码？每层剥出了什么？精确高亮字节坐标 `[offset, length)` 在哪？）
> 2. **为什么拦了 / 为什么没拦（反事实）？**（例如：Tier 2 规则打了 85 分，但 AST 判 `PureData` 且字段是 `FreeText`，**触发了 Anti-FP 钳制 `85 → 55` 转送 L2 最终放行**——安全负责人最需要看到这条决策链！）
> 3. **证据本身会不会泄密？**（攻击载荷旁边常夹带客户 JWT / 密码 / 信用卡号，必须在离开 WGE 前走 [RedactionPlan](../../src/common/redaction.h) 脱敏，并做单条 4 KB 防日志放大截断！）

---

## 2. 严格职责边界：WGE vs 独立可解释性平台

```mermaid
flowchart LR
    subgraph DP["WGE C++23 数据面 (只产原始结构化证据)"]
        direction TB
        E1["1. ExplainLevel 惰性门控<br/>(PassFast 零分配)"]
        E2["2. Decode Lineage 剥洋葱谱系<br/>(每层解码变换与截断摘要)"]
        E3["3. Score Ledger 三引擎记账本<br/>(Tier0/Rule/AST/L1/Session/L2 加减分)"]
        E4["4. EvidenceAtom 原子证据<br/>(字节坐标 + 信号码 + CWE/ATT&CK 枚举)"]
        E5["5. RedactionPlan 脱敏 + 4KB 封顶<br/>(防敏感数据泄露与日志 DoS)"]
        E1 --> E2 --> E3 --> E4 --> E5
    end

    E5 -- "IExplainSink 异步无阻塞发射<br/>(Protobuf / JSON v1)" --> BUS["Envoy 异步通道<br/>(RingBuffer → Kafka / OTel)"]

    subgraph CP["独立可视化 & 可解释性平台 (控制面)"]
        direction TB
        V1["攻击剥洋葱高亮渲染<br/>(按 offset/length 标红)"]
        V2["决策瀑布图 / 误报归因<br/>(为什么拦 / 为什么放)"]
        V3["多语言业务文案 & CISO 摘要<br/>(LLM 翻译成决策建议)"]
        V4["一键下发例外 / FieldContract<br/>(回写 WGE RCU 热更新)"]
    end

    BUS --> CP
```

| 能力项 | 归属 WGE（数据面） | 归属上层平台（独立项目） |
| :--- | :---: | :---: |
| 规则 ID / 版本 / 引擎快照版本号（`snapshot_version`） | ✅ 原始输出 | 展示与版本 Diff |
| 多层解码过程（`raw → L1 → L2 → canonical`） | ✅ 精确记录 | 渲染「剥洋葱」动画/对比视图 |
| 命中证据的字节坐标 `[offset, length)` + 脱敏切片 | ✅ 精确输出 | 原文红框高亮标注 |
| 三引擎分项得分、权重、短路原因、Anti-FP 钳制记录 | ✅ 原始账本 | 渲染决策瀑布图 / 为什么没误杀 |
| 标准威胁分类枚举（`CWE` / `MITRE ATT&CK` / `OWASP` ID） | ✅ 仅输出稳定整数/短码 | 映射中英文说明、修复建议、合规报告 |
| 自然语言解释、中文翻译、攻击链聚合、AI 研判总结 | ❌ **严禁放进 WGE** | ✅ 上层平台 + LLM 完成 |
| 告警存储、检索、工单、一键误报加白 | ❌ **严禁放进 WGE** | ✅ 上层平台完成 |

---

## 3. WGE 原始能力接口设计（C++23 ABI：`src/common/explainability.h`）

### 3.1 零热路径开销开关与资源护栏

```cpp
namespace Wge::Common {

enum class ExplainLevel : uint8_t {
  Off = 0,           // 完全关闭（0 开销）
  OnBlockOnly = 1,   // 仅在 BlockHighConfidence / L2 Block / ContractViolation 时物化
  OnGrayOrBlock = 2, // 生产推荐：Block + GrayZone + ShadowAudit 时物化（95% PassFast 零分配）
  FullTrace = 3,     // 仅用于单请求调试（如 X-Wge-Explain-Trace）或 CI 回归评测
};

struct ExplainConfig {
  ExplainLevel level{ExplainLevel::OnGrayOrBlock};
  size_t max_snippet_bytes{192};       // 单条证据上下文窗口上限
  size_t max_lineage_steps{4};         // 最多记录 4 层解码步骤
  size_t max_evidence_atoms{16};       // 单请求最多 16 条原子证据（防 Log Amplification DoS）
  size_t max_serialized_bytes{4096};   // 最终序列化硬上限 4 KB
  bool redact_sensitive_spans{true};   // 离开 WGE 前强制执行 RedactionPlan 脱敏
};

} // namespace Wge::Common
```

### 3.2 五大核心原始数据结构（强类型、无 UI 文案）

```cpp
namespace Wge::Common {

// 1. 稳定威胁分类短码（纯结构化枚举，文案由上层平台按码映射）
struct ThreatTaxonomy {
  uint16_t cwe_id{0};              // e.g. 89(SQLi), 79(XSS), 78(CMDi), 918(SSRF), 1336(SSTI), 22(LFI)
  std::string_view owasp_code;     // e.g. "A03:2021", "API1:2023", "LLM01:2025", "MCP03"
  std::string_view mitre_tid;      // e.g. "T1190", "T1059", "T1552.005"
};

// 2. 解码剥洋葱谱系（记录 AutoCanonicalize / 注释展开的每一步）
struct DecodeLineageStep {
  uint8_t layer{0};                // 1, 2, 3...
  std::string_view transform_name; // "urlDecode" | "htmlEntity" | "backslashUnescape" | "mysqlVersionedComment"
  uint32_t input_len{0};
  uint32_t output_len{0};
  uint32_t flags{0};               // CanonicalizeFlag / SqlAstFlag 位图
  std::string preview_redacted;    // 脱敏并截断后的该层摘要（<= max_snippet_bytes）
};

// 3. 三引擎分项记账本（完整还原“为什么算出这个分数”与反事实原因）
enum class LedgerSource : uint8_t {
  Tier0Contract = 0,
  Tier1Cve = 1,
  Tier2Rule = 2,
  Tier2SyntaxAst = 3,
  Tier3L1Semantic = 4,
  Tier3SessionBehavior = 5,
  AntiFpSuppression = 6,           // 负向/钳制记账：显式说明为什么没误拦！
  Tier4L2Model = 7,
};

struct ScoreContribution {
  LedgerSource source{LedgerSource::Tier2Rule};
  int16_t raw_score{0};            // 本层原始分（0..100）
  int16_t weighted_delta{0};       // 对最终融合分的净贡献（可为负，如 Anti-FP 钳制 -30）
  uint16_t weight_pct{0};          // 权重（如 35 / 45 / 20）
  std::string_view detail_code;    // 稳定机器码，如 "anti_fp_cap_freetext_pure_data", "syntax_breakout_shortcircuit"
};

// 4. 原子证据颗粒（供上层 UI 精确红框标红、聚合误报、生成豁免）
struct EvidenceAtom {
  LedgerSource source{LedgerSource::Tier2SyntaxAst};
  uint64_t rule_id{0};             // SecRule ID（非规则来源时为 0）
  std::string_view signal_code;    // 稳定机器码，如 "sql.ast.versioned_comment", "ssrf.ip.decimal_imds"
  uint32_t signal_flag_bit{0};     // 原始 bitmask 位
  uint32_t canonical_offset{0};    // 命中起点（在 canonical 视图中的精确字节偏移）
  uint32_t canonical_length{0};    // 命中长度（字节）
  std::string snippet_redacted;    // 前后各带 24B 上下文且已脱敏的片段
  ThreatTaxonomy taxonomy{};
};

// 5. 单次请求的完整原始可解释性账本（WGE 唯一对外契约）
struct ExplainRecord {
  uint8_t schema_version{1};
  uint64_t engine_snapshot_version{0}; // 来自 EngineSnapshotManager，确保策略版本可审计
  std::string request_id;
  std::string route_id;
  std::string protocol;                // "http" | "graphql" | "sql" | "mcp"
  std::string field_name;
  FieldType field_type{FieldType::Any};

  // 裁决结果与反事实标记
  L2Action final_action{L2Action::Allow};
  TriEngineRoute tri_route{TriEngineRoute::PassFast};
  uint8_t l1_fused_score{0};
  float l2_malicious_prob{0.0f};
  bool short_circuited{false};
  bool anti_fp_capped{false};          // TRUE = 规则曾想拦，但被三引擎反误报机制救回！
  bool l2_escalated{false};
  bool l2_fallback_used{false};
  bool budget_exhausted{false};
  bool redacted{false};                // TRUE = 至少有一处敏感信息已被 RedactionPlan 脱敏
  uint32_t reason_flags{kReasonNone};  // DecisionReasonFlag 完整位图
  std::string_view primary_reason_code;// 一眼看懂的主因短码，如 "block.syntax_ast_breakout"

  // 四张核心证据表
  std::vector<DecodeLineageStep> decode_lineage;
  std::vector<ScoreContribution> score_ledger;
  std::vector<EvidenceAtom> evidence;
  SessionRiskContext session_snapshot{};

  uint32_t total_eval_us{0};
};

// 6. 零阻塞异步输出 Sink（由 Envoy 宿主实现：写入无锁环形队列 → Kafka/OTel）
class IExplainSink {
public:
  virtual ~IExplainSink() = default;
  virtual void emit(const ExplainRecord& record) noexcept = 0;
};

} // namespace Wge::Common
```

---

## 4. 传输契约：两条真实案例的原始输出 JSON（上层平台直接消费）

### 案例 A：双编码 + MySQL 条件注释绕过攻击（直接高置信拦截）
WGE 吐出以下纯结构化原始 JSON（< 1.2 KB），上层平台可直接渲染出「3 层剥洋葱过程 + 红框高亮 + CWE-89/T1190 标签 + 策略版本」：

```json
{
  "schema_version": 1,
  "snapshot_version": 42,
  "request_id": "req-9f2a1c",
  "route_id": "GET /api/v1/search",
  "protocol": "http",
  "field": {"name": "q", "type": "Any"},
  "decision": {
    "final_action": "BLOCK",
    "tri_route": "BlockHighConfidence",
    "l1_fused_score": 98,
    "short_circuited": true,
    "anti_fp_capped": false,
    "primary_reason_code": "block.syntax_ast_breakout",
    "reason_flags": "0x10"
  },
  "decode_lineage": [
    {"layer": 1, "transform": "urlDecode", "in_len": 46, "out_len": 38, "preview": "1%27/*!50000UNION*/SELECT 1,2--"},
    {"layer": 2, "transform": "urlDecode", "in_len": 38, "out_len": 36, "preview": "1'/*!50000UNION*/SELECT 1,2--"},
    {"layer": 3, "transform": "mysqlVersionedComment", "in_len": 36, "out_len": 25, "preview": "1' UNION SELECT 1,2--"}
  ],
  "score_ledger": [
    {"source": "Tier2SyntaxAst", "raw": 98, "delta": 98, "code": "sql.breakout.shortcircuit"}
  ],
  "evidence": [
    {
      "source": "Tier2SyntaxAst",
      "signal_code": "sql.ast.versioned_comment",
      "offset": 2,
      "length": 17,
      "snippet": "1'/*!50000UNION*/SELECT 1,2--",
      "taxonomy": {"cwe": 89, "owasp": "A03:2021", "mitre": "T1190"}
    },
    {
      "source": "Tier2SyntaxAst",
      "signal_code": "sql.ast.union_select",
      "offset": 10,
      "length": 15,
      "snippet": "UNION*/SELECT 1,2--",
      "taxonomy": {"cwe": 89, "owasp": "A03:2021", "mitre": "T1190"}
    }
  ],
  "redacted": false,
  "eval_us": 182
}
```

### 案例 B：高误报场景被 Anti-FP 机制救回（安全负责人做误报调优的黄金证据！）
当某条老 CRS 规则在 `FreeText` 评论字段上打了 `85` 分，但三引擎最终**没有误杀正常用户**时，WGE 的反事实账本完整记录了全过程：

```json
{
  "schema_version": 1,
  "snapshot_version": 42,
  "request_id": "req-7b4d0e",
  "route_id": "POST /api/v1/comments",
  "protocol": "http",
  "field": {"name": "body", "type": "FreeText"},
  "decision": {
    "final_action": "ALLOW",
    "tri_route": "GrayZoneEscalateL2",
    "l1_fused_score": 55,
    "l2_malicious_prob": 0.0189,
    "anti_fp_capped": true,
    "l2_escalated": true,
    "primary_reason_code": "allow.l2_verified_after_anti_fp_cap"
  },
  "score_ledger": [
    {"source": "Tier2Rule", "raw": 85, "weight_pct": 35, "delta": 29, "code": "crs.rule_942100"},
    {"source": "Tier2SyntaxAst", "raw": 0, "weight_pct": 45, "delta": 0, "code": "syntax.pure_data"},
    {"source": "AntiFpSuppression", "raw": 85, "delta": -30, "code": "anti_fp_cap_freetext_pure_data"},
    {"source": "Tier4L2Model", "raw": 2, "delta": -53, "code": "l2.web_obfuscation.benign"}
  ],
  "evidence": [
    {
      "source": "Tier2Rule",
      "rule_id": 942100,
      "signal_code": "rule.anomaly.hit",
      "snippet": "Please select the best option or update your settings..."
    }
  ],
  "redacted": false,
  "eval_us": 4120
}
```

> [!TIP]
> **为什么安全负责人会爱死案例 B 这张原始账本？**  
> 上层可视化平台拿到这条记录，不用猜、不用人工翻日志，就能直接弹出：
> - 「**已自动避免 1 次误报**（规则 `942100` 在评论字段 `body` 触发，AST 证实为纯自然语言，L2 恶意概率 `1.89%`）」
> - 「过去 24h 该规则在该字段已触发 127 次同类误报，**点击一键生成 `ctl:ruleRemoveTargetById=942100;ARGS:body` 豁免补丁**」—— 直接无缝对接我们刚写完的 [generate_exemption.py](../../tools/fp_triage/generate_exemption.py)！

---

## 5. WGE 侧落地模块清单（极轻量，预计 < 600 行 C++23）

如果这套原始接口契约符合你的预期，我们在 WGE 本地分支 `feat/tri-engine-syntax-ast` 上只需要新增 3 个文件即可完全跑通：

1. **`src/common/explainability.h`**（纯头文件、零外部依赖）：
   - 实现 `ExplainLevel`、`ExplainConfig`、`ExplainRecord`、`IExplainSink`、`ExplainBuilder`（惰性构建器，直接从 `FinalInlineVerdict` + `AutoCanonicalize` + `RedactionPlan` 组装完整账本）以及零依赖确定性 JSON 序列化器 `ExplainSerializer::toJson()`（带 4 KB 硬截断和 JSON 转义）；
   - 内置 `signalCodeForFlag()` & `taxonomyForCategory()` 映射表（覆盖 SQLi / DB-SQL / XSS / CMDi / SSTI / SSRF / LFI / PromptInjection / MCP 全部信号码与 CWE/OWASP/MITRE ID）。
2. **`proto/wge_explain_v1.proto`**：
   - 与 `ExplainRecord` 字段 1:1 对应的 Protobuf v3 契约，直接交给你们另起的可视化/可解释性项目做 `protoc` 生成（Go/Java/Python/TS 通用）。
3. **接入 `L2GrayZoneDispatcher` + 单测验证**：
   - 在 `L2GrayZoneDispatcher::adjudicate()` 中支持可选传入 `ExplainConfig` + `IExplainSink*`（默认 `ExplainLevel::Off` / `nullptr`，保证既有热路径 **0 字节开销**）；
   - 补齐单元测试验证：95% `PassFast` 零发射、攻击案例完整 3 层解码谱系 + CWE/MITRE + 字节坐标、Anti-FP 反事实账本、敏感 Token（JWT/密钥）走 `RedactionPlan` 自动脱敏不外泄、4 KB 防日志放大截断。
