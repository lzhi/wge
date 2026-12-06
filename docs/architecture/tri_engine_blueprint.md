# Stone Rhino 三引擎检测体系工程蓝图（规则库 × 语法引擎 × 语义引擎）

> **适用底座**：Envoy 内联代理 + [WGE (PR #150 `72d497c`)](https://github.com/stone-rhino/wge/pull/150) + 旁路镜像控制面  
> **覆盖协议**：Web / REST & GraphQL API / DB (SQL) / AI-MCP (JSON-RPC & SSE)  
> **设计目标**：在保持 **95% 常规流量内联 P99 < 1.5 ms** 的前提下，将综合检出率推至 **已知攻击 98%–99.5% / 变形 0-day 90%–96%**，并将真实生产误报率压至 **FPR ≤ 0.001%–0.01%（万分之 0.1–1）**。

---

## 1. 总体架构：三级检测漏斗与控制面闭环

三引擎不是简单取并集（并集只会导致误报翻倍），而是按照**「正向契约先剪枝 → 规则与轻量 AST 协同判结构 → L1 微语义与 L2 深度语义解灰区 → 镜像旁路自进化」**构建漏斗：

```mermaid
flowchart LR
    REQ["入站流量<br/>Web / API / DB / AI-MCP"] --> NORM["协议解包 + AutoCanonicalize<br/>(t:autoDecode + 5项 Anti-DoS)"]
    NORM --> FC{"Tier 0 正向契约<br/>FieldContract"}

    FC -- "FastAllow (UUID/Int/Enum)" --> PASS["直接放行<br/>(< 0.2 ms, 零误报)"]
    FC -- "BlockViolation (越界/非法类型)" --> BLOCK["高置信阻断"]
    FC -- "InspectNormal / SkipInjectionRules" --> PAR["内联并行判定 (< 1 ms)"]

    subgraph INLINE["WGE C++23 内联热路径 (零堆分配快速路径)"]
        PAR --> R["规则引擎<br/>Tier1 CVE + Tier2 CRS(PL1-2)"]
        PAR --> S["语法引擎 (@syntaxAst)<br/>SQL/HTML-JS/Shell/SSTI/MCP AST"]
        PAR --> L1["L1 微语义 (@semanticScore)<br/>混淆度 + 跨原语 + 会话滑窗"]
        R --> FUSE["协同决策矩阵<br/>TriEngineDecisionMatrix"]
        S --> FUSE
        L1 --> FUSE
    end

    FUSE -- "Score < 20 (~95% 流量)" --> PASS
    FUSE -- "Score >= 70 或 AST逃逸确认" --> BLOCK
    FUSE -- "灰区 Score 20~69 (~1~5% 流量)" --> L2["L2 深度语义 Sidecar<br/>Envoy ext_proc + ONNX INT8<br/>(5~15 ms, 超时降级)"]

    L2 -- "Malicious >= 阈值" --> BLOCK
    L2 -- "Benign" --> PASS

    PASS -. "异步流量镜像" .-> MIRROR["L3 旁路控制面<br/>UEBA 越权画像 + LLM 误报归因"]
    BLOCK -. "告警与证据" .-> MIRROR
    MIRROR -. "百万回放 CI 校验 + RCU 热更新" .-> SNAP["EngineSnapshotManager<br/>无锁原子切换"]
    SNAP -.-> INLINE
```

> [!IMPORTANT]
> **与现有 WGE PR #150 的无缝衔接**：底座能力已全部就绪——[auto_canonicalize.h](../../src/common/auto_canonicalize.h)（递归解码）、[field_contract.h](../../src/common/field_contract.h)（正向契约）、[semantic_scorer.h](../../src/common/semantic_scorer.h)（L1 微语义）、[evaluation_budget.h](../../src/common/evaluation_budget.h)（内循环预算）、[engine_snapshot.h](../../src/engine_snapshot.h)（RCU 热切换）。本蓝图是在此之上完成**规则治理、轻量 AST 语法引擎、灰区 L2 语义路由与评测闭环**的工程落地。

---

## 2. 第一层：规则库治理工程（Rule Base Architecture）

### 2.1 四桶分层规则模型（取代“一锅炖” CRS）

| 分层 | 内容 | 触发策略 | 动作模式 | 性能护栏 |
| :--- | :--- | :--- | :--- | :--- |
| **Tier 0：正向契约** | OpenAPI / GraphQL / MCP Schema 自动编译出的 [FieldContract](../../src/common/field_contract.h) | 按 Route + Method O(1) 路由 | `FastAllow` 跳过正则；`BlockViolation` 直接拦截；`CodeOrPrompt` 切 AI/DLP | 零正则、零堆分配 |
| **Tier 1：精准 CVE / 虚拟补丁** | 高确定性漏洞指纹（带路径/Header/参数名强前置条件） | 依赖 `PhaseRuleGate` + `RegexPrefilter` 在非目标路径 O(1) 跳过 | 直接阻断（FPR < 0.0001%） | 前置字面量命中率 < 0.5% |
| **Tier 2：裁剪通用基线** | OWASP CRS v4.3 精选子集（保留 PL1 全部 + PL2 高价值规则；剔除与 AST 重复的高误报弱正则） | 经 `t:autoDecode` 归一化后执行 | 仅贡献异常分，**不单条直接拦截** | `EvaluationBudget` 兜底 |
| **Tier 3：动态会话/情报规则** | 来自 L3 旁路的临时封禁、JA4 指纹、越权 Session 标记 | 查 `PersistentStorage`（TTL + LRU） | 限流 / 强挑战 / 阻断 | O(1) 分片哈希查询 |

### 2.2 Schema → `FieldContract` 自动编译流水线
把 API 网关与 AI-MCP 的元数据直接转化为 WAF 正向防护，消除 80% 业务误报：
1. **输入源**：OpenAPI 3.x YAML、Protobuf Descriptor、MCP `tools/list` JSON Schema、以及 L3 流量镜像自动推断的影子 Schema（Shadow API Discovery）。
2. **类型映射**：
   - `integer/int64/uint64/uuid/email/date-time/enum/ipv4` → 强类型校验，合法即 `FastAllow`（跳过 SQLi/XSS 正则，性能与误报双赢）。
   - 富文本 / 评论 / Markdown 字段 → 标为 `FieldType::FreeText`（返回 `SkipInjectionRules`，不跑嘈杂 SQLi/CMDi 正则，只跑 HTML5 XSS AST + DLP）。
   - LLM `messages[].content` / 代码编辑字段 → 标为 `FieldType::CodeOrPrompt`（跳过传统 Web 注入规则，定向路由到 Prompt Injection / MCP 守卫 + `RedactionPlan` 脱敏）。
3. **规则生命周期门禁**：每条新增或修改的 SecLang 规则必须附带元数据（`owner`、`cve_or_class`、`min_tpr_cases`、`max_fpr_budget`），并在 **影子模式（Shadow Audit）跑满 24h 镜像流量且 FPR 达标** 后，才允许合入线上并通过 `EngineSnapshotManager` 原子发布。

---

## 3. 第二层：轻量 AST 语法引擎设计（替代/超越 `libinjection`）

### 3.1 为什么必须超越 `libinjection`
`libinjection` 仅做 5-Token 折叠查静态指纹表，在实战中有三个硬伤：
1. **方言与混淆漏报**：MySQL 版本注释 `/*!50000UNION*/`、PostgreSQL `$$` 美元引号、MSSQL 十六进制与无空格注释、括号嵌套表达式极易逃逸 5-Token 窗口。
2. **自然语言/业务文本误报**：英文技术讨论（如 `"select the best option or update your config"`）、BI 合法查询、Markdown 片段高频撞指纹。
3. **协议盲区**：缺少对 **Shell 命令注入、模板注入（SSTI）、DB 全量 SQL 审计、AI-MCP JSON-RPC** 的语法级分析。

### 3.2 WGE 新增模块：`src/common/syntax/` 架构与 C++23 接口

所有分析器遵循 WGE 硬性约束：**无外部依赖、无 GC、零堆分配快速路径（栈上固定 Token 环形缓冲 `std::array<Token, 256>`）、受 `EvaluationBudget` 步数约束、热路径单次调用 < 150 µs**。

```cpp
// src/common/syntax/syntax_analyzer.h (设计接口)
namespace Wge::Common::Syntax {

enum class SyntaxLang : uint8_t {
  Sql = 1,       // Web SQLi + DB 代理全量 SQL
  HtmlJs = 2,    // XSS (HTML5 状态机 + JS 词法)
  ShellCmd = 3,  // POSIX Shell / PowerShell 命令注入
  Template = 4,  // Jinja2 / SpEL / OGNL / Freemarker SSTI
  McpJsonRpc = 5 // AI-MCP JSON-RPC 2.0 结构与工具调用校验
};

enum class ExecutionContext : uint8_t {
  PureData = 0,       // 纯文本/常量数据，未发生语法逃逸
  SuspiciousExpr = 1, // 存在可疑代码原语，但逃逸未完全闭合（送灰区）
  ConfirmedBreakout = 2, // 确认发生上下文逃逸 + 可执行语法节点（高置信）
  BulkDataExfil = 3   // DB/MCP 场景：语法合法但命中高危结构（如无 LIMIT 全表拖库）
};

struct SyntaxVerdict {
  SyntaxLang lang{SyntaxLang::Sql};
  ExecutionContext context{ExecutionContext::PureData};
  uint8_t confidence{0};        // 0..100
  uint16_t dialect_mask{0};     // MySQL / PG / MSSQL / Oracle / HTML5 / Jinja2...
  uint32_t ast_flags{0};        // 结构特征位图（如 kSqlTautology, kSqlUnion, kJsEventSink）
  uint8_t evasion_depth{0};     // 注释剥离/编码展开层级
  uint16_t tokens_consumed{0};  // 用于 EvaluationBudget 记账
};

} // namespace Wge::Common::Syntax
```

### 3.3 四大核心子引擎的工程实现要点

| 子引擎 | 核心算法 | 关键判据（为什么误报低、检出高） | 性能防线 |
| :--- | :--- | :--- | :--- |
| **`SqlSyntaxAnalyzer`** | 方言感知 Lexer（支持 `/**/`, `/*!ver*/`, `-- `, `#`, `$$`）+ 有界递归下降表达式解析器（最大深度 16） | **区分「数据」与「代码逃逸」**：自动在 3 种宿主上下文试解析（无引号数字位、单引号字符串位、双引号位）。只有当输入**先闭合宿主语境，再接有效 SQL 语法子树**（`Tautology` 恒真折叠、`UNION SELECT`、`Stacked ;`、`Subquery`、`SLEEP/BENCHMARK/WAITFOR`）才判 `ConfirmedBreakout`；纯英文含 `select`/`or` 无法构成合法逃逸 AST，直接归 `PureData`。<br>**DB 代理扩展模式**：直接解析完整 SQL AST，识别无 `WHERE/LIMIT` 全表扫描、访问 `information_schema`/`pg_catalog`、`INTO OUTFILE`、提权 DDL。 | SIMD 首字节预筛：无引号/括号/SQL 触发符直接 O(1) 返回 `PureData` |
| **`XssSyntaxAnalyzer`** | 精简 HTML5 Tokenizer 状态机（`Data` → `TagOpen` → `AttrName` → `AttrValue` → `ScriptData`）+ 轻量 JS Lexer | 只有满足以下结构之一才判 `ConfirmedBreakout`：<br>1. 合法可执行标签闭合（`<script>`, `<svg>`, `<math>`, `<iframe>`）；<br>2. 在**标签属性语境**内出现有效 `on[a-z]+=` 事件处理或 `javascript:`/`vbscript:`/`data:text/html` 协议；<br>3. 属性引号逃逸后进入新属性/新标签；<br>4. JS 语境下出现危险 Sink（`eval`/`Function`/`document.cookie`/`fetch`）调用 AST。普通 Markdown/代码讨论中的孤立尖括号不会误报。 | 预筛 `<`、`>`、`"`、`'`、`=`、`:`、`\`，无则直接跳过 |
| **`CmdSstiSyntaxAnalyzer`** | POSIX Shell Tokenizer（处理引号、反斜杠、`$IFS`、`${}` 展开、`$(...)`、反引号、管道/逻辑链 `; \| && \|\|`）+ 模板定界符 AST（`{{}}` / `${}` / `#{}` / `<%= %>`） | Shell：检查命令分隔符后是否紧跟有效命令结构（系统二进制路径、重定向、反弹 Shell 原语、编码执行 `base64 -d \| sh`），排除普通英文分号或 URL `&`。<br>SSTI：解析模板定界符内部是否为**属性反射链**（`__class__`/`__mro__`/`__subclasses__`/`Runtime.getRuntime`）或算术探测表达式（`7*7` 仅进灰区，配合高频试探升级）。 | 无 Shell 元字符或模板定界符时 O(1) 跳过 |
| **`McpJsonRpcSyntaxAnalyzer`** | 严格 JSON-RPC 2.0 校验 + MCP 协议状态校验 | 针对 AI-MCP 流量检查：<br>1. `method` 白名单与参数 Schema 强一致；<br>2. 拦截 `tools/call` 参数中的路径穿越、SSRF 内网目标、跨工具链注入；<br>3. 拦截工具返回结果（`tool_result`）与 `tools/list` 描述中的隐藏指令标记（零宽字符、伪造 `<system>`/`[INST]` 角色标签、Tool Rug-Pull 哈希变更）。 | 复用 WGE 现有 Ragel JSON 零拷贝解析器 |

### 3.4 SecLang++ 原生集成
新增一等算子 `@syntaxAst "<lang>:<min_confidence>"`（示例：`SecRule ARGS "@syntaxAst sql:75" "id:...,phase:2,block"`），与现有 `@semanticScore` 并列，支持规则侧按路径/字段灵活编排。

---

## 4. 第三层：语义引擎与协同决策设计（L1 内联 + L2 灰区 + L3 旁路）

### 4.1 L1 内联微语义层（扩展 `Common::SemanticScorer`）
在现有 [semantic_scorer.h](../../src/common/semantic_scorer.h) 基础上做三项增强（继续保持纯 C++ 无锁 < 0.3 ms）：
1. **扩展威胁域**：从 4 类（`Sqli/Xss/CmdInjection/PathTraversal`）扩展为 8 类，补齐 `Ssti`、`Ssrf`、`PromptInjection`、`McpToolAbuse`。
2. **字段语境加权（Context-Aware Weighting）**：引入 `FieldType` 作为输入参数：
   - 当字段为 `FieldType::FreeText`（评论/文档）时，压低单纯词法命中权重（防误报），提高语法逃逸与混淆层数权重；
   - 当字段为 `FieldType::CodeOrPrompt`（LLM 对话/代码框）时，关闭 SQL/CMDi 词法加分，启用 `PromptInjection`（角色劫持、忽略上文、越狱模板、Base64/零宽隐写）与 `RedactionPlan` 敏感凭证检测。
3. **跨请求会话行为累加（Stateful Micro-Semantics）**：利用 WGE 已有的 `PersistentStorage`（带 TTL + LRU + 滑窗），对同一 `Session / IP / API Key` 累加：
   - 60s 内不同参数的连续试探次数（探测熵）；
   - 连续触发 `4xx/5xx` 报错后的 SQL/路径微调行为（Error-Oracle 盲注）；
   - 同一接口高频遍历递增主键 ID（BOLA/IDOR 早期特征）。

### 4.2 三引擎协同决策矩阵（消除“并集误报”）

定义融合分计算公式（所有分量归一化至 `0..100`）：

$$
S_{\text{final}} = \text{clamp}_{0..100}\Big(
  w_r \cdot S_{\text{rule}}
  + w_s \cdot S_{\text{syntax}}
  + w_m \cdot S_{\text{L1}}
  + B_{\text{session}}
  - P_{\text{benign\_ctx}}
\Big)
$$

其中核心抗误报约束（**硬工程规则**）：
- **强拦截短路**：`FieldContract::BlockViolation` OR `Tier 1 CVE 命中` OR `SyntaxVerdict::ConfirmedBreakout (confidence >= 85)` → **直接 `BLOCK`**。
- **防误报上限钳制（Anti-FP Cap）**：如果仅命中 Tier 2 通用正则，但 `SyntaxVerdict == PureData` 且 `evasion_depth == 0` 且字段为 `FreeText/CodeOrPrompt`，则**强制将 $S_{\text{final}}$ 上限钳制在 `55`（灰区）**，**绝不直接误拦截**，交由 L2 语义模型二次确认。
- **四段路由分流**：

| 融合分区间 | 预估流量占比 | 内联动作 | 延迟预算 |
| :--- | :---: | :--- | :---: |
| **`0–19`（Clean）** | ~94%–97% | `PASS_FAST` 直接放行 | < 0.3–1.0 ms |
| **`20–69`（Gray Zone）** | ~1%–5% | **升级 L2 语义 Sidecar**（Envoy `ext_proc`） | +5–15 ms（含超时降级） |
| **`70–100`（Malicious）** | < 1% | `BLOCK_HIGH_CONFIDENCE` 拦截并落盘证据 | < 1.0 ms |
| **Shadow 规则命中** | 按策略 | `SHADOW_AUDIT` 仅异步上报 L3，不影响业务 | 0 额外阻塞 |

### 4.3 L2 灰区深度语义 Sidecar（Envoy `ext_proc` + ONNX Runtime INT8）

因为只有 **1%–5%** 的灰区流量进入 L2，普通 8 核 CPU 节点跑量化 ONNX 模型就能轻松撑住万级全局 QPS，无需为全量流量配 GPU。

- **双专精小模型（按流量类型分流）**：
  1. `WebObfuscation-DeBERTa-v3-small (INT8)`：输入不是原始大包，而是 **WGE 提纯后的特征包**（归一化载荷 + `SyntaxVerdict` Token 摘要 + 字段名 + 命中信号位图），长度截断在 256 tokens，CPU P99 **6–12 ms**。
  2. `PromptGuard-MCP (INT8)`：专攻 `CodeOrPrompt` 与 MCP 灰区流量，检测直接/间接 Prompt Injection、越狱、敏感工具参数劫持与数据外泄指令。
- **WGE → Envoy `ext_proc` 精简 Protobuf 契约**（避免 Sidecar 重复解析 HTTP）：

```protobuf
message GrayZoneInspectRequest {
  string request_id = 1;
  string route_id = 2;
  string protocol = 3;                 // "http" | "graphql" | "sql" | "mcp"
  uint32 l1_fused_score = 4;           // 20..69
  uint32 field_type = 5;               // Wge::Common::FieldType
  repeated ExtractedCandidate candidates = 6; // 仅传触发灰区的字段（已 AutoCanonicalize）
  SessionRiskContext session_ctx = 7;  // 来自 PersistentStorage 的滑窗统计
}

message ExtractedCandidate {
  string field_name = 1;
  string canonical_value = 2;          // 最大截断 1024B
  uint32 evasion_layers = 3;
  uint32 syntax_context = 4;           // SyntaxVerdict::ExecutionContext
  uint32 syntax_flags = 5;
  uint32 semantic_signals_mask = 6;
}

message GrayZoneInspectResponse {
  enum Action { ALLOW = 0; BLOCK = 1; CHALLENGE = 2; REDACT = 3; }
  Action action = 1;
  float malicious_prob = 2;            // 0.0..1.0
  string threat_label = 3;             // e.g. "sqli_obfuscated", "mcp_indirect_injection"
  string explanation = 4;
}
```

- **高可用与熔断（Stability First）**：
  - `ext_proc` 调用硬超时 **15 ms**，并发队列满或 Sidecar 健康检查失败时自动熔断：
    - 默认业务模式 **Fail-Open-to-L1**（按 L1 分数决定放行/仅高分拦截，并打标异步镜像复核），保证业务零雪崩；
    - 金融/核心 AI-MCP 写操作可按路由配置 **Fail-Closed**。

### 4.4 L3 旁路自进化闭环（UEBA + LLM 误报归因）
1. **API/DB 行为画像（UEBA）**：消费镜像流量，为每个 API/DB 角色建立基线（正常返回行数、字段熵、接口调用链状态机），捕获语法和规则都看不见的 **BOLA/IDOR 越权、慢速爬虫、DB 异常大查询**，反向写入 Tier 3 动态规则。
2. **LLM 离线裁判与自动降误报**：
   - 每天自动聚合 Top 100 灰区/拦截告警集群，由离线 LLM 结合完整请求+响应状态码判断是否误报；
   - 确认误报后自动生成 `SecRuleUpdateTargetById` 例外或 `FieldContract` 更新补丁 → 自动跑 CI 回归（确保不降低攻击集 TPR）→ 人工一键审批 → `EngineSnapshotManager` RCU 灰度热发布。

---

## 5. 检出率（TPR）与误报率（FPR）评测体系与验收红线

### 5.1 分场景目标水位矩阵

| 攻击/业务类型 | 仅规则库 (CRS PL1) | 规则 + 轻量 AST 语法引擎 | 三引擎融合 (含 L1/L2 语义) | 生产上线硬红线 |
| :--- | :---: | :---: | :---: | :--- |
| **标准 Web 注入**（SQLi / XSS / LFI / CMDi） | TPR 78–85%<br>FPR 0.2% | TPR 95–97%<br>FPR 0.02% | **TPR ≥ 99.0%**<br>**FPR ≤ 0.005%** | TPR ≥ 98%, FPR ≤ 0.01% |
| **高混淆 / 变形 / 走私攻击**（多层编码、方言注释、Multipart/JSON 走私） | TPR 35–50% | TPR 82–90% | **TPR ≥ 93–96%** | 变异逃逸率 < 8% |
| **SSTI / SSRF / XXE** | TPR 60–75% | TPR 88–94% | **TPR ≥ 95%** | TPR ≥ 92% |
| **AI-MCP（Prompt Injection / 工具投毒）** | TPR < 30% | TPR 65–75%（结构层） | **TPR ≥ 92–96%**<br>**FPR ≤ 0.1%** | 误杀正常对话 < 0.1% |
| **业务逻辑越权 / DB 拖库（BOLA / 全表扫描）** | 不支持 | DB AST 支持 85%+ | **UEBA + AST ≥ 90%** | 需结合业务基线期（7 天） |
| **真实生产复杂正常流量**（含富文本/BI SQL/代码/中文搜索） | FPR 0.1%–0.5% | FPR 0.01%–0.05% | **FPR ≤ 0.001%–0.01%** | **一票否决红线：百万回放 FPR < 0.01%** |

### 5.2 四合一黄金评测套件（纳入 CI 强门禁）
每次规则库、AST 引擎或 L2 模型发版前，自动化跑完以下 4 个套件：
1. **公开基准集**：GoTestWAF + WAFFLED（解析差异绕过）+ OWASP CRS Regression + PINT/Lakera（Prompt Injection）。
2. **自动化红队变异器（Mutation Fuzzer）**：基于 WGE 现有的 10 万次结构化 Fuzz 框架（[08_anti_dos_and_fuzz_test.cc](../../test/integration/08_anti_dos_and_fuzz_test.cc)），对每类种子自动施加双编码、Unicode 宽字节、注释切分、大小写交替、空白替换等变异，输出 **Mutation Survival Rate**。
3. **100 万+ 真实生产镜像回放集（核心！）**：按比例覆盖普通 API、富文本/Markdown、BI 查询语句、代码仓库提交、AI 对话、长 JSON，统计分字段/分规则的精准 **FPR** 与 **P50/P95/P99 延迟回归**。
4. **ASan/UBSan/TSan + Anti-DoS 压力门禁**：复用 PR #150 的 4-job Linux CI，确保任何 AST 解析器改动零内存漏洞、零数据竞争、最坏输入下 CPU 受 `EvaluationBudget` 严格封顶。

### 5.3 线上可观测指标（扩展 `EngineMetrics`）
在 [engine_metrics.h](../../src/common/engine_metrics.h) 64B 对齐无锁计数器中新增：
- `contract_fast_allow_total` / `contract_violation_total`
- `syntax_ast_eval_total` / `syntax_ast_breakout_total` / `syntax_ast_budget_exhausted_total`
- `gray_zone_escalated_total` / `l2_timeout_fallback_total` / `l2_block_total` / `l2_allow_total`
- 按规则 ID 与引擎来源打标的延迟直方图（实时监控灰区比例是否漂移超过 5% 告警线）。

---

## 6. 分阶段落地排期（4 个 Sprint，可直接排期执行）

| 阶段 | 周期 | 核心交付物 | 验收里程碑 |
| :--- | :---: | :--- | :--- |
| **Sprint 1：语法引擎核心（WGE C++23）** | 2 周 | 1. 实现 `src/common/syntax/` 下的 `SqlSyntaxAnalyzer` + `XssSyntaxAnalyzer` + `@syntaxAst` 算子；<br>2. 接入 `EvaluationBudget` 与 10 万次 AST Fuzz（ASan/UBSan/TSan 全绿）。 | 在 500+ 变形 SQLi/XSS 与 500+ 富文本/BI-SQL 对抗集上：**TPR ≥ 96%，FPR ≤ 0.05%**，内联延迟增量 < 120 µs |
| **Sprint 2：规则分层 + 协同决策 + 扩展语境** | 2 周 | 1. 实现 `CmdSstiSyntaxAnalyzer` + `McpJsonRpcSyntaxAnalyzer`；<br>2. 扩展 `SemanticScorer`（补 SSTI/SSRF/PromptInjection/MCP + `FieldType` 感知）；<br>3. 实现 `TriEngineDecisionMatrix` 与 Anti-FP 上限钳制；<br>4. 编写 OpenAPI / MCP Schema → `FieldContract` 自动编译脚本。 | 四层漏斗内联闭环打通，灰区流量占比稳定在 **1%–5%**，CRS 误报下降 **80%+** |
| **Sprint 3：L2 灰区 ONNX Sidecar 联调** | 2 周 | 1. 搭建 Envoy `ext_proc` L2 推理服务（ONNX Runtime INT8：Web 混淆 + PromptGuard）；<br>2. 落地 Protobuf 精简特征透传 + 15ms 熔断降级；<br>3. 接通 `EngineMetrics` Prometheus 看板。 | 全链路压测（4 vCPU）整体 QPS 波动 < 8%，L2 灰区 P99 < 15 ms，Prompt Injection TPR ≥ 92% |
| **Sprint 4：L3 镜像回放与自进化闭环** | 2 周 | 1. 建设 100 万级真实镜像离线回放评测平台 + GoTestWAF/WAFFLED/PINT 自动化榜单；<br>2. 上线离线 LLM 误报归因 → 自动生成例外/契约 PR → CI 验证 → `EngineSnapshotManager` 灰度发布。 | 百万生产回放 **FPR < 0.01%**，误报修复周期从「天级人工调规则」降至「小时级自动闭环」 |
