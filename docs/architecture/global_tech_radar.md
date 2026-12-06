# 石犀 WGE + Envoy 下一代全协议安全架构：全球前沿技术栈调研与整合蓝图（2025–2026）

> [!NOTE]
> 本文面向石犀核心业务场景——**Envoy 在线代理 + 流量镜像，覆盖 Web 应用 / API / DB / AI（LLM & MCP）四大域，兼顾“深度分析”与“在线处置”**——放眼全球 2025–2026 年最前沿的开源与工业界技术栈，梳理可直接借用、封装、整合的组件与架构蓝图，避免重复造轮子，同时守住 `wge`「C++23 进程内微秒级内核」的核心壁垒。

---

## 一、全球技术演进的 5 大共识（2025–2026）

从 Cloudflare、Envoy 社区、Meta、Solo.io、VectorCamp、open-appsec 与长亭雷池的演进路径来看，全球应用层与 AI 安全数据面已经形成 5 个明确共识：

1. **Envoy 扩展范式正在从 Proxy-Wasm 转向 Dynamic Modules（C++/Rust C-ABI）+ `ext_proc` 分层协同**：进程内零拷贝走 Dynamic Modules（微秒级），重型 AI/语义/外部状态走异步 `ext_proc`（毫秒级），各司其职。
2. **传统黑名单正则已触顶，“正向契约（Schema/AST）+ 多模流式预筛 + 微秒级特征评分”成为新标配**：Cloudflare WAF Attack Score 用特征提取 + 轻量模型做到 `<300µs` 边缘推理；open-appsec 用「全局预训练 + 本地流量镜像自学习」把误报压低一个量级。
3. **ARM64 + 流式引擎全面取代 x86 整包引擎**：Intel Hyperscan 许可证变更后，社区与商业产品全面转向 **Vectorscan**（BSD 协议、原生 x86 AVX + ARM64 NEON/SVE2、支持流式 `HS_MODE_STREAM`）。
4. **DB 安全代理必须走“真 SQL AST”而非正则**：`libpg_query`（PostgreSQL 官方 C 解析器）与 `sqlparser-rs`（多方言 Rust AST）已成为动态脱敏（DDM）与高危 SQL 治理的事实标准。
5. **AI / MCP 代理成为新一代“Layer 8 数据面”**：Envoy AI Gateway（现演进至 Agent Router）与 Linux Foundation `agentgateway` 已经原生支持 **MCP JSON-RPC 治理、SSE 流式 Chunk 实时解析、Token 限流**，并与轻量本地模型（**Llama Prompt Guard 2**、**Qwen3Guard**、**GLiNER ONNX PII**）组成快慢双通道防线。

---

## 二、整合后的全协议总体架构蓝图

```mermaid
flowchart TD
    Traffic["全协议入站流量 (Web / API / DB / AI-MCP)"] --> Envoy["Envoy 数据面 (Worker-per-Core)"]

    subgraph FastPath["L0-L2 在线快环：Envoy 进程内 (Dynamic Module / C++23 WGE, 微秒级)"]
        direction TB
        Proto["协议适配与极速解析<br/>HTTP: ada-url + simdjson On-Demand + Lexbor<br/>DB: envoy postgres/mysql_proxy + libpg_query / sqlparser-rs<br/>AI/MCP: envoy.filters.http.mcp + SSE Chunk Splitter"]
        L0["L0 正向契约与鉴权短路<br/>PTREE Schema 画像 + cel-cpp / AWS Cedar"]
        L1["L1 一次递归解码 + 全局多模流式门控<br/>Vectorscan (x86+ARM64, Block/Stream) -> Candidate Rule Bitset"]
        L2["L2 规则执行 + 惰性语法/语义特征 + 微秒级打分<br/>SecLang++ + Tree-sitter C AST (按需) + Treelite GBDT (10-50us)"]
        DLP1["L2 确定性 DLP 扫描<br/>Vectorscan + 校验和/熵值 -> 精确字节偏移 Spans"]
        Decide["联合决策与处置原语<br/>allow / deny / redact(spans) / rewrite_sql / challenge / throttle / inspect_async"]

        Proto --> L0 --> L1 --> L2 --> Decide
        L1 --> DLP1 --> Decide
    end

    subgraph SlowPath["L3-L4 异步慢通道：Envoy ext_proc Sidecar (非阻塞, 10-80ms)"]
        direction TB
        PG["Prompt 注入/越狱快筛<br/>Llama Prompt Guard 2 (22M/86M ONNX INT8)"]
        Mod["中英多语内容合规<br/>Qwen3Guard (Apache-2.0) / ShieldGemma"]
        NER["上下文 PII / 实体识别<br/>GLiNER / GLiNER2 (ONNX INT8, Zero-shot)"]
    end

    subgraph MirrorLoop["镜像自学习慢环：Envoy request_mirror_policy (零在线延迟)"]
        direction TB
        Collector["高速镜像采集 (simdjson)"]
        Learn["API OpenAPI 自动推导 (Akto 思路)<br/>DB 合法 SQL 模板基线 + 误报自动聚类<br/>全量离线深度语义/LLM 复检"]
        Push["编译为 PropertyStore JSON / 增量规则<br/>RCU 原子热更新回灌在线 WGE"]

        Collector --> Learn --> Push
    end

    Envoy --> Proto
    Decide -->|"inspect_async (仅灰区流量)"| SlowPath
    SlowPath -->|"风险分 / 脱敏 Span 回流"| Envoy
    Decide -->|"直接处置 / 原地脱敏 / SQL改写"| Envoy
    Envoy -.->|"异步流量镜像"| Collector
    Push -.->|"热更新配置与基线"| L0
```

---

## 三、全球前沿可借用技术栈全景雷达

### 1. 数据面接入与流式匹配底座（直接升级 `wge` 核心）

| 技术 / 项目 | 协议 | 语言 | 核心能力与性能特征 | 与石犀 / WGE 的整合方式 |
| --- | --- | --- | --- | --- |
| **[Envoy Dynamic Modules](https://www.envoyproxy.io/)** | Apache-2.0 | C ABI / C++ / Rust | Envoy 2025–2026 主推的新一代进程内扩展机制，**零拷贝访问 Header/Body，性能逼近原生 C++ Filter**，同时避免深度魔改 Envoy 源码导致升级困难 | 将 `wge` 封装为 Envoy Dynamic Module（`.so`），保留进程内微秒级优势并解耦 Envoy 版本升级周期 |
| **[Vectorscan](https://github.com/VectorCamp/vectorscan)** | BSD-3 | C/C++ | Intel Hyperscan 官方开源继任者，**原生支持 x86_64 (AVX2/AVX-512) + ARM64 (NEON/SVE2)**，支持流式 `HS_MODE_STREAM` | **直接替换 `wge` 里的 Hyperscan**（API 高度兼容）：一步解决 ARM64 国产化/Graviton 兼容 + 实现「全局规则级多模门控」与「SSE/大包流式扫描」 |
| **[simdjson (On-Demand)](https://github.com/simdjson/simdjson)** | Apache-2.0 | C++ | 全球最快 JSON 解析器（2–6 GB/s），On-Demand 模式**零 DOM 分配、按需提取字段** | 替换/增强 `wge` 现有 Ragel JSON 解析器，专门抗住 API 大 JSON 与 AI 多轮超长 `messages[]` 载荷，并用于镜像流量高速 Schema 提取 |
| **[ada-url](https://github.com/ada-url/ada)** | Apache-2.0 / MIT | C++20 | WHATWG 标准 SIMD URL 解析器（Node.js / ClickHouse 默认内核），单次解析纳秒级 | 替换/加固 URI 规范化解析，原生防御反斜杠、双重编码、主机名混淆等 SSRF 与路径穿越绕过 |
| **[Lexbor](https://github.com/lexbor/lexbor)** | Apache-2.0 | 纯 C | 零外部依赖的高速流式 HTML5/CSS 解析器 | 按需用于畸形 HTML 载荷的 DOM 上下文还原，大幅降低富文本/HTML 场景下的 XSS 误报与漏报 |

> [!TIP]
> **为什么选 Dynamic Modules + `ext_proc` 组合，而不是 Proxy-Wasm？**
> `wge` 已经用 C++23 写完且依赖 SIMD（Vectorscan / simdjson），编译进 Wasm 会丢失大量 SIMD 红利并引入 Host-Guest 拷贝税。用 **Dynamic Modules 跑 L0–L2 极速内联** + **`ext_proc` 跑 L3–L4 异步 AI/深度语义**，是 2026 年 Envoy 生态里性能与故障隔离的最优平衡点。

---

### 2. 语法 / 语义引擎与微秒级 ML 评分（超越传统「规则+libinjection」）

| 技术 / 项目 | 协议 | 语言 | 核心能力与性能特征 | 与石犀 / WGE 的整合方式 |
| --- | --- | --- | --- | --- |
| **[Tree-sitter (C11 API)](https://tree-sitter.github.io/)** | MIT | 纯 C11 | 增量式、**高容错（能解析残缺/混淆代码片段）**的通用 CST/AST 引擎，内置预编译结构查询 `ts_query_new`；社区已有成熟 SQL/JS/HTML/Bash/PHP/JSON 文法 | **惰性触发（仅当 L1 预筛命中可疑锚点时激活）**：在 `wge` 中封装为语义算子，替代或补强老旧的 `libinjection`，用结构化语法查询抓混淆后的 XSS/RCE/SQLi |
| **[Treelite](https://github.com/dmlc/treelite)** | Apache-2.0 | C++ / C99 | 将 **LightGBM / XGBoost / CatBoost** 树模型直接编译为**纯原生 C 代码 / `.so` 动态库**，无 Python/TF/PyTorch 依赖，**单次推理 10–50 微秒，完全线程安全** | **复刻 Cloudflare Attack Score 与雷池语义 3.0 的核武器！** `wge` 提取词法/语法/熵值/行为特征向量 → 进程内直接调 `TreelitePredict()` → 输出 0~100 攻击置信度写入 `TX`，零网络延迟 |
| **[open-appsec (架构借鉴)](https://github.com/openappsec/openappsec)** | Apache-2.0 | C++ | 业界标杆开源 ML WAF：采用「全局离线监督模型 + 本地无监督应用行为学习模型」双模型架构 | 借鉴其**双模型思想**：全局模型编译进 Treelite 随 `wge` 发布；本地无监督基线放在石犀**镜像慢环**学习，周期性生成参数画像回灌 `PTREE` |

> [!IMPORTANT]
> **Treelite + 特征工程是 `wge` 最具性价比的“降维打击点”**：
> 很多人一提智能 WAF 就想在网关里跑 Transformer，结果延迟直接炸到 50ms+。实际上，**传统 Web/API 注入（SQLi/XSS/RCE）的语义判别本质是表格/结构特征分类问题**——用 `wge` + `Tree-sitter` 提取 30~80 维强特征，交给 Treelite 编译后的 LightGBM 在 **20µs 内**给出概率分，既能保住 10k+ QPS 的在线吞吐，又能彻底打破纯正则的高误报魔咒！

---

### 3. API 正向安全、细粒度授权与镜像自学习（打通 API 代理）

| 技术 / 项目 | 协议 | 语言 | 核心能力与性能特征 | 与石犀 / WGE 的整合方式 |
| --- | --- | --- | --- | --- |
| **[Google CEL (`cel-cpp`)](https://github.com/google/cel-cpp)** | Apache-2.0 | C++ | 非图灵完备（保证必然停机、防死循环）、微秒级嵌入式表达式引擎，已是 Envoy / K8s / `agentgateway` 事实标准 | 嵌入 `wge` 作为 `SecLang++` 的现代条件表达补充，用于 API 字段跨字段校验、JWT Claims 校验与 MCP 工具参数约束 |
| **[AWS Cedar](https://github.com/cedar-policy/cedar)** | Apache-2.0 | Rust (可 C-FFI) | 专为细粒度 RBAC/ABAC 设计的策略语言，支持**形式化数学验证**（可证明策略无冲突/无越权） | 用于 API 代理（防 BOLA/IDOR 越权）与 AI Agent/MCP 工具权限治理（`Principal` 能否在 `Context` 下调用某个 `Tool/Resource`） |
| **[Akto（思路与组件参考）](https://github.com/akto-api-security/akto)** | Apache-2.0 | Java / Go / Envoy | 专注通过 Envoy Traffic Mirroring 自动发现影子 API、推导 OpenAPI 3.0 Schema、检测 Schema Drift 与 BOLA | 在石犀**流量镜像侧**实现同类自动 Schema 学习器：把学习到的接口字段类型（`int`/`uuid`/`enum`/`free_text`）与长度上限编译进 `wge` 的 `PropertyStore` (`PTREE`)，实现 L0 正向短路 |

---

### 4. 数据库代理与 SQL AST 治理（打通 DB 代理）

| 技术 / 项目 | 协议 | 语言 | 核心能力与性能特征 | 与石犀 / WGE 的整合方式 |
| --- | --- | --- | --- | --- |
| **Envoy `postgres_proxy` / `mysql_proxy` / `redis_proxy`** | Apache-2.0 | C++ | Envoy 原生网络层过滤器，负责 L4/L7 数据库线协议解码、会话跟踪与动态元数据输出 | 作为石犀 DB 代理的协议解码前置层，提取明文 SQL 语句、库/表/用户上下文 |
| **[libpg_query](https://github.com/pganalyze/libpg_query)** | BSD-3 | 纯 C | 直接抽取 **PostgreSQL 官方内核 C 语法解析器**，100% 还原 PG 方言（含 CTE、子查询、窗口函数），支持 AST 双向改写（deparse） | 直接静态链接进 C++ 插件：解析出 `op/tables/columns/has_where`，喂给 `wge` 做统一策略判断，并支持**查询期动态脱敏改写（DDM，如将敏感列改写为 `mask(col)`）** |
| **[sqlparser-rs](https://github.com/apache/datafusion-sqlparser-rs)** | Apache-2.0 | Rust (可 C-FFI) | Apache DataFusion 旗下多方言高性能 SQL 解析器，覆盖 **MySQL / PostgreSQL / ClickHouse / ANSI / SQLite / Snowflake** | 封装薄 C-FFI 层供石犀 DB 代理统一覆盖 MySQL/多方言 SQL AST 抽取与高危 DML/DDL（如无 `WHERE` 的 `DELETE/UPDATE`）精准拦截 |

---

### 5. AI / LLM / MCP 代理与内容安全（打通 AI 代理增量战场）

| 技术 / 项目 | 协议 | 语言 / 运行时 | 核心能力与性能特征 | 与石犀 / WGE 的整合方式 |
| --- | --- | --- | --- | --- |
| **[Envoy AI Gateway (Agent Router)](https://github.com/envoyproxy/ai-gateway)** & **`envoy.filters.http.mcp`** | Apache-2.0 | Go / C++ (Envoy) | 原生支持多厂商 LLM 协议归一化、**SSE 流式 Chunk 实时解析与 Token 计量**、原生 `envoy.filters.http.mcp` JSON-RPC 解析 | 直接复用 Envoy 社区原生的 MCP Filter 与 SSE 流式框架，把解析后的 `ai.model` / `ai.tool_name` / `ai.args` / `chunk` 喂给 `wge` 执行 L1 规则与 DLP |
| **[agentgateway (Solo.io / LF AAIF)](https://agentgateway.dev/)** | Apache-2.0 | Rust | 2025–2026 Linux Foundation 旗下专为 Agent 设计的“Layer 8”代理，支持 **MCP 聚合、A2A、CEL 细粒度 Tool 鉴权、有状态会话粘性** | 重点借鉴其 **MCP 工具级 RBAC + OpenAPI-to-MCP + 有状态会话治理** 架构设计，补齐石犀 AI 代理的 Agent 治理能力 |
| **[Meta LlamaFirewall / Prompt Guard 2](https://github.com/meta-llama/PurpleLlama)** | Llama / MIT | ONNX Runtime (INT8) | 专门检测直接/间接 Prompt Injection 与越狱的轻量 DeBERTa 分类器：**22M 版本**（GPU ~19ms / CPU 双位数 ms）与 **86M 多语版本** | 部署在石犀 **L4 异步 `ext_proc` 慢通道**，由 ONNX Runtime (C++/Rust `ort`) 承载；仅对 `wge` L1 判定需要深度检查的 prompt/RAG 文本触发 |
| **[Qwen3Guard](https://github.com/QwenLM/Qwen3Guard)** / **[ShieldGemma](https://ai.google.dev/gemma/docs/shieldgemma)** | **Apache-2.0** (Qwen3Guard) | vLLM / ONNX / llama.cpp | **Qwen3Guard** 支持 119+ 语言（**中英文效果极佳**），输出 `Safe / Controversial / Unsafe` 三级结构化判定；ShieldGemma 支持策略条件化二分类 | 作为国内及出海企业级 AI 内容合规与输出审核的 L4 异步模型引擎，与 `wge` 的流式截断/替换动作联动 |
| **[GLiNER / GLiNER2 (`nvidia/gliner-pii`)](https://github.com/urchade/GLiNER)** + **ONNX Runtime** | Apache-2.0 | C++ / Rust `ort` | **零样本（Zero-Shot）轻量上下文 NER 模型**，运行时可动态传入自定义敏感实体类型（姓名、地址、病历、公司内部代号），INT8 量化 CPU 推理 `<50ms` | 与 `wge` 内的 **Vectorscan 确定性 DLP** 组成双层脱敏引擎：结构化密钥/卡号由 `wge` `<10µs` 原地打码，非结构化人名/地址走异步 GLiNER 识别与脱敏 |

---

## 四、针对石犀团队的务实整合路线（避免贪大求全）

全球好组件非常多，但最忌讳一次性全部塞进 `wge`。建议严格恪守 **「`wge` 内核极简 C++23 化 + 慢路径 `ext_proc` 解耦 + 镜像环异步化」** 三条铁律，按三个阶段渐进落地：

### 第一阶段（0–3 个月）：夯实 `wge` 极速内核与 Envoy 生产底座
1. **引擎底座升级**：
   - 合入我们本轮已完成的 19 个安全与性能优化提交（+45%~51% QPS + 全量 ASan/UBSan/TSan 绿灯）；
   - 将 Hyperscan 迁移至 **Vectorscan**（一步解锁 ARM64 + 流式模式），引入 **`simdjson` On-Demand** 与 **`ada-url`**；
   - 基于我们已实现的 `RegexPrefilter`，落地 **全局规则级 Vectorscan 多模门控（Candidate Rule Bitset）**。
2. **Envoy 工程生产化**：
   - 支持 **RCU 规则热重载**、**单请求 CPU 时间预算熔断**、**`PersistentStorage` TTL 滑动窗口**；
   - 评估将现有 Envoy 集成方式平滑升级为 **Envoy Dynamic Module**，并补齐 `redact(spans)`（原地脱敏）与 `inspect_async`（异步升级慢通道）两项核心处置原语。

### 第二阶段（3–6 个月）：构建「语义 3.0 微秒打分」+ 打通 API / DB 代理
1. **落地微秒级智能检测（不依赖大模型）**：
   - 引入 **Tree-sitter C API** 做按需惰性词法/语法特征提取；
   - 接入 **Treelite**（C++ `.so` 加载 LightGBM/XGBoost），用历史攻击样本 + 石犀镜像误报样本训练第一版 `<50µs` 攻击评分模型，将得分写入 `TX` 与规则融合决策。
2. **协议解耦与正向安全**：
   - 将 `wge` 的规则执行抽象在协议无关的 `EvaluationContext` 之上，引入 **`cel-cpp`**；
   - **API 域**：在石犀流量镜像侧用 `simdjson` 实现轻量 OpenAPI/字段类型自动推导，编译下发到 `wge` 的 `PropertyStore` (`PTREE`)，实现 L0 正向短路；
   - **DB 域**：在 Envoy `postgres_proxy`/`mysql_proxy` 后接 **`libpg_query` / `sqlparser-rs`** 抽取 SQL AST 属性注入 `wge`，统一规则编排并支持高危 SQL 拦截与查询期列脱敏。

### 第三阶段（6–12 个月）：全面打通 AI / MCP 代理「快慢双通道」
1. **流式数据面（L1）**：基于 Vectorscan `HS_MODE_STREAM` + Ragel 可挂起状态机，落地 `wge` **SSE 流式 Chunk 检测与实时原地脱敏（占位符脱敏 + 回包还原）**；对接 Envoy 原生 **`envoy.filters.http.mcp`** 治理 MCP `tools/call` 参数与权限（可结合 **AWS Cedar** 或 **CEL**）。
2. **异步安全 Sidecar（L4 `ext_proc`）**：使用 Rust (`tokio` + `ort`) 或 C++ ONNX Runtime 封装统一的轻量安全推理 Sidecar，按需挂载：
   - **Prompt 注入快筛**：`Llama Prompt Guard 2 (22M INT8)`
   - **中文/多语内容安全**：`Qwen3Guard`
   - **上下文 PII 脱敏**：`GLiNER / GLiNER2 (INT8)`
   仅对 `wge` 标记的灰区或高敏 AI 路由异步触发，既不阻塞 Envoy worker，又能把算力成本控制在最低。

---

## 五、防踩坑清单（架构红线）

> [!CAUTION]
> 整合全球技术栈时，以下 4 条红线务必守住：
> 1. **严禁在 Envoy worker 线程内执行同步网络 I/O 或重型 Transformer 推理**：ONNX/DeBERTa/GLiNER/LLM 一律放异步 `ext_proc` 线程池，进程内 ML 只允许 **Treelite 编译后的微秒级树模型**。
> 2. **不要在 `wge` 里重造整个数据库/LLM 协议栈**：协议解码交给 Envoy 原生 Filter（`postgres_proxy`、`mysql_proxy`、`envoy.filters.http.mcp`、`ai-gateway`），`wge` 只做**结构化上下文的极速策略评估、多模流式扫描与脱敏区间计算**。
> 3. **谨防 C++ 数据面安全边界失守**：引入任何新的 C/C++/Rust FFI 库（Vectorscan、simdjson、Tree-sitter、libpg_query）都必须强制挂入 **ASan/UBSan + TSan + libFuzzer** CI 门禁。
> 4. **注意许可证合规**：优先选择 **MIT / BSD / Apache-2.0** 组件（本文推荐的核心库 Vectorscan、simdjson、ada-url、Lexbor、Tree-sitter、Treelite、cel-cpp、Cedar、libpg_query、sqlparser-rs、GLiNER、Qwen3Guard 均对商业闭源/开源集成友好），规避 GPL 传染风险与 Intel 新版 Hyperscan 商业条款限制。
