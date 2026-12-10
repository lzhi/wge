# WGE
<p align="center">
    <img src="https://avatars.githubusercontent.com/u/215498892?s=400&u=8e3433ea2368169c950ca497194776511c8a1837&v=4" width=200 height=200/>
</p>

![GitHub License](https://img.shields.io/github/license/stone-rhino/wge)
![GitHub Tag](https://img.shields.io/github/v/tag/stone-rhino/wge)
![GitHub Repo Size](https://img.shields.io/github/repo-size/stone-rhino/wge)
[![Deploy Hugo site to GitHub Pages](https://github.com/stone-rhino/wge/actions/workflows/hugo-docs.yml/badge.svg)](https://github.com/stone-rhino/wge/actions/workflows/hugo-docs.yml)

[简体中文] | [English](README.md)

## 什么是 WGE？
WGE 是一个基于 C++ 的高性能 Web 应用防火墙（WAF）库。它已成功应用于商业产品：石犀 - Web 治理引擎（SR-WGE）。WGE 旨在完全兼容 OWASP 核心规则集（CRS），并可作为 ModSecurity 的直接替代品。该库采用 C++23 构建，设计目标是快速、高效且易于使用。

## 深度优化与全栈生产上线版（`main` / `feat/production-golive-v1`）
本仓库在上游 `stone-rhino/wge`（`e7033ac`）基础上，统一合入了核心吞吐优化、三引擎 11 语言 AST、128KB 全包滑窗防绕过、量化 ONNX INT8 L2 语义侧车、校验和级 DLP、可解释性 ABI v1、多线程 C++23 生产网关、L3 自动化治理流水线与容器化 SOC 平台：

- **核心 CRS 吞吐跃升与长文本极致低延迟**：`TransactionPool` + `EngineSnapshotManager` 无锁 RCU 热更新快照、双锚点 SSE2 SIMD + `TrigramBloom1024` 单遍预筛；OWASP CRS v4.3.0 实测达 **19,983 QPS（TCMalloc，+73.4%）** / **18,750 QPS（glibc，+83.1%）**，真实 `4KB` 长文本 Prompt P99 压缩至 **`273.2 µs`（`< 300 µs` SLA）**。
- **11 语言零分配语法 AST 与 `512KB` 防填充滑窗（`@syntaxAst`）**：覆盖 Web SQLi、DB Proxy 全量 SQL 审计（`4,000` 样本 `100%` 检出 / `0%` OLTP 误报）、HTML5/JS XSS、OS 命令注入、10 引擎 SSTI/Log4Shell、SSRF（128-bit IPv6）、NoSQL、XXE、反序列化/原型污染、协议滥用及 AI-MCP 提示词投毒；内置头/尾 + 中段高符号密度滑窗，100% 堵死 `8KB~128KB` 前导与正中央填充绕过。
- **量化 `ONNX INT8` 双头 L2 语义侧车与 C++ 非阻塞桥接**：仓库内置 `DynamicQuantizeLinear + MatMulInteger` INT8 量化双头模型（`wge_prompt_guard_int8.onnx` ROC-AUC `0.9602` + `wge_web_grayzone_int8.onnx` ROC-AUC `0.9935`，单模型 ~787 KB）及零依赖 POSIX `HttpL2SemanticClient` + 单探针 CAS 熔断器。
- **校验和级 DLP 与可逆 AI 脱敏（`@detectDlp`）**：支持 ISO/IEC 7812 卡组织 IIN + Luhn 银行卡、GB 11643-1999 身份证 Mod-11、工信部号段手机号、AWS/阿里云/Stripe/GitHub/OpenAI Key、JWT、PEM 私钥；`20,000` 样本基准实测 **Recall `100.00%`、硬负样本 FPR `0.00%`、可逆还原零误差、P99 `1.91 µs`**。
- **C++23 生产安全网关、L3 闭环治理与 SOC 可解释平台**：一等 CMake 构建 `wge_gateway`（支持 `/v1/inspect`、Envoy `/envoy/ext_proc`、`/v1/reload` 零停机 RCU 热更新与非法规则原子回滚、Prometheus `/metrics`）、五阶段自动化治理 `tools/l3_control_plane/pipeline.py`、`122` 信号 Explain ABI v1 与 `deploy/docker-compose.yml` 一键上线栈。
- **全量工程验证**：Release 与 **100% 无过滤 ASan+UBSan+LSan `521/521` GTest**、**50 万次结构化 Fuzz**、**23,222 外部冷测语料** 与 **10 项在线全栈冒烟压测** 100% 通过。

> 架构、交接与上线文档：**[全量工程交接手册](docs/ENGINEERING_HANDOVER_GUIDE.md)** | [项目进度与生产上线总表](docs/PROJECT_STATUS_AND_ROADMAP.md) | [全栈优化与基准汇总](docs/architecture/OPTIMIZATION_SUMMARY.md) | [三引擎工程蓝图](docs/architecture/tri_engine_blueprint.md) | [可解释性原始 ABI 设计](docs/architecture/explainability_raw_abi.md) | [下游可视化接入套件](docs/explainability_integration_kit/INTEGRATION_GUIDE.md)

## 性能对比
处理器: Intel(R) Core(TM) i5-10400 CPU @ 2.90GHz   2.90 GHz  
内存: 32GB  
操作系统: Ubuntu 20.04.6 LTS (5.15.153.1-microsoft-standard-WSL2)  
工作线程: 8  
测试样本: [白样本](benchmarks/test_data/white.data) 以及 [黑样本](benchmarks/test_data/black.data)

| 规则集         | 内存池(TCMalloc) |ModSecurity |    WGE     |
|-------------------|------------------------------|------------|------------|
| CRS v4.3.0        |         关闭                   | 4010 QPS   | 17560 QPS  |
| CRS v4.3.0        |         开启                  | 4927 QPS   | 18864 QPS  |  


基准性能测试结果显示，WGE 的性能显著优于 ModSecurity，提升幅度超过 4 倍。这得益于现代 C++ 特性的应用以及出色的架构设计与实现。WGE 旨在易于使用并能无缝集成到现有应用程序中，是开发者为项目添加 WAF 功能的理想选择。

## 功能列表
* 完全兼容 OWASP 核心规则集（CRS）。支持所有变量、操作符和动作，确保与现有规则集的兼容性。SQL 注入（SQLI）、跨站脚本（XSS）、本地文件包含（LFI）、远程命令执行（RCE）等所有CRS支持的攻击类型均可被有效检测和防御。
* 高性能。采用Antlr4实现高性能前端解析器，精心设计的高效C++对象图作为后端解释器，并集成了TCMalloc内存池，显著提升吞吐量并降低内存碎片。
* 丰富的转码支持。使用Ragel实现的高性能DFA编解码引擎，支持常见的22种转码格式，包括URL解码、HTML实体解码、JavaScript解码、CSS解码等，确保攻击载荷无法通过编码变换绕过检测。
* 多线程支持。无锁设计，支持在多线程环境中高效运行，适用于高并发场景。
* SecLang++。在SecLang基础上衍生SecLang++，新增了多种实用的语言特性，如规则片段、以配置驱动规则、条件动作、别名、引用变量等。提升规则编写的灵活性和可维护性。

## 未来计划
* 持续演进 SecLang++，引入更多现代编程思想的语言特性，同时兼顾领域专用语言的简单易用，提升规则编写的表达力和可维护性。
* 增加流式处理支持，大请求体积数据时无需将整个请求/响应加载到内存中，降低内存使用并拒绝大请求体积攻击。
* 增加语法语义引擎，降低误报率，提升对复杂攻击的检测能力。
* 引入机器学习辅助检测，提升对未知攻击的识别能力。
* 增加多模匹配检测引擎，进一步提升规则执行效率。
* 采用字节码+JIT技术，最大限度提升规则执行效率。
* 扩展更多连接器，演示更多 Web 服务器和框架的无缝集成。

## 快速开始
### 依赖环境
* CMake 3.28 或更高版本 https://cmake.org/download/
* vcpkg (使用 cmake 安装) https://github.com/microsoft/vcpkg
* 支持 C++23 的编译器 (GCC 13.1 或更高版本) https://gcc.gnu.org/
* Ragel 6.10
```shell
apt install ragel
```
* JDK 21 或更高版本
```shell
apt install openjdk-21-jdk-headless
```
* ANTLR4 4.13.2 或更高版本
```shell
cd /usr/local/lib
curl -O https://www.antlr.org/download/antlr-4.13.2-complete.jar
```
* 配置环境变量。将以下内容添加到 `/etc/profile`：
```shell
export CLASSPATH=".:/usr/local/lib/antlr-4.13.2-complete.jar:$CLASSPATH"
alias antlr4='java -Xmx500M -cp "/usr/local/lib/antlr-4.13.2-complete.jar:$CLASSPATH" org.antlr.v4.Tool'
alias grun='java -Xmx500M -cp "/usr/local/lib/antlr-4.13.2-complete.jar:$CLASSPATH" org.antlr.v4.gui.TestRig'
```
### 构建
* 更新子模块
```shell
git submodule update --init
```
* 配置 cmake
```shell
cmake --preset=release-with-debug-info --fresh
```
如果编译器路径不在默认路径中，我们可以将 `CMakeUserPresets.json.example` 复制为 `CMakeUserPresets.json`，并在该文件中修改编译器路径，例如：
```json
{
    "name": "my-release-with-debug-info",
    "inherits": "release-with-debug-info",
    "environment": {
    "CC": "/usr/local/bin/gcc",
    "CXX": "/usr/local/bin/g++",
    "LD_LIBRARY_PATH": "/usr/local/lib64"
    }
}
```
然后我们可以运行 cmake 命令：
```shell
cmake --preset=my-release-with-debug-info --fresh
```
如果我们想启用调试日志以便观察 WGE 的处理过程，可以将 `WGE_LOG_ACTIVE_LEVEL` 设置为 1。
```shell
cmake --preset=release-with-debug-info --fresh -DWGE_LOG_ACTIVE_LEVEL=1
```
`WGE_LOG_ACTIVE_LEVEL` 是一个编译期的选项，该宏用于控制日志级别：

1: Trace  
2: Debug  
3: Info  
4: Warn  
5: Error  
6: Critical  
7: Off 
* 使用 cmake 构建
```shell
cmake --build build/release-with-debug-info
```
### 运行单元测试
```shell
./build/release-with-debug-info/test/test
```
### 运行基准性能测试
```shell
./build/release-with-debug-info/benchmarks/wge/wge_benchmark
```
### 集成到现有项目
* 安装 WGE
```shell
cmake --install build/release-with-debug-info
```
安装完成后，WGE 库和头文件将可在系统的包含路径和库路径中使用。我们也可以通过指定 `--prefix` 选项将 WGE 安装到其他路径。例如，要将 WGE 安装到 `/specified/path`，我们可以运行：
```shell
cmake --install build/release-with-debug-info --prefix /specified/path
```
* 在现有项目中包含 WGE 的头文件
```cpp
#include <wge/engine.h>
```
* 在现有项目中链接 WGE
```cmake
# 如果 WGE 安装在系统路径中
target_link_libraries(your_target_name PRIVATE wge)
# 如果 WGE 安装在指定路径中
target_link_libraries(your_target_name PRIVATE /specified/path/lib/libwge.a)
```
* 在现有项目中使用 WGE
1. 在主线程中构造 WGE 引擎实例
```cpp
Wge::Engine engine(spdlog::level::off);
```
2. 在主线程中加载规则文件
```cpp
std::expected<bool, std::string> result = engine.loadFromFile(rule_file);
if (!result.has_value()) {
  // Handle the error
  std::cout << "Load rules error: " << result.error() << std::endl;
}
```
3. 在主线程中初始化引擎
```cpp
engine.init();
``` 
4. 在工作线程中为每个请求创建事务
```cpp
// 每个请求都有自己的事务
Wge::TransactionPtr t = engine.makeTransaction();
```
5. 在工作线程中处理请求
```cpp
// 处理每个事务的步骤如下
// 1. 处理连接
t->processConnection(/*params*/);
// 2. 处理 URI
t->processUri(/*params*/);
// 3. 处理请求头
t->processRequestHeaders(/*params*/);
// 4. 处理请求体
t->processRequestBody(/*params*/);
// 5. 处理响应头
t->processResponseHeaders(/*params*/);
// 6. 处理响应体
t->processResponseBody(/*params*/);
```

请参考 [wge_benchmark](benchmarks/wge/main.cc) 获取使用示例。

## 开源许可证
版权所有 (c) 2024-2026 石犀及其贡献者。
WGE 采用 MIT 许可证发布。有关完整详情，请参阅随附的 [开源许可证](LICENSE) 文件。

## 文档
- 文档站点：[https://stone-rhino.github.io/wge](https://stone-rhino.github.io/wge/) 我们正在编写 WGE 的文档。在此期间，请参考`WGE-Connectors`项目的源代码和示例，以了解如何使用该库。
- [WGE-Connectors](https://github.com/stone-rhino/wge-connectors): 用于将 WGE 集成到各种 Web 服务器和框架中的连接器集合。

## 贡献
我们欢迎对 WGE 的贡献！如果您有任何想法、建议或错误报告，请在 GitHub 上打开问题或提交拉取请求。在贡献之前，请阅读我们的 [贡献指南](CONTRIBUTING_CN.md)。

## 联系方式
[石犀](https://www.srhino.com/)