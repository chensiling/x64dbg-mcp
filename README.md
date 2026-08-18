

# x64dbg MCP

x64dbg MCP 是一个完全运行在 x64dbg 进程内的原生 C++ 插件：插件自身实现 MCP Streamable HTTP 服务器，对外提供 25 个意图级调试工具（内部由 38 个 primitive handler 支撑）。不依赖 Python、broker 或任何子进程——适用于禁止创建新进程、但允许工作线程的环境。

## 架构

```text
MCP client
        |  Streamable HTTP + JSON-RPC（仅 127.0.0.1）
        v
  mcp_bridge.dp64
        |-- MCP 协议与工具 schema
        |-- 25 个意图工具 --(进程内直接调用)--> 38 个内部 primitive handler
        v
  x64dbg SDK / debug engine
```

工具在进程内直接调用 primitive handler，不经过 HTTP 回环；listener 只绑 loopback，不暴露局域网。

## 构建

环境：Windows 10/11 x64、Visual Studio 2022（“使用 C++ 的桌面开发”）、仓库内完整的 `pluginsdk/`。

在 VS2022 x64 Native Tools Command Prompt 中：

```batch
cd bridge-plugin
build.bat
```

产物固定为 `build\mcp_bridge.dp64`。也可以直接调 CMake：

```batch
cmake -S bridge-plugin -B build\native-cmake -G "Visual Studio 17 2022" -A x64
cmake --build build\native-cmake --config Release --target mcp_bridge
```

## 契约测试

```batch
cmake -S bridge-plugin -B build\native-cmake -G "Visual Studio 17 2022" -A x64 -DMCP_BUILD_CONTRACT_TESTS=ON
cmake --build build\native-cmake --config Release --target native_mcp_contract
```

运行前需让 `jansson.dll`（来自 x64dbg 的 `release\x64` 目录）出现在 PATH 上，再执行 `build\tests\native_mcp_contract.exe`；成功输出 `[OK] native MCP catalog and JSON-RPC contracts passed`。

## 安装与启动

1. 把 `build\mcp_bridge.dp64` 复制到 `x64dbg\release\x64\plugins\`。
2. 重启 x64dbg，打开或附加调试目标，菜单选 `Plugins -> MCP Bridge Plugin -> 启动MCP服务器`。
3. Log 窗口显示实际地址，如 `[MCP Bridge] Native MCP server started at http://127.0.0.1:21463`。

端口从 `21463` 起自动探测，最大到 `21564`；每个 x64dbg 实例独立占用一个端口。实例元数据写入 `%TEMP%\x64dbg-mcp\instances\<x64dbg-pid>.json`，插件卸载时删除。

## MCP 客户端配置

传输类型选 **Streamable HTTP**（不是 stdio，也不是 SSE），URL 填 Log 中的实际地址，可追加 `/mcp`（根路径 `/` 同样接受）：

```json
{
  "mcpServers": {
    "x64dbg": {
      "url": "http://127.0.0.1:21463/mcp",
      "enabled": true
    }
  }
}
```

不需要启动命令、参数、环境变量或认证；插件与客户端必须在同一台机器上。验证连接：

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:21463/health"
```

返回实例信息即 listener 已启动；随后确认客户端能列出本插件的 25 个工具。

## 使用 MCP

建议顺序：

1. `status` 确认调试目标与运行状态；目标在运行时先 `pause`。
2. `state` 获取寄存器、当前指令、调用栈、线程和断点摘要。
3. 用分析/查询工具检查目标；修改与执行控制基于当前响应中的目标身份和地址。
4. 每次运行、步进或切换目标后重新查询，不要复用旧上下文中的地址。

常见工作流：

| 目标 | 推荐工具顺序 |
|---|---|
| 获取当前调试上下文 | `status` -> `pause`（仅运行中需要）-> `state` |
| 检查一个地址 | `info` -> `examine` -> `xrefs` |
| 分析模块和函数 | `module_summary` -> `analyze_function` -> `current_call_args` |
| 搜索内容 | `search`、`strings`、`symbols` |
| 设置断点并继续 | `breakpoint` -> `run` -> `state` |
| 修改并恢复字节 | `patch` -> 检查 `verification.matched` -> `undo` |

常见错误：

| 现象 | 处理方式 |
|---|---|
| 连接被拒绝 | 确认已从插件菜单启动服务器，并核对 Log 中的端口 |
| 无法发现工具 | 确认传输类型是 Streamable HTTP，URL 指向 `/mcp` 或 `/` |
| `DEBUGGER_STOPPED` | 先在 x64dbg 中打开或附加一个调试目标 |
| `DEBUGGER_RUNNING` | 先调用 `pause`，暂停后重试 |

工具错误对象的 `suggestion` 字段会直接给出建议的下一步动作。

## MCP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/` 或 `/mcp` | MCP JSON-RPC 请求与 notification |
| `GET` | `/health` 或 `/info` | 当前插件实例和调试目标信息 |
| `POST` | `/rpc` | 内部 primitive JSON 接口 |
| `OPTIONS` | 上述路径 | loopback CORS preflight |

无状态 JSON response 模式，无 SSE stream：`GET /mcp` 返回 `405`，无响应体的 notification 返回 `202`。支持 `initialize`、`ping`、`tools/list`、`tools/call`、`logging/setLevel` 与初始化 notification。

## 工具

| 类别 | 工具 |
|---|---|
| 会话状态 | `status`, `pause`, `state` |
| 执行控制 | `step_into`, `step_over`, `step_out`, `go_to`, `run` |
| 检查 | `examine`, `stack`, `xrefs`, `info` |
| 分析 | `module_summary`, `analyze_function`, `current_call_args` |
| 修改 | `set`, `patch`, `undo`, `breakpoint` |
| 发现与查询 | `search`, `symbols`, `strings`, `evaluate`, `labels`, `comments` |

内部 primitive 不出现在 `tools/list` 中，客户端只能调用上述意图级工具。

## 数据合同

跨 JSON 边界时：地址与机器字（寄存器值、立即数、位模式、句柄）用 `0x` 前缀十六进制字符串；数量、大小、PID、计数器用十进制字符串；两者都禁止 JSON number。

```json
{ "addr": "0x7FF642030338", "size": "64" }
```

工具结果是稳定 envelope。客户端至少应检查 `ok`、`context` 中的目标身份、`limitations`，修改操作另查 `verification.matched`：

```json
{
  "schema_version": "1", "ok": true, "context": {}, "request": {},
  "data": {}, "observations": [], "derivations": [], "signals": [],
  "limitations": { "warnings": [], "failed_sources": [], "partial": false,
                   "truncated": false, "has_more": false, "cursor": null },
  "verification": null, "error": null
}
```

除原始数据外，工具还返回确定性推导（derivations），客户端可直接使用、无需自行计算：寄存器 `resolved` 指针注解（zero/small_int/code_pointer/data_pointer/unmapped）、eflags `flags` 分解、xmm `as_double`/`as_float` 解码、指令 `operands` 结构化操作数（register/immediate/memory，含分支目标与有效地址）。

修改类工具写前快照、写后独立读回、失败回滚。`undo` 记录绑定插件实例、目标 PID、目标镜像与 target generation，不能跨目标复用。

## 项目结构

```text
bridge-plugin/
  include/                 共享头文件与协议常量
  src/
    mcp/                   MCP JSON-RPC 与工具定义
    agent/                 25 个意图级工具
    commands/              38 个 x64dbg primitive handler
    transport/             HTTP 与实例发现
    common/                生命周期和共享辅助代码
  tests/native_mcp_contract.cpp
  CMakeLists.txt           唯一构建定义
  build.bat                VS2022 Release x64 构建入口
pluginsdk/                 vendored x64dbg SDK（勿改）
build/                     生成目录，不提交
```

运行时红线：保持单插件、无子进程架构。不要重新引入 Python、broker 可执行文件、`CreateProcess`、shell 调用或任何外部进程依赖；HTTP listener、请求 worker 和清理任务只使用线程。
