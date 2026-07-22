# x64dbg MCP

x64dbg MCP 是一个完全运行在 x64dbg 进程内的原生 C++ 插件。插件直接提供 MCP Streamable HTTP、25 个意图级调试工具和 38 个内部 primitive handler，不依赖 Python、broker 或任何子进程。

它适用于禁止 x64dbg 创建新进程、但允许创建工作线程的环境。HTTP listener、请求 worker 和清理任务只使用线程；运行时代码不调用 `CreateProcess`、shell 或外部解释器。

## 架构

```text
MCP client
        |
        | Streamable HTTP + JSON-RPC
        v
  mcp_bridge.dp64
        |-- MCP 协议与工具 schema
        |-- 25 个原生意图工具
        |-- 38 个内部 primitive handler
        v
  x64dbg SDK / debug engine
```

MCP 工具直接在同一进程内调用 primitive handler，不经过本机 HTTP 回环。插件只在 `127.0.0.1` 上监听，不会暴露到局域网。

## 构建

需要以下环境：

- Windows 10/11 x64
- Visual Studio 2022，并安装“使用 C++ 的桌面开发”
- CMake（Visual Studio 自带版本即可）
- 仓库内完整的 `pluginsdk/`

在 VS2022 x64 Native Tools Command Prompt 中运行：

```batch
cd bridge-plugin
build.bat
```

`build.bat` 以 CMake 作为唯一构建定义，配置并构建 Release x64 插件。脚本可从任意当前目录调用，产物固定为：

```text
build\mcp_bridge.dp64
```

不需要安装 Python、pip 包或独立 MCP 服务。

也可以直接使用 CMake：

```batch
cmake -S bridge-plugin -B build\native-cmake -G "Visual Studio 17 2022" -A x64
cmake --build build\native-cmake --config Release --target mcp_bridge
```

## 原生契约测试

启用 `MCP_BUILD_CONTRACT_TESTS` 可构建 MCP 工具目录、JSON-RPC 路由和参数合同测试：

```batch
cmake -S bridge-plugin -B build\native-cmake -G "Visual Studio 17 2022" -A x64 -DMCP_BUILD_CONTRACT_TESTS=ON
cmake --build build\native-cmake --config Release --target native_mcp_contract
```

测试程序链接 x64dbg 使用的 Jansson 导入库，因此运行时必须能找到 `jansson.dll`。例如在 PowerShell 中：

```powershell
$env:PATH = "C:\path\to\x64dbg\release\x64;$env:PATH"
.\build\tests\native_mcp_contract.exe
```

成功时输出：

```text
[OK] native MCP catalog and JSON-RPC contracts passed
```

## 安装与启动

将插件复制到 x64dbg 的 x64 插件目录：

```text
x64dbg\release\x64\plugins\mcp_bridge.dp64
```

重启 x64dbg，打开或附加调试目标，然后选择：

```text
Plugins -> MCP Bridge Plugin -> 启动MCP服务器
```

x64dbg Log 窗口会显示实际地址：

```text
[MCP Bridge] Native MCP server started at http://127.0.0.1:21463
```

插件从 `21463` 开始寻找可用端口，最大尝试到 `21564`。多个 x64dbg 实例各自使用不同端口，不存在 broker alias 或自动目标切换。实例元数据写入：

```text
%TEMP%\x64dbg-mcp\instances\<x64dbg-pid>.json
```

停止服务时选择“关闭MCP服务器”。卸载插件或退出 x64dbg 时，插件会停止 listener 和工作线程并删除自己的实例文件。

## MCP 客户端配置

先在 x64dbg 中打开或附加调试目标，再通过插件菜单启动 MCP 服务器。记录 Log 窗口显示的端口，然后在支持远程 MCP 的客户端中添加服务器。

| 参数 | 值 |
|---|---|
| 名称 | `x64dbg` |
| 服务器类型 | 远程 MCP 服务器 |
| 传输类型 | `Streamable HTTP`，不是 `stdio` 或 SSE |
| 推荐 URL | `http://127.0.0.1:21463/mcp` |
| 备用 URL | `http://127.0.0.1:21463/` |
| 启动命令与参数 | 不填写 |
| 环境变量与认证 | 不需要 |

支持 JSON 配置的客户端可以使用：

```json
{
  "mcpServers": {
    "x64dbg": {
      "url": "http://127.0.0.1:21463",
      "enabled": true
    }
  }
}
```

支持 TOML 配置的客户端可以使用：

```toml
[mcp_servers.x64dbg]
url = "http://127.0.0.1:21463"
enabled = true
```

插件同时接受根路径 `/` 和 `/mcp`。客户端如果不支持 `enabled` 字段，可以删除该行；如果它要求显式的 transport 字段，应将其设置为 `streamable-http` 或客户端提供的等价选项。

配置步骤：

1. 打开客户端的 MCP 服务器管理或配置页面。
2. 新建远程 HTTP MCP 服务器，名称填写 `x64dbg`。
3. 选择 `Streamable HTTP`，URL 填写 Log 中的地址并追加 `/mcp`。
4. 不要配置可执行命令、启动参数或 Python 环境。
5. 保存配置并让客户端重新加载 MCP 服务器。
6. 确认客户端能够列出本插件提供的 25 个工具。

不同客户端的配置文件字段和重载方式可能不同，请将上表参数映射到对应客户端的远程 MCP 配置。插件和客户端必须运行在同一台计算机上，因为服务仅监听 loopback。

如果 x64dbg Log 显示的端口不是 `21463`，必须使用实际端口。例如 Log 显示 `21464` 时，推荐 URL 为 `http://127.0.0.1:21464/mcp`。

### 验证连接

先在 PowerShell 中检查实例端点：

```powershell
Invoke-RestMethod -Uri "http://127.0.0.1:21463/health"
```

返回实例信息说明 HTTP listener 已启动。还可以直接检查 MCP 工具目录：

```powershell
$body = '{"jsonrpc":"2.0","id":"check-1","method":"tools/list","params":{}}'
Invoke-RestMethod -Method Post `
    -Uri "http://127.0.0.1:21463/mcp" `
    -ContentType "application/json" `
    -Body $body
```

响应中的 `result.tools` 应包含 25 个工具。上述端口同样需要替换为 x64dbg Log 中的实际端口。

## 使用 MCP

连接成功后，客户端负责完成 `initialize` 和工具发现。建议按以下顺序使用调试工具：

1. 调用 `status` 确认服务器、调试目标和当前运行状态。
2. 如果目标正在运行且后续操作需要读取稳定状态，先调用 `pause`。
3. 调用 `state` 获取寄存器、当前指令、调用栈、线程和断点摘要。
4. 使用分析或查询工具检查目标；执行控制和修改工具应基于当前响应中的目标身份和地址。
5. 每次运行、步进或切换目标后重新调用 `status` 或 `state`，不要复用旧上下文中的地址。

常见工作流：

| 目标 | 推荐工具顺序 |
|---|---|
| 获取当前调试上下文 | `status` -> `pause`（仅运行中需要）-> `state` |
| 检查一个地址 | `info` -> `examine` -> `xrefs` |
| 分析模块和函数 | `module_summary` -> `analyze_function` -> `current_call_args` |
| 搜索内容 | `search`、`strings`、`symbols` |
| 设置断点并继续 | `breakpoint` -> `run` -> `state` |
| 修改并恢复字节 | `patch` -> 检查 `verification.matched` -> `undo` |

工具调用参数示例：

```json
{
  "name": "examine",
  "arguments": {
    "addr": "0x7FF642030338",
    "size": "64"
  }
}
```

地址必须是带 `0x` 前缀的十六进制字符串，数量和超时必须是十进制字符串。修改目标前应确认 `context` 中的目标身份；调用 `set`、`patch`、`undo` 或修改类 `breakpoint` 操作后，应检查 `ok` 和 `verification`。

常见连接或状态错误：

| 现象 | 处理方式 |
|---|---|
| 连接被拒绝 | 确认已从插件菜单启动服务器，并核对 Log 中的端口 |
| 无法发现工具 | 确认传输类型是 Streamable HTTP，URL 指向 `/mcp` 或 `/` |
| `DEBUGGER_STOPPED` | 在 x64dbg 中打开或附加一个调试目标 |
| `DEBUGGER_RUNNING` | 先调用 `pause`，暂停后重试读取或分析操作 |
| 连接到错误实例 | 根据对应 x64dbg 窗口的 Log 端口修改客户端 URL |

## MCP 接口

| 方法 | 路径 | 说明 |
|---|---|---|
| `POST` | `/` 或 `/mcp` | MCP JSON-RPC 请求与 notification |
| `GET` | `/health` 或 `/info` | 当前插件实例和调试目标信息 |
| `POST` | `/rpc` | 内部 primitive JSON 接口 |
| `OPTIONS` | 上述路径 | loopback CORS preflight |

当前 transport 使用无状态 JSON response 模式，不提供 SSE stream。`GET /mcp` 返回 `405`；没有响应体的 MCP notification 返回 HTTP `202`。

原生 MCP 支持 `initialize`、`ping`、`tools/list`、`tools/call`、`logging/setLevel` 和初始化 notification。

## 工具

| 类别 | 工具 |
|---|---|
| 会话状态 | `status`, `pause`, `state` |
| 执行控制 | `step_into`, `step_over`, `step_out`, `go_to`, `run` |
| 检查 | `examine`, `stack`, `xrefs`, `info` |
| 分析 | `module_summary`, `analyze_function`, `current_call_args` |
| 修改 | `set`, `patch`, `undo`, `breakpoint` |
| 发现与查询 | `search`, `symbols`, `strings`, `evaluate`, `labels`, `comments` |

内部 primitive 命令不会出现在 `tools/list` 中，MCP 客户端只能调用上述意图级工具。

## 数据合同

地址跨 JSON 边界时必须使用规范十六进制字符串。数量、大小、PID 和计数器也使用字符串，禁止用 JSON number 表示地址或 schema 数量：

```json
{
  "addr": "0x7FF642030338",
  "size": "64"
}
```

工具结果使用稳定的结构化 envelope。客户端至少应检查 `ok`、`context` 中的目标身份、`limitations`，以及修改操作的 `verification.matched`：

```json
{
  "schema_version": "1",
  "ok": true,
  "context": {},
  "request": {},
  "data": {},
  "observations": [],
  "derivations": [],
  "signals": [],
  "limitations": {
    "warnings": [],
    "failed_sources": [],
    "partial": false,
    "truncated": false,
    "has_more": false,
    "cursor": null
  },
  "verification": null,
  "error": null
}
```

修改类工具会在写入前保存快照，写入后独立读回，并在失败时尝试回滚。`undo` 记录绑定插件实例、目标 PID、目标镜像和 target generation，不能跨目标复用。

## 项目结构

```text
bridge-plugin/
  include/                 原生接口与协议常量
  src/
    mcp/                   MCP JSON-RPC 与工具定义
    agent/                 25 个意图级工具
    commands/              38 个 x64dbg primitive handler
    transport/             HTTP 与实例发现
    common/                生命周期和共享辅助代码
  tests/
    native_mcp_contract.cpp
  CMakeLists.txt            唯一原生构建定义
  build.bat                 VS2022 Release x64 构建入口
pluginsdk/                  vendored x64dbg SDK、头文件和导入库
build/                      生成目录，不提交
```

运行时必须保持单插件、无子进程架构。不要重新加入 Python、broker 可执行文件、`CreateProcess`、shell 调用或其他外部进程依赖；HTTP 和清理 worker 可以继续使用线程。
