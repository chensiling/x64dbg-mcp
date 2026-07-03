# x64dbg-mcp

x64dbg 的 MCP Server——通过 MCP 协议让任意 AI Agent 远程控制 x64dbg 调试器。

## 架构

```
AI Agent (MCP 客户端)
    │  stdio (JSON-RPC, 十六进制字符串)
    ▼
Python Agent 工具层 (agent_tools.py)  ← 21 个意图级工具
    │  组合调用
    ▼
Python 桥命令 SDK (bridge_commands.py)  ← 42 个内部原子操作
    │  HTTP localhost:21463 (broker) 或 :21464-21564 (直连)
    ▼
C 桥接插件 (mcp_bridge.dp64)
    │  x64dbg Bridge API
    ▼
x64dbg 调试引擎
```

**两层设计**：
- **Agent 工具层**（暴露给 LLM）：21 个意图驱动的工具（`state`、`step_into`、`examine` 等），每个回答 LLM 的一个具体调试问题
- **桥命令 SDK**（内部，不暴露）：42 个原子操作函数（`read_memory`、`get_registers`、`disassemble` 等），仅供 Agent 工具层组合编织

全链路十六进制字符串传递，任意 MCP 客户端零精度丢失。插件默认只监听 `127.0.0.1`，从 `21464` 开始自动选择可用端口。Broker 默认监听 `127.0.0.1:21463`，`/health` 提供可视化状态页，`/api/health` 提供 watchdog JSON 状态。

## 编译与安装

### 前置条件

| 组件 | 版本要求 | 说明 |
|------|---------|------|
| Windows | 10/11 x64 | |
| x64dbg | 2024+ snapshot | [下载地址](https://sourceforge.net/projects/x64dbg/files/snapshots/) |
| Visual Studio | 2022 | 需勾选"使用 C++ 的桌面开发"工作负载 |
| Python | 3.10+ | |

### 1. 编译桥接插件

打开 **开始菜单 → Visual Studio 2022 → x64 Native Tools Command Prompt for VS 2022**：

```batch
cd C:\path\to\x64dbg-mcp\bridge-plugin
build.bat
```

编译生成 `build\mcp_bridge.dp64`。如果用 CMake：

```batch
cmake -S bridge-plugin -B build\cmake -G "Visual Studio 17 2022" -A x64
cmake --build build\cmake --config Release
rmdir /s /q build\cmake
```

构建会在仓库根目录生成完整部署包：

```
build\
  mcp_bridge.dp64
  x64dbg-mcp\
    config.json
    server.py
    bridge_client.py
    bridge_commands.py
    agent_tools.py
    requirements.txt
    web\
      health.html
```

`build.bat` 会自动删除 `.lib`、`.exp`、`.pdb`、`.obj` 等中间产物。CMake 示例中 `build\cmake` 是临时生成目录，构建成功后可以删除；最终部署文件仍保留在根 `build`。

### 2. 安装 Python 依赖

```bash
cd C:\path\to\x64dbg-mcp\mcp-server
pip install -r requirements.txt
```

依赖清单 (`requirements.txt`)：

```
mcp>=1.0.0
```

### 3. 部署插件

将 `mcp_bridge.dp64` 放到 x64dbg 的插件目录，并放置 `x64dbg-mcp` 配置目录：

```
C:\path\to\x64dbg\release\x64\plugins\
  mcp_bridge.dp64
  x64dbg-mcp\
    config.json
    server.py
    bridge_client.py
    bridge_commands.py
    agent_tools.py
    requirements.txt
    web\
      health.html
```

仓库中的源码来源：

```
bridge-plugin\                     ← 编译为 build\mcp_bridge.dp64
  bridge_plugin.h                 共享声明——extern全局变量、结构体、函数原型
  bridge_plugin.cpp               插件生命周期 + 命令分发表 + process_request
  util.cpp                        hex编解码、log、json辅助函数
  commands.cpp                    全部42个命令处理器 + 断点条件辅助函数
  http_server.cpp                 HTTP服务器——socket绑定、accept循环、请求路由
  broker.cpp                      Broker管理——配置、进程启动、健康检查、watchdog
  instance_file.cpp               临时目录实例文件读写
  protocol.h                      命令名常量（与 bridge_commands.py 保持一致）
  build.bat                       VS编译脚本（入口）
  CMakeLists.txt                  CMake编译配置

mcp-server\                        ← 复制到 build\x64dbg-mcp\
  config.json                     Broker/插件配置——broker地址、Python路径、watchdog
  server.py                       MCP服务端——broker模式（HTTP）或stdio模式（MCP客户端）
  bridge_client.py                HTTP客户端——连接broker或直连插件实例
  bridge_commands.py              桥命令SDK——42个内部原子操作（不暴露给MCP）
  agent_tools.py                  Agent工具层——21个意图级MCP工具
  tool_registry.py                旧版工具映射（保留参考，不再注册到MCP）
  requirements.txt                唯一依赖：mcp>=1.0.0
  web\health.html                 Broker健康状态可视化页面
```

`build` 由 `build.bat` 或 CMake 从 `bridge-plugin`（编译为 `mcp_bridge.dp64`）和 `mcp-server`（复制到 `x64dbg-mcp\`）生成。部署时应整体使用这两个产物。

`config.json` 中的 `server_script` 默认是相对路径 `server.py`，C 插件会按 `x64dbg\plugins\x64dbg-mcp` 目录解析。`server.py --broker` 模式只启动 HTTP broker；作为 MCP 客户端入口运行时才会加载 `mcp` 包。

重启 x64dbg，插件加载后会在 **Plugins 菜单** 中显示 `MCP Bridge Plugin`，其下有两个菜单项：

- **启动MCP服务器** — 启动 HTTP 监听，连接 broker，注册 session
- **关闭MCP服务器** — 断开 session，停止 HTTP，清理资源

插件加载后不会自动启动任何网络服务，所有日志输出到 x64dbg 的 Log 窗口。

### 4. 启动与连接

1. 启动 x64dbg，载入调试目标
2. 在菜单栏点击 **Plugins → MCP Bridge Plugin → 启动MCP服务器**
3. 插件自动启动 broker（`x64dbg-mcp\server.py --broker`），broker 监听 `http://127.0.0.1:21463`
4. 配置 MCP 客户端连接 broker

MCP 客户端配置使用 URL：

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

`http://127.0.0.1:21463` 同时提供 MCP Streamable HTTP、`/health` 可视化页面、`/api/health` watchdog JSON，以及兼容用的 `/{alias}/rpc` broker 路由。

### 5. 使用

1. 启动 x64dbg，载入调试目标
2. 点击 Plugins → MCP Bridge Plugin → 启动MCP服务器
3. 连接 MCP 客户端，开始通过 AI 控制调试器
4. 调试结束后点击 关闭MCP服务器 断开连接

## Broker 与实例发现

插件会启动/复用 broker：

```
http://127.0.0.1:21463/health
http://127.0.0.1:21463/api/health
http://127.0.0.1:21463/api/instances
http://127.0.0.1:21463/api/sessions
```

每个 x64dbg 插件实例也会启动一个 HTTP server，并在临时目录写入实例文件：

```
%TEMP%\x64dbg-mcp\instances\<x64dbg_pid>.json
```

文件中包含 `pid`、`port`、`url`、`state` 和 `target_hint`。打开文件或 attach 进程后，插件会向 broker 注册 active session；stop/detach 后注销 session。Broker 会分配 alias，例如 `A`、`B`，并支持 `POST http://127.0.0.1:21463/A/rpc`。

如果只打开一个 x64dbg 实例，Python MCP server 会自动连接。如果同时打开多个实例，需要在 MCP 配置中指定目标：

```json
{
  "env": {
    "X64DBG_MCP_PORT": "21464"
  }
}
```

也可以直接指定完整 URL：

```json
{
  "env": {
    "X64DBG_MCP_URL": "http://127.0.0.1:21464"
  }
}
```

## Agent 工具列表 (21)

### 定位

| 工具 | 说明 | Token |
|------|------|-------|
| `state` | 完整调试上下文——状态、全部寄存器(去零XMM)、反汇编、调用栈、线程摘要、断点列表 | ~1000 |

### 移动

| 工具 | 说明 |
|------|------|
| `step_into` | 单步进入，返回 diff + 命中断点时自动返回完整 state |
| `step_over` | 单步跳过，返回 diff + 命中断点时自动返回完整 state |
| `step_out` | 执行到当前函数返回，返回 diff + 命中断点时自动返回完整 state |
| `go_to` | 设临时断点并运行到目标地址，返回 diff + 命中/未命中 + 命中断点时自动返回完整 state |
| `run` | 继续运行，停在断点/异常/退出处，自动返回完整 state |

### 检查

| 工具 | 说明 |
|------|------|
| `examine` | 检查地址内容——自动识别代码/字符串/数据，返回对应格式 |
| `stack` | 调用栈（精简版，每帧仅返回地址+符号+模块） |
| `xrefs` | 交叉引用——谁调用了/引用了这个地址，每条标注指令文本 |
| `info` | 地址元数据——模块、标签、注释、函数边界、内存页权限 |

### 修改

| 工具 | 说明 |
|------|------|
| `set` | 设置寄存器值或 EIP/RIP（自动判断类型） |
| `patch` | 写入汇编指令或原始字节，自动保存旧值到撤销栈 |
| `undo` | 撤销最近一次 patch，恢复原始字节 |
| `breakpoint` | 统一断点管理：action=set/delete/toggle/list/condition |

### 搜索

| 工具 | 说明 |
|------|------|
| `search` | 统一搜索：find=bytes(hex字节) 或 find=string(文本)，结果自带上下文 |
| `symbols` | 跨模块模糊搜索函数/符号名 |
| `strings` | 列出模块或地址范围内的可读字符串 |

### 查询

| 工具 | 说明 |
|------|------|
| `evaluate` | 求值 x64dbg 表达式——寄存器、内存引用、算术、符号 |
| `labels` | 列出所有用户自定义标签 |
| `comments` | 列出所有用户自定义注释 |

### 命令

| 工具 | 说明 |
|------|------|
| `cmd_exec` | 直接执行 x64dbg 控制台命令（仅用于以上工具无法覆盖的场景） |

## 条件断点

使用 `breakpoint` 工具的统一接口：

```
# 设置带条件的断点
breakpoint action="set" addr="0x7FFC91037160" condition="rcx==0x1234"

# 设置带多条件的断点（全部成立才停下）
breakpoint action="set" addr="0x7FFC91037160" conditions='["rcx!=0","rdx!=0","byte:[rcx]==0x4D"]' op="and"

# 设置带多条件的断点（任一成立就停下）
breakpoint action="set" addr="0x7FFC91037160" conditions='["rcx==0x1234","rdx==0x5678"]' op="or"

# 给已有断点设条件
breakpoint action="condition" addr="0x7FFC91037160" condition="byte:[rcx]==0x4D"

# 列出所有断点
breakpoint action="list"

# 删除断点
breakpoint action="delete" addr="0x7FFC91037160"

# 切换启用/禁用
breakpoint action="toggle" addr="0x7FFC91037160"

# 带硬件断点
breakpoint action="set" addr="0x7FFC91037160" type="hardware" hw_type="write" hw_size="dword"
```

表达式结果非 0 时停下，结果为 0 时由 x64dbg 自己继续执行。条件可引用寄存器、内存、算术表达式和 x64dbg 支持的表达式函数。支持断点类型：`normal`(默认)、`hardware`(需指定 hw_type/hw_size)、`memory`。

## 设计要点

- **意图驱动工具**——Agent 工具回答 LLM 的调试意图(如 "看看这个地址是什么")，而非暴露底层 API("read_memory + disassemble + get_string + get_label")
- **全链路十六进制字符串**——无 JSON 整数传递，任意 MCP 客户端（JavaScript / Python / C++）零精度丢失
- **自动类型检测**——`examine` 工具自动判断地址内容是代码/字符串/数据，LLM 无需猜测该用哪个工具
- **自动求值内存操作数**——`state` 反汇编行的内存引用（如 `ds:[0x...]`、`[rsp+0x18]`）自动标注解析值，LLM 无需手动计算
- **操作返回变化摘要**——`step_into`/`step_over` 自动 diff 寄存器，标注哪些寄存器变了、从哪变到哪
- **断点自动感知**——移动工具命中启用的断点时自动返回完整调试上下文（state），无需手动调用
- **内置撤销**——`patch` 自动保存旧值，`undo` 一键恢复
- **状态前置检查**——需要暂停状态的工具自动检测，运行中调用返回 `DEBUGGER_RUNNING`(可操作：先暂停)、已停止返回 `DEBUGGER_STOPPED`
- **Token 优化**——XMM 全零寄存器不返回、调用栈去冗余嵌套、flags 只传 bitfield
- **统一参数命名**——数量类参数统一用 `count`；地址类统一用 `addr`；模块标识统一用 `module`
- **C 插件 + localhost HTTP**——支持多个 x64dbg 实例按端口区分，直接访问 x64dbg Bridge API
- **菜单控制启停**——插件加载后不自动启动；通过 Plugins 菜单手动启动/关闭 MCP 服务，无 CMD 窗口
- **Broker health 页面**——`/health` 返回可视化 HTML，`/api/health` 返回 watchdog 使用的 JSON
- **插件 watchdog**——C 插件定期检查 broker，不可用时尝试重启，连续失败后弹窗提醒

## 错误码

| 错误码 | 含义 | LLM 应如何纠正 |
|--------|------|---------------|
| `DEBUGGER_RUNNING` | 调试器正在运行 | 先调用 `breakpoint`/`run` 让目标停下 |
| `DEBUGGER_STOPPED` | 没有调试目标 | 提示用户在 x64dbg 中加载可执行文件 |
| `INVALID_ADDRESS` | 地址不可读 | 检查地址是否正确，或该地址是否在已分配内存范围内 |
| `INVALID_PARAM` | 参数格式或值不正确 | 检查参数格式和取值 |
| `NOT_FOUND` | 搜索未找到匹配项 | 尝试不同搜索词或扩大搜索范围 |
| `TOOL_TIMEOUT` | 操作超时 | 检查调试器状态，增加超时或重试 |
| `MISSING_PARAM` | 缺少必填参数 | 补充缺少的参数 |
| `BRIDGE_UNAVAILABLE` | x64dbg 桥接不可用 | 确认 x64dbg 已启动并加载了 MCP 插件 |

## 依赖

- Windows 10/11 x64
- x64dbg（2024 及以后版本）
- Python 3.10+，安装 `mcp`
- Visual Studio 2022 Build Tools（编译插件用）
