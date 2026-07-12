# x64dbg-mcp

x64dbg MCP Server——通过 MCP 协议让 AI Agent 操作本机 x64dbg 调试器。

## 架构

```
AI Agent (MCP 客户端)
    │  MCP Streamable HTTP :21463 或 stdio
    ▼
Python Agent 工具层 (agent_tools/)  ← 25 个意图级工具
    │  组合调用
    ▼
Python 桥命令 SDK (bridge_commands.py)  ← 38 个内部原子操作
    │  HTTP localhost:21463 (broker) 或 :21464-21564 (直连)
    ▼
C++ 桥接插件 (mcp_bridge.dp64)
    │  x64dbg Bridge API
    ▼
x64dbg 调试引擎
```

**两层设计**：
- **Agent 工具层**（暴露给 LLM）：25 个意图驱动的工具（`status`、`pause`、`state`、`module_summary`、`analyze_function` 等），每个回答 LLM 的一个具体调试/逆向问题
- **桥命令 SDK**（内部，不暴露）：38 个原子操作函数（`read_memory`、`get_registers`、`disassemble` 等），仅供 Agent 工具层组合编织

地址在全链路以十六进制字符串传递，PID、generation 和 event counter 使用规范十进制字符串，任意 MCP 客户端均不会发生整数精度丢失。插件默认只监听 `127.0.0.1`，从 `21464` 开始自动选择可用端口。Broker 默认监听 `127.0.0.1:21463`，`/health` 提供可视化状态页，`/api/health` 提供 watchdog JSON 状态。

## 结果合同与 LLM 分工

- MCP 层负责地址规范化、进制/数量解析、范围计算、读取覆盖、来源绑定和变更读回验证；LLM 不应自行修正这些确定性结果。
- 每个工具返回结构化 `ok/data/error`，并区分直接 `observations`、可复算 `derivations`、规则命中 `signals` 和 `limitations`。LLM 只基于这些证据提出语义假设，并说明置信度与限制。
- 当前交付只支持一个明确的活动目标。Broker 保留实例发现、alias 和原始 RPC 路由，但 MCP 层没有 session 选择/切换工具；多 session 行为已延期。
- `DbgXrefGet` 无法区分“没有记录”和内部失败。空 xref 集合必须返回 `partial=true` 和 `EMPTY_UNVERIFIED`，不能表述为“没有 xrefs”。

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
    agent_tools\
      __init__.py
      definitions.py
      dispatch.py
      common.py
      state.py
      movement.py
      analysis.py
      examine.py
      modify.py
      discover.py
      query.py
    requirements.txt
    web\
      health.html
```

`build.bat` 会把 `.obj`、`.lib`、`.exp`、`.pdb` 等编译中间产物放到 `build\intermediate\`，编译成功后自动删除该目录，并清理组包目录里的 `__pycache__`。CMake 示例中 `build\cmake` 是临时生成目录，构建成功后可以删除；最终部署文件仍保留在根 `build`。

### 2. 安装 Python 依赖

```bash
cd C:\path\to\x64dbg-mcp\mcp-server
pip install -r requirements.txt
```

依赖清单 (`requirements.txt`)：

```
mcp>=1.28.0,<1.29.0
jsonschema>=4.25.1,<5.0.0
```

构建脚本只复制依赖清单，不会安装 Python 包；源码环境和最终部署环境都必须安装该固定范围。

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
    agent_tools\
      __init__.py
      definitions.py
      dispatch.py
      common.py
      state.py
      movement.py
      analysis.py
      examine.py
      modify.py
      discover.py
      query.py
    requirements.txt
    web\
      health.html
```

仓库中的源码来源：

```
bridge-plugin\                     ← 编译为 build\mcp_bridge.dp64
  include\
    bridge_plugin.h               共享声明——extern全局变量、结构体、函数原型
    protocol.h                    命令名常量（与 bridge_commands.py 保持一致）
  src\
    plugin.cpp                    插件生命周期、菜单回调、x64dbg导出入口
    dispatch.cpp                  命令分发表 + process_request
    common\
      util.cpp                    hex编解码、log、json辅助函数
    transport\
      http_server.cpp             HTTP服务器——socket绑定、accept循环、请求路由
      broker.cpp                  Broker管理——配置、进程启动、健康检查、watchdog
      instance_file.cpp           临时目录实例文件读写
    commands\
      memory.cpp                  内存读写、内存图
      registers.cpp               寄存器、表达式求值
      debug.cpp                   调试状态、run/pause/stop/step primitives
      disasm.cpp                  反汇编、汇编
      breakpoints.cpp             断点 primitives、条件字段读写
      modules.cpp                 模块、导入、导出
      symbols.cpp                 符号、函数范围、交叉引用
      metadata.cpp                标签、注释枚举/读写
      threads.cpp                 调用栈、线程
      raw.cpp                     cmd_exec（内部 primitive，不暴露给 LLM）
  BACKEND_REFACTOR.md             C++后端原子化与后续迁移计划
  build.bat                       VS编译脚本（入口）
  CMakeLists.txt                  CMake编译配置

mcp-server\                        ← 复制到 build\x64dbg-mcp\
  config.json                     Broker/插件配置——broker地址、Python路径、watchdog
  server.py                       MCP服务端——broker模式（HTTP）或stdio模式（MCP客户端）
  bridge_client.py                HTTP客户端——连接broker或直连插件实例
  bridge_commands.py              桥命令SDK——38个内部原子操作（不暴露给MCP）
  agent_tools\                    Agent工具层——25个意图级MCP工具
    __init__.py                   对外导出 get_tools/execute_agent_tool/is_agent_tool
    definitions.py                MCP 工具 schema
    dispatch.py                   工具名到 handler 的映射
    common.py                     响应、参数、地址/字节、状态与解析辅助
    state.py                      status / pause / state
    movement.py                   step_into / step_over / step_out / go_to / run
    analysis.py                   module_summary / analyze_function / current_call_args
    examine.py                    examine / stack / xrefs / info
    modify.py                     set / patch / undo / breakpoint
    discover.py                   search / symbols / strings
    query.py                      evaluate / labels / comments
  requirements.txt                运行时依赖：mcp 与 jsonschema 的固定兼容范围
  web\health.html                 Broker健康状态可视化页面

mcp-server\tool_registry.py 是旧版工具映射，仅在源码中保留参考，不会复制到 `build\x64dbg-mcp\`；构建脚本会在组包时删除历史残留的 `tool_registry.py`、旧版 `agent_tools.py` 和 Python `__pycache__` 缓存目录。
```

`build` 由 `build.bat` 或 CMake 从 `bridge-plugin`（编译为 `mcp_bridge.dp64`）和 `mcp-server`（复制到 `x64dbg-mcp\`）生成。部署时应整体使用这两个产物。

C++ 后端已完成 `BACKEND_REFACTOR.md` 的 primitive 化：文件按领域拆分，C++ 只保留基础 x64dbg 操作。`run_to`、`set_eip`、`get_string`、`find_string`、`find_bytes`、`append_breakpoint_condition`、`set_bp_filter` 已从 C++ 协议、dispatch、头文件和 Python SDK 中移除；等待、搜索、字符串解码、条件组合、临时断点和 undo 由 `agent_tools/` 组合完成。

### C++ primitive 命令边界

`bridge-plugin` 当前只注册以下 38 个内部命令：

| 分组 | 命令 |
|------|------|
| Memory | `read_memory`, `write_memory`, `get_memory_map` |
| Registers | `get_registers`, `set_register`, `evaluate` |
| Debug control | `get_debug_state`, `run`, `pause`, `stop`, `step_in`, `step_over`, `step_out` |
| Disassembly | `disassemble`, `assemble` |
| Breakpoints | `get_breakpoints`, `set_breakpoint`, `delete_breakpoint`, `toggle_breakpoint`, `get_breakpoint_condition`, `set_breakpoint_condition`, `clear_breakpoint_condition` |
| Modules/symbols | `get_modules`, `get_module_info`, `get_symbols`, `get_function_info`, `get_xrefs` |
| Runtime views | `get_call_stack`, `get_threads` |
| Metadata | `get_label`, `set_label`, `get_comment`, `set_comment`, `enum_labels`, `enum_comments`, `enum_imports`, `enum_exports` |
| Raw internal | `cmd_exec`（SDK/插件内部保留，不在 MCP Agent 工具层暴露） |

关键契约：

- C++ 地址参数只接受 `0x...` 十六进制字符串，不再接受 JSON integer 地址。
- `read_memory` 单次最多读取 64KB；大范围搜索由 Python 分块读取。
- `write_memory` 校验 hex 字节串，写失败返回 `WRITE_FAILED`。
- `assemble` 支持 `write=false` dry-run，返回机器码 `bytes` 和 `size`，供 Python `patch` 精确保存 undo 字节。
- `run`/`step_*` 只发起调试命令，不在 C++ 等待；Python 负责 poll、diff 和摘要。
- `set_breakpoint_condition` 只接受最终 `condition` 字符串；多条件拼接在 Python 完成。

`config.json` 中的 `server_script` 默认是相对路径 `server.py`，C++ 插件会按 `x64dbg\plugins\x64dbg-mcp` 目录解析。`python server.py --broker` 同时提供 Streamable HTTP MCP、健康检查和 broker 路由；不带 `--broker` 时运行 stdio MCP，并由 `BridgeClient` 连接一个插件实例。插件创建的 broker 受 x64dbg 生命周期管理：菜单关闭会保留它供再次启动复用，插件卸载或 x64dbg 退出时才会结束该进程。

重启 x64dbg，插件加载后会在 **Plugins 菜单** 中显示 `MCP Bridge Plugin`，其下有两个菜单项：

- **启动MCP服务器** — 启动 HTTP 监听，连接 broker，注册 session
- **关闭MCP服务器** — 断开 session 并停止插件 HTTP；保留插件拥有的 broker 供再次启动复用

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

插件只会启动或复用自己创建且身份完全匹配的 broker：

```
http://127.0.0.1:21463/health
http://127.0.0.1:21463/api/health
http://127.0.0.1:21463/api/instances
http://127.0.0.1:21463/api/sessions
```

如果配置端口已被其他进程占用，插件不会复用或终止该进程，也不会自动选择其他端口。请选择未占用端口，并同步修改 `x64dbg\plugins\x64dbg-mcp\config.json` 的 `broker_url` 与 Agent MCP URL；Codex 对应 `%USERPROFILE%\.codex\config.toml` 的 `[mcp_servers.x64dbg].url`。随后重启 x64dbg 和 MCP 客户端。

每个 x64dbg 插件实例也会启动一个 HTTP server，并在临时目录写入实例文件：

```
%TEMP%\x64dbg-mcp\instances\<x64dbg_pid>.json
```

文件中包含 `pid`、`port`、`url`、`state` 和 `target_hint`。打开文件或 attach 进程后，插件会向 broker 注册 active session；stop/detach 后注销 session。Broker 会分配 alias，例如 `A`、`B`，并保留 `POST http://127.0.0.1:21463/A/rpc` 原始 bridge RPC 路由。该路由不是独立的 MCP Streamable HTTP endpoint。

当前 MCP 调用只在恰好一个 active session 时自动路由；同时存在多个 session 时会拒绝猜测目标。尚未提供 MCP session 列表、选择或切换工具。需要使用多个实例时，应分别启动 stdio `python server.py`，并用以下环境变量将每个进程固定到一个插件端口：

```json
{
  "env": {
    "X64DBG_MCP_PORT": "21464"
  }
}
```

也可以为该 stdio 进程直接指定完整 URL：

```json
{
  "env": {
    "X64DBG_MCP_URL": "http://127.0.0.1:21464"
  }
}
```

这些环境变量不改变 `http://127.0.0.1:21463` 的 MCP 路由选择；本版本的统一验收使用单一 active session。

## 开发验证

从仓库根目录执行：

```powershell
python -m unittest discover -s mcp-server\tests -p "test_*.py"
python -m compileall -q mcp-server
python -c "import sys; sys.path.insert(0, 'mcp-server'); from agent_tools import get_tools; from jsonschema.validators import validator_for; tools=get_tools(); [validator_for(s).check_schema(s) for t in tools for s in (t.inputSchema, t.outputSchema)]; print(f'{len(tools)} tools / {len(tools) * 2} schemas OK')"
python -m pip check
```

当前 discovery 基线为 167 项测试；schema 命令应输出 `25 tools / 50 schemas OK`。真机验证仍需将最终 `build\mcp_bridge.dp64` 和 `build\x64dbg-mcp\` 一起部署到 x64dbg。

## Agent 工具列表 (25)

### 定位与恢复

| 工具 | 说明 | Token |
|------|------|-------|
| `status` | 轻量状态探测——无需暂停，返回 running/paused/stopped、当前 IP（可用时）、模块/线程/断点数量和下一步建议 | ~300 |
| `pause` | 暂停正在运行的 debuggee，等待进入 paused 后返回紧凑 state；用于从 `DEBUGGER_RUNNING` 自恢复 | ~800 |
| `state` | 完整调试上下文——状态、通用寄存器/flags、非零 XMM、反汇编、调用栈、线程摘要、断点列表 | ~1000 |

### 移动

| 工具 | 说明 |
|------|------|
| `step_into` | 单步进入，等待 x64dbg 异步 step 完成后返回 diff；如果 IP 未推进会给出 warning，命中断点时自动返回完整 state |
| `step_over` | 单步跳过，等待 x64dbg 异步 step 完成后返回 diff；命中断点时自动返回完整 state |
| `step_out` | 执行到当前函数返回；如果底层先停在 `ret`，Agent 层会补执行 RET 并校验 caller 地址 |
| `go_to` | 设临时断点并运行到目标地址，返回 diff + 命中/未命中 + 命中断点时自动返回完整 state |
| `run` | 继续运行；启动早期可停在入口点，入口点之后停在断点/异常/退出/人工暂停处并返回完整 state 和 `stop_reason`，等待超时只返回 `state=running,timed_out=true`，不会暂停 debuggee |

### 检查

| 工具 | 说明 |
|------|------|
| `examine` | 检查地址内容——自动识别代码/字符串/数据，返回对应格式 |
| `stack` | 调用栈（精简版，每帧仅返回地址+符号+模块） |
| `xrefs` | 返回已记录交叉引用并尽力补充模块/指令；空集合标记 `partial + EMPTY_UNVERIFIED`，不等同于“没有引用” |
| `info` | 地址元数据——模块、标签、注释、函数边界、内存页权限 |

### 逆向分析

| 工具 | 说明 |
|------|------|
| `module_summary` | 模块信息、imports/exports（枚举失败时从 symbols fallback）、符号数量、字符串样本、可执行/RWX 页、API 规则信号、证据和下一步 |
| `analyze_function` | 函数证据摘要——边界来源/覆盖范围、结构化调用目标、字符串引用、xref 样本、当前调用参数、规则信号和限制 |
| `current_call_args` | 按 Win64 调用约定解释当前 RCX/RDX/R8/R9 和栈参数；当前指令非 CALL 时返回寄存器/栈快照 warning |

### 修改

| 工具 | 说明 |
|------|------|
| `set` | 用 x64dbg 表达式设置寄存器（含 EIP/RIP），成功前独立读回校验 |
| `patch` | 写入一条汇编、原始字节或 NOP 序列；成功前读回校验并维护目标绑定的撤销记录 |
| `undo` | 撤销最近一次 patch，恢复原始字节 |
| `breakpoint` | 统一断点管理：action=set/delete/toggle/list/condition/clear_all |

### 搜索

| 工具 | 说明 |
|------|------|
| `search` | 统一搜索：find=bytes(hex字节) 或 find=string(文本)，结果自带上下文 |
| `symbols` | 跨模块按大小写不敏感子串搜索函数/符号名，最多返回 50 项 |
| `strings` | 扫描完整模块或显式地址范围内的 ASCII/UTF-16LE 字符串，返回覆盖、歧义和分页信息 |

### 查询

| 工具 | 说明 |
|------|------|
| `evaluate` | 求值 x64dbg 表达式——寄存器、内存引用、算术、符号 |
| `labels` | 列出所有用户自定义标签 |
| `comments` | 列出所有用户自定义注释 |

### LLM 暴露层删减

`cmd_exec` 已从 Agent 工具列表移除。它仍作为 C++/Python SDK 的内部 primitive 保留，但不再暴露给 LLM，避免模型绕过意图级工具直接执行任意 x64dbg 控制台命令。`tool_registry.py` 也是废弃参考文件，不再列出 `cmd_exec`。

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

# 清空所有软件断点（内部使用 x64dbg bpc 并验证）
breakpoint action="clear_all"

# 带硬件断点
breakpoint action="set" addr="0x7FFC91037160" type="hardware" hw_type="write" hw_size="dword"
```

表达式结果非 0 时停下，结果为 0 时由 x64dbg 自己继续执行。条件可引用寄存器、内存、算术表达式和 x64dbg 支持的表达式函数。支持断点类型：`normal`(默认)、`hardware`(需指定 hw_type/hw_size)、`memory`。

## 设计要点

- **意图驱动工具**——Agent 工具回答 LLM 的调试意图(如 "看看这个地址是什么")，而非暴露底层 API("read_memory + disassemble + get_label")
- **LLM 自恢复**——`status` 可在任意状态探测会话；`pause` 让模型遇到 `DEBUGGER_RUNNING` 后能自行拉回 paused 状态
- **逆向证据摘要**——`module_summary` 聚合 imports/exports/strings/可执行页和精确名称规则信号；`analyze_function` 聚合结构化指令事实、边界覆盖、xref 限制和证据，不直接宣称程序行为
- **机器可读推进字段**——任务级工具返回 `findings`、`evidence`、`next_actions`、`warnings`、`truncated`，让 LLM 能基于证据继续推进
- **字符串误报过滤**——指针解释默认不把可执行页机器码解码成字符串；严格过滤短 UTF-16 随机文本，降低乱码对逆向判断的干扰
- **C++ 后端 primitive 化**——C++ 只做基础 x64dbg 操作；等待、搜索、字符串解码、临时断点、条件组合和撤销逻辑都在 Python Agent 层完成
- **全链路地址字符串**——地址以规范 `0x...` 字符串跨 JSON 边界传递；数量参数在 MCP schema 中也是字符串，避免客户端数值精度丢失
- **自动类型检测**——`examine` 工具自动判断地址内容是代码/字符串/数据，LLM 无需猜测该用哪个工具
- **自动求值内存操作数**——`state` 反汇编行的内存引用（如 `ds:[0x...]`、`[rsp+0x18]`）自动标注解析值，LLM 无需手动计算
- **操作返回变化摘要**——`step_into`/`step_over` 自动 diff 寄存器，标注哪些寄存器变了、从哪变到哪
- **移动工具稳定等待**——`step_into`/`step_over` 会等待 x64dbg 异步 step 完成，避免刚发命令后读取到旧 RIP；未推进时返回 warning
- **真正 step out 语义**——`step_out` 若先停在当前函数 `ret`，会继续执行 RET 并校验栈上返回地址，尽量返回 caller 上下文
- **run 不误停目标**——`run(timeout_ms)` 的 timeout 只限制 MCP 等待时间；启动早期允许停在程序入口点，入口点之后应继续到断点/异常/退出/人工暂停；超时时 debuggee 仍保持运行，并返回 `stop_reason=wait_timeout`
- **断点自动感知**——移动工具命中启用的断点时自动返回完整调试上下文（state），无需手动调用
- **内置撤销**——`patch` 按实际写入长度保存旧字节，`undo` 只恢复对应字节范围
- **危险入口降级**——`cmd_exec` 只保留为内部 primitive，不暴露给 LLM；常规操作必须走意图级工具
- **显式桥边界限制**——`read_memory` 单次最多读取 64KB；大范围搜索和字符串枚举由 Python 分块扫描
- **结构化桥错误**——C++ 桥错误返回 `{code,message}`，Python 层再映射成 LLM 可操作错误
- **状态前置检查**——需要暂停状态的工具自动检测，运行中调用返回 `DEBUGGER_RUNNING`(可操作：调用 `pause`)、已停止返回 `DEBUGGER_STOPPED`
- **Token 优化**——XMM 全零寄存器不返回、调用栈去冗余嵌套、flags 只传 bitfield；大结果返回 `truncated`
- **统一参数命名**——数量类参数统一用 `count`；地址类统一用 `addr`；模块标识统一用 `module`
- **C++ 插件 + localhost HTTP**——插件实例按端口区分；当前 MCP 交付只自动路由一个明确的 active session
- **菜单控制启停**——插件加载后不自动启动；通过 Plugins 菜单手动启动/关闭 MCP 服务，无 CMD 窗口
- **Broker health 页面**——`/health` 返回可视化 HTML，`/api/health` 返回 watchdog 使用的 JSON
- **插件 watchdog**——C++ 插件定期验证 owned broker 身份；端口冲突时停止重试并保留占用进程，避免重复提示或误终止

## 错误码

| 错误码 | 含义 | LLM 应如何纠正 |
|--------|------|---------------|
| `DEBUGGER_RUNNING` | 调试器正在运行 | 先调用 `pause`，进入 paused 后重试原工具 |
| `DEBUGGER_STOPPED` | 没有调试目标 | 提示用户在 x64dbg 中加载可执行文件 |
| `INVALID_ADDRESS` | 地址不可读 | 检查地址是否正确，或该地址是否在已分配内存范围内 |
| `INVALID_PARAM` | 参数格式或值不正确 | 检查参数格式和取值 |
| `READ_FAILED` | 读取内存失败 | 检查地址、内存页权限或减小读取范围 |
| `WRITE_FAILED` | 写入内存失败 | 检查地址是否可写、写入字节是否合法 |
| `COMMAND_FAILED` | x64dbg 命令执行失败 | 检查调试器状态、命令参数或目标地址 |
| `NOT_FOUND` | 搜索未找到匹配项 | 尝试不同搜索词或扩大搜索范围 |
| `RESPONSE_TOO_LARGE` | 桥响应超过限制 | 减小读取大小或使用分块工具 |
| `TOOL_TIMEOUT` | 操作超时 | 检查调试器状态，增加超时或重试 |
| `MISSING_PARAM` | 缺少必填参数 | 补充缺少的参数 |
| `BRIDGE_UNAVAILABLE` | x64dbg 桥接不可用 | 确认 x64dbg 已启动并加载了 MCP 插件 |

## 依赖

- Windows 10/11 x64
- x64dbg（2024 及以后版本）
- Python 3.10+，安装 `mcp>=1.28.0,<1.29.0` 和 `jsonschema>=4.25.1,<5.0.0`
- Visual Studio 2022 Build Tools（编译插件用）
