"""
Agent tools for x64dbg MCP — the only tools exposed to the LLM.
Every tool answers one debugging intent by composing internal bridge primitives.
"""
from __future__ import annotations

import json
import time
from copy import deepcopy
from typing import Any, Callable

from mcp.types import Tool

from bridge_commands import (
    BridgeCall, read_memory, write_memory, get_memory_map,
    disassemble, get_registers, set_register,
    get_debug_state, debug_run, debug_pause, debug_stop,
    debug_step_in, debug_step_over, debug_step_out,
    get_breakpoints, set_breakpoint, delete_breakpoint, toggle_breakpoint,
    get_breakpoint_condition, set_breakpoint_condition, clear_breakpoint_condition,
    get_modules, get_module_info, get_symbols, evaluate,
    get_call_stack, get_label, set_label, get_comment, set_comment,
    assemble, get_string, find_string, find_bytes,
    run_to, set_eip, get_function_info, get_xrefs,
    get_threads, enum_labels, enum_comments, enum_imports, enum_exports,
    cmd_exec,
)

# ── Tool definitions ────────────────────────────────────────────────

ADDRESS_HELP = "Hex address string (e.g. '0x7FF642030338')."
ADDRESS_REQ = "Hex address string (e.g. '0x7FF642030338'). Required."

AGENT_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (

    # ── Orient ──────────────────────────────────────────────────────

    {
        "name": "state",
        "description": (
            "Get full debug context: state, registers (non-zero XMM only), disassembly at IP, "
            "call stack (top 5 with symbol only), thread summary, and breakpoint list. "
            "~800-1200 tokens. "
            "Use when you need to understand the complete situation before making a decision. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "disasm_count": {
                    "type": "string", "default": "12",
                    "description": "Instructions to disassemble at IP.",
                },
                "stack_frames": {
                    "type": "string", "default": "5",
                    "description": "Call stack frames to include.",
                },
                "include_threads": {"type": "boolean", "default": True},
                "include_breakpoints": {"type": "boolean", "default": True},
            },
        },
    },

    # ── Navigate ────────────────────────────────────────────────────

    {
        "name": "step_into",
        "description": (
            "Step into the next instruction, then return state with changed registers highlighted. "
            "Use for instruction-level tracing when you need to enter CALL instructions. "
            "After a RET, this may land in calling code. "
            "Use step_over if you don't want to enter calls. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_disasm": {
                    "type": "boolean", "default": True,
                    "description": "Include disassembly at new IP.",
                },
                "watch_addrs": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Memory addresses to snapshot and diff after stepping (8 bytes each).",
                },
            },
        },
    },
    {
        "name": "step_over",
        "description": (
            "Step over the next instruction — CALLs are executed without entering, "
            "then return state with changed registers highlighted. "
            "Use when you want to skip into function internals. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_disasm": {
                    "type": "boolean", "default": True,
                    "description": "Include disassembly at new IP.",
                },
                "watch_addrs": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Memory addresses to snapshot and diff after stepping (8 bytes each).",
                },
            },
        },
    },
    {
        "name": "step_out",
        "description": (
            "Execute until the current function returns, then return context at the call site. "
            "Use when you're done analyzing a function and want to go back to the caller. "
            "If already in the top-level function, the debugger will keep running. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "include_disasm": {
                    "type": "boolean", "default": True,
                    "description": "Include disassembly at return site.",
                },
                "watch_addrs": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Memory addresses to snapshot and diff after stepping (8 bytes each).",
                },
            },
        },
    },
    {
        "name": "go_to",
        "description": (
            "Set a temporary one-shot breakpoint at addr and continue execution. "
            "Returns state when the breakpoint is hit. The temporary breakpoint is auto-deleted. "
            "Use to jump to a specific location for analysis. "
            "Times out after 30 seconds if not hit; returns current state then. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": ADDRESS_REQ},
                "watch_addrs": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Memory addresses to snapshot and diff after arriving (8 bytes each).",
                },
            },
            "required": ["addr"],
        },
    },
    {
        "name": "run",
        "description": (
            "Continue execution. Stops when a breakpoint, exception, or exit occurs. "
            "Returns context at the stop location. "
            "Use after setting breakpoints with the breakpoint tool. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout_ms": {
                    "type": "string", "default": "30000",
                    "description": "Max wait time in milliseconds.",
                },
            },
        },
    },

    # ── Examine ─────────────────────────────────────────────────────

    {
        "name": "examine",
        "description": (
            "Examine memory at an address — auto-detects what's there and returns the right data. "
            "Code section → disassembly. Readable string → decoded text. "
            "Known function → function boundaries. Otherwise → hex+ASCII dump. "
            "Also returns module, label, and comment if available. "
            "Use whenever you want to know 'what is at address X?' without guessing which tool to call. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": ADDRESS_REQ},
                "size": {
                    "type": "string", "default": "256",
                    "description": "Bytes to read (for hex dump fallback).",
                },
            },
            "required": ["addr"],
        },
    },
    {
        "name": "stack",
        "description": (
            "Get call stack. Each frame returns only the return address, symbol name, and module "
            "— no redundant nested details. "
            "Use to understand the execution path to the current location. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "count": {
                    "type": "string", "default": "16",
                    "description": "Max frames to return.",
                },
            },
        },
    },
    {
        "name": "xrefs",
        "description": (
            "Get all cross-references to an address — who calls, jumps to, or uses this location. "
            "Each reference is annotated with module and instruction text. "
            "Use to find callers of a function or track data usage. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": ADDRESS_REQ},
            },
            "required": ["addr"],
        },
    },
    {
        "name": "info",
        "description": (
            "Get all metadata for an address: module (base+name+path), label, comment, "
            "enclosing function boundaries, and memory page permissions. No disassembly. "
            "Use to get a high-level understanding of what region an address belongs to. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": ADDRESS_REQ},
                "include_xrefs": {"type": "boolean", "default": False},
            },
            "required": ["addr"],
        },
    },

    # ── Modify ──────────────────────────────────────────────────────

    {
        "name": "set",
        "description": (
            "Set a register value or change the instruction pointer (EIP/RIP). "
            "Pass 'name' (register name), 'value' (new value as hex or decimal), "
            "and the tool auto-detects whether this is a register or EIP change. "
            "To change EIP specifically, use name='eip' or name='rip'. "
            "Returns old and new values. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "description": "Register name (rax, rip, eip...) or 'eip'/'rip' to set instruction pointer.",
                },
                "value": {
                    "type": "string",
                    "description": "New value — hex string (e.g. '0x1000') or decimal.",
                },
            },
            "required": ["name", "value"],
        },
    },
    {
        "name": "patch",
        "description": (
            "Write assembly instructions or raw hex bytes at an address. "
            "Accepts 'instruction' (assembly text like 'nop' or 'mov eax, 1'), "
            "'bytes' (hex like '90 90'), or 'nop_count' (number of NOP bytes to write). "
            "Auto-saves original bytes to the undo stack. Use undo to restore. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": ADDRESS_REQ},
                "instruction": {
                    "type": "string",
                    "description": "Assembly instruction to assemble and write (e.g. 'nop', 'xor eax, eax').",
                },
                "bytes": {
                    "type": "string",
                    "description": "Raw hex bytes to write (e.g. '90 90' or '9090').",
                },
                "nop_count": {
                    "type": "string",
                    "description": "Shortcut: write this many NOP (0x90) bytes at addr.",
                },
            },
            "required": ["addr"],
        },
    },
    {
        "name": "undo",
        "description": (
            "Undo the most recent patch at an address, restoring original bytes. "
            "Each address has its own undo history. Empty params undoes the most recent patch globally."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": "Optional: undo patch at this specific address."},
            },
        },
    },
    {
        "name": "breakpoint",
        "description": (
            "Unified breakpoint management. "
            "action='set' — set a breakpoint (optionally with condition). "
            "action='delete' — delete a breakpoint. "
            "action='toggle' — toggle enable/disable. "
            "action='list' — list all breakpoints (summary only). "
            "action='condition' — set a break condition expression. "
            "After set/delete/toggle/condition, auto-verifies by listing the breakpoint state. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["set", "delete", "toggle", "list", "condition"],
                    "description": "Breakpoint action to perform.",
                },
                "addr": {"type": "string", "description": "Address for set/delete/toggle/condition."},
                "type": {
                    "type": "string", "enum": ["normal", "hardware", "memory"],
                    "default": "normal",
                    "description": "Breakpoint type (for set).",
                },
                "condition": {
                    "type": "string",
                    "description": "x64dbg expression for conditional breakpoint (non-zero = break). For set/condition action.",
                },
                "conditions": {
                    "type": "array", "items": {"type": "string"},
                    "description": "Multiple x64dbg expressions combined for break condition. Use with op.",
                },
                "op": {
                    "type": "string", "enum": ["and", "or"], "default": "and",
                    "description": "How to combine conditions when using conditions array.",
                },
                "hw_type": {
                    "type": "string", "enum": ["access", "write", "execute"],
                    "default": "execute",
                    "description": "For hardware BP: access type.",
                },
                "hw_size": {
                    "type": "string", "enum": ["byte", "word", "dword", "qword"],
                    "default": "dword",
                    "description": "For hardware BP: size.",
                },
            },
            "required": ["action"],
        },
    },

    # ── Discover ────────────────────────────────────────────────────

    {
        "name": "search",
        "description": (
            "Search process memory. "
            "find='bytes' — search for hex byte pattern. "
            "find='string' — search for text (case-insensitive, punctuation-insensitive). "
            "Results include address, module, and context (string content or nearby code). "
            "Use to find data or code patterns without knowing their exact address. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "find": {
                    "type": "string", "enum": ["bytes", "string"],
                    "description": "What to search for.",
                },
                "pattern": {"type": "string", "description": "Search pattern: hex for bytes, text for string."},
                "count": {
                    "type": "string", "default": "20",
                    "description": "Max matches to return.",
                },
            },
            "required": ["find", "pattern"],
        },
    },
    {
        "name": "symbols",
        "description": (
            "Search for symbols (functions, exports) across all loaded modules. "
            "Supports fuzzy matching — 'MessageBox' matches 'MessageBoxW', 'MessageBoxA', etc. "
            "Use to find the address of a function by name. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {"type": "string", "description": "Symbol name to search for (partial match)."},
                "module": {
                    "type": "string",
                    "description": "Optional: limit search to this module name (e.g. 'kernel32.dll').",
                },
            },
            "required": ["query"],
        },
    },
    {
        "name": "strings",
        "description": (
            "List readable strings in a memory range or module. "
            "Use to discover error messages, registry paths, URLs, and other text embedded in a binary. "
            "Specify 'module' (name or base address) to scan a specific module, "
            "or 'addr'+'size' to scan an arbitrary range. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "module": {
                    "type": "string",
                    "description": "Module name (e.g. 'kernel32.dll') or base address to scan.",
                },
                "addr": {"type": "string", "description": "Start address of the range to scan."},
                "size": {"type": "string", "description": "Size of the range to scan. Required if addr is given."},
                "min_length": {
                    "type": "string", "default": "4",
                    "description": "Minimum string length.",
                },
                "count": {
                    "type": "string", "default": "100",
                    "description": "Max strings to return.",
                },
            },
        },
    },

    # ── Direct ───────────────────────────────────────────────────────

    {
        "name": "cmd_exec",
        "description": (
            "Execute a raw x64dbg console command directly. "
            "ONLY use when the other tools cannot accomplish your goal. "
            "Common commands: 'alloc 0x1000' (allocate memory), 'msg Hello' (show message in x64dbg log). "
            "Works regardless of debugger state."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "command": {"type": "string", "description": "x64dbg console command to execute."},
            },
            "required": ["command"],
        },
    },

    # ── Query ────────────────────────────────────────────────────────

    {
        "name": "evaluate",
        "description": (
            "Evaluate an x64dbg expression and return its value. "
            "Supports registers ('rip'), memory dereferences ('[rsp+8]'), "
            "arithmetic ('rcx+0x18'), and module!symbol references. "
            "Use to resolve addresses and compute offsets without manual calculation. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "expression": {"type": "string", "description": "x64dbg expression to evaluate (e.g. 'rip+0x100', '[rsp]', 'kernel32.GetProcAddress')."},
            },
            "required": ["expression"],
        },
    },
    {
        "name": "labels",
        "description": (
            "List all user-defined labels in the debugged process. "
            "Returns module, RVA, text, and whether each label is manually created. "
            "Use to discover what addresses have been named. "
            "Requires debugger paused."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "comments",
        "description": (
            "List all user-defined comments in the debugged process. "
            "Returns module, RVA, text, and whether each comment is manually created. "
            "Use to discover annotated addresses. "
            "Requires debugger paused."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
)

AGENT_TOOL_NAMES = {t["name"] for t in AGENT_TOOL_DEFINITIONS}


# ── Public API ──────────────────────────────────────────────────────

def get_tools() -> list[Tool]:
    return [
        Tool(
            name=t["name"],
            description=t["description"],
            inputSchema=deepcopy(t["inputSchema"]),
        )
        for t in AGENT_TOOL_DEFINITIONS
    ]


def is_agent_tool(name: str) -> bool:
    return name in AGENT_TOOL_NAMES


def execute_agent_tool(name: str, arguments: dict[str, Any] | None,
                       bridge_call: BridgeCall) -> dict[str, Any]:
    args = arguments or {}
    handlers: dict[str, Callable] = {
        "state":       _state,
        "step_into":   _step_into,
        "step_over":   _step_over,
        "step_out":    _step_out,
        "go_to":       _go_to,
        "run":         _run,
        "examine":     _examine,
        "stack":       _stack,
        "xrefs":       _xrefs,
        "info":        _info,
        "set":         _set,
        "patch":       _patch,
        "undo":        _undo,
        "breakpoint":  _breakpoint,
        "search":      _search,
        "symbols":     _symbols,
        "strings":     _strings,
        "evaluate":    _evaluate,
        "labels":      _labels,
        "comments":    _comments,
        "cmd_exec":    _cmd_exec,
    }
    handler = handlers.get(name)
    if handler is None:
        return _error("UNKNOWN_TOOL", f"Unknown tool: {name}")
    return handler(args, bridge_call)


# ── Helpers ─────────────────────────────────────────────────────────

def _ok(summary: str, **data: Any) -> dict[str, Any]:
    return {"ok": True, "data": {"summary": summary, **data}, "error": None}


def _error(code: str, message: str, **extra: Any) -> dict[str, Any]:
    return {"ok": False, "data": extra if extra else None, "error": {"code": code, "message": message}}


# ── P1: Error code refinement ───────────────────────────────────────

def _require_paused(bridge: BridgeCall) -> dict | None:
    """Return None if debugger is paused, otherwise an error dict with actionable message."""
    r = get_debug_state(bridge)
    d = _raw_data(r)
    st = d.get("state") if isinstance(d, dict) else "unknown"
    if st == "paused":
        return None
    if st == "running":
        return _error("DEBUGGER_RUNNING", "Debugger is running. Pause it first, then retry.")
    if st == "stopped":
        return _error("DEBUGGER_STOPPED", "No debug target is loaded. Open an executable first.")
    return _error("UNEXPECTED_STATE", f"Unexpected debugger state '{st}'. Cannot proceed.")


def _remap_bridge_error(result: dict, op: str) -> dict:
    """Remap generic bridge error codes to actionable ones the LLM can self-correct."""
    if result.get("ok"):
        return result
    err = result.get("error") or {}
    msg = str(err.get("message") or "").lower()
    code = str(err.get("code") or "UNKNOWN_ERROR")

    if any(kw in msg for kw in ("failed to read memory", "cannot read", "not readable")):
        return _error("INVALID_ADDRESS", f"{op}: address not readable (invalid or protected)")
    if "not found" in msg:
        return _error("NOT_FOUND", f"{op}: not found")
    if any(kw in msg for kw in ("timeout", "timed out")):
        return _error("TOOL_TIMEOUT", f"{op}: timed out")
    if "transport" in msg.lower() or "unavailable" in msg.lower():
        return _error("BRIDGE_UNAVAILABLE", f"{op}: x64dbg bridge not reachable")
    if "unknown method" in msg.lower():
        return _error("UNKNOWN_TOOL", f"{op}: tool or command not recognized")
    if "failed" in msg or "fail" in msg:
        return _error("COMMAND_FAILED", f"{op}: bridge command failed — check parameters or debugger state")

    return _error(code, f"{op}: {err.get('message', 'unknown error')}")


def _int_arg(args: dict[str, Any], name: str, default: int, lo: int, hi: int) -> int:
    v = args.get(name, default)
    try:
        if isinstance(v, str):
            n = int(v, 0)
        else:
            n = int(v)
    except (TypeError, ValueError):
        n = default
    return max(lo, min(hi, n))


def _bool_arg(args: dict[str, Any], name: str, default: bool) -> bool:
    v = args.get(name, default)
    if isinstance(v, bool):
        return v
    if isinstance(v, str):
        return v.strip().lower() in {"1", "true", "yes", "on"}
    return bool(v)


def _str_arg(args: dict[str, Any], name: str, default: str = "") -> str:
    v = args.get(name, default)
    return str(v) if v else default


def _hex(v: int) -> str:
    return f"0x{v:X}"


def _raw_data(result: dict) -> Any:
    return result.get("data") if isinstance(result, dict) and result.get("ok") else None


def _state_text(result: dict) -> str:
    d = _raw_data(result)
    if isinstance(d, dict):
        return str(d.get("state", "unknown"))
    return "unknown"


def _addr_to_int(value: Any) -> int | None:
    if isinstance(value, int):
        return value
    if not isinstance(value, str) or not value.strip():
        return None
    try:
        return int(value.strip(), 16)
    except ValueError:
        return None


def _wait_while_running(bridge: BridgeCall, timeout_ms: int = 30000, poll_ms: int = 50) -> dict:
    deadline = time.monotonic() + timeout_ms / 1000
    last = None
    while True:
        r = get_debug_state(bridge)
        last = r
        if _state_text(r) != "running":
            return r
        if time.monotonic() >= deadline:
            return r
        time.sleep(poll_ms / 1000)


def _changed_regs(before_data: dict, after_data: dict) -> dict[str, dict[str, str]]:
    changes: dict[str, dict[str, str]] = {}
    reg_names = ["rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
                 "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
                 "rip", "eflags",
                 "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi", "eip"]
    for name in reg_names:
        old = before_data.get(name)
        new = after_data.get(name)
        if old is not None and new is not None and old != new:
            changes[name] = {"old": str(old), "new": str(new)}
    return changes


def _strip_zeros_xmm(regs: dict) -> dict[str, str]:
    xmm = regs.get("xmm")
    if not isinstance(xmm, dict):
        return {}
    return {k: str(v) for k, v in xmm.items()
            if isinstance(v, str) and v != "0x00000000000000000000000000000000"}


def _build_module_display(module_data: dict | None) -> str | None:
    if not isinstance(module_data, dict):
        return None
    name = module_data.get("name", "")
    base = module_data.get("base")
    rva = module_data.get("rva")
    if name and rva:
        return f"{name}+{rva}"
    if name:
        return str(name)
    if base:
        return str(base)
    return None


def _resolve_module_for(bridge: BridgeCall, addr: str) -> dict | None:
    modules_result = get_modules(bridge)
    modules_list = _raw_data(modules_result)
    addr_int = _addr_to_int(addr)
    if not isinstance(modules_list, dict) or addr_int is None:
        return None
    mods = modules_list.get("modules")
    if not isinstance(mods, list):
        return None
    for mod in mods:
        if not isinstance(mod, dict):
            continue
        base = _addr_to_int(mod.get("base"))
        size = _addr_to_int(mod.get("size"))
        if base is not None and size is not None and base <= addr_int < base + size:
            selected = dict(mod)
            selected["rva"] = _hex(addr_int - base)
            info = get_module_info(bridge, addr=selected.get("base"))
            info_data = _raw_data(info)
            if isinstance(info_data, dict):
                if info_data.get("name"):
                    selected["name"] = info_data["name"]
                if info_data.get("path"):
                    selected["path"] = info_data["path"]
            return selected
    return None


def _resolve_page_for(bridge: BridgeCall, addr: str) -> dict | None:
    mm = get_memory_map(bridge)
    pages_data = _raw_data(mm)
    addr_int = _addr_to_int(addr)
    if not isinstance(pages_data, dict) or addr_int is None:
        return None
    pages = pages_data.get("pages")
    if not isinstance(pages, list):
        return None
    for page in pages:
        if not isinstance(page, dict):
            continue
        base = _addr_to_int(page.get("base"))
        size = _addr_to_int(page.get("size"))
        if base is not None and size is not None and base <= addr_int < base + size:
            return {"base": str(page.get("base")), "size": str(page.get("size")),
                    "protect": str(page.get("protect")), "type": str(page.get("type")),
                    "info": str(page.get("info") or "")}
    return None


def _is_executable_page(page: dict) -> bool:
    try:
        protect = int(str(page.get("protect", "0")), 16)
    except (ValueError, TypeError):
        return False
    PAGE_EXECUTE = 0x10
    PAGE_EXECUTE_READ = 0x20
    PAGE_EXECUTE_READWRITE = 0x40
    PAGE_EXECUTE_WRITECOPY = 0x80
    return bool(protect & (PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY))


def _resolve_memory_operands(instr_text: str, bridge: BridgeCall) -> str | None:
    """Extract [addr] from instruction and resolve memory value."""
    import re
    matches = re.findall(r'(\w+:)?\[([^\]]+)\]', instr_text)
    if not matches:
        return None
    seg = matches[0][0] or ""
    expr = matches[0][1].strip()
    # For LEA, skip — it doesn't dereference memory
    if instr_text.strip().lower().startswith("lea "):
        return None
    try:
        r = evaluate(bridge, f"{seg}[{expr}]")
        d = _raw_data(r)
        if isinstance(d, dict) and d.get("success"):
            return str(d.get("value"))
    except Exception:
        pass
    return None


# ── Watch helpers ───────────────────────────────────────────────────

def _snapshot_memory(bridge: BridgeCall, addrs: list[str]) -> dict[str, str | None]:
    snap: dict[str, str | None] = {}
    for addr in addrs:
        r = read_memory(bridge, addr, size=8)
        d = _raw_data(r)
        if isinstance(d, dict) and d.get("data"):
            snap[addr] = str(d["data"])
        else:
            snap[addr] = None
    return snap


def _diff_memory(before: dict[str, str | None], after: dict[str, str | None]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for addr in before:
        old = before.get(addr)
        new = after.get(addr)
        if old is not None and new is not None and old != new:
            result[addr] = {"old": old, "new": new}
        else:
            result[addr] = None
    return result


# ── Stop reason ─────────────────────────────────────────────────────

def _check_breakpoint_hit(bridge: BridgeCall, ip: str | None) -> dict | None:
    """Check if IP matches an enabled breakpoint. Returns bp dict if hit."""
    if not ip:
        return None
    bp_r = get_breakpoints(bridge)
    bp_data = _raw_data(bp_r)
    if not isinstance(bp_data, list):
        return None
    for b in bp_data:
        if isinstance(b, dict) and str(b.get("address")) == ip and b.get("enabled"):
            return {"addr": b.get("address"), "type": b.get("type"),
                    "condition": b.get("break_condition"), "name": b.get("name")}
    return None


def _get_stop_context(bridge: BridgeCall, args: dict) -> dict:
    """If a breakpoint was hit, return full state. Otherwise None."""
    # Check if we're at a breakpoint
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None
    bp = _check_breakpoint_hit(bridge, ip)
    if bp:
        return {"stop_reason": "breakpoint", "breakpoint": bp, "context": _state(args, bridge)["data"]}
    return {}


# ── Undo stack ──────────────────────────────────────────────────────

_undo_history: list[dict[str, Any]] = []


def _save_undo(addr: str, original_bytes: str):
    _undo_history.append({"addr": addr, "bytes": original_bytes})


def _pop_undo(addr: str | None = None) -> dict[str, Any] | None:
    if not _undo_history:
        return None
    if addr is None:
        return _undo_history.pop()
    for i in range(len(_undo_history) - 1, -1, -1):
        if _undo_history[i]["addr"] == addr:
            return _undo_history.pop(i)
    return None


# ── Tool implementations ────────────────────────────────────────────

def _state(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    state_r = get_debug_state(bridge)
    state_d = _raw_data(state_r)
    st = state_d.get("state") if isinstance(state_d, dict) else "unknown"

    if st != "paused":
        return _ok(f"Debugger is {st}", state=st, ip=None, message="Debugger is not paused; limited context available.")

    disasm_count = _int_arg(args, "disasm_count", 12, 1, 64)
    stack_frames = _int_arg(args, "stack_frames", 5, 1, 32)
    include_threads = _bool_arg(args, "include_threads", True)
    include_breakpoints = _bool_arg(args, "include_breakpoints", True)

    # Registers
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None

    # Strip zeros from XMM to save tokens
    non_zero_xmm = {}
    if isinstance(regs_d, dict):
        non_zero_xmm = _strip_zeros_xmm(regs_d)
        # Slim regs: only GPRs + eflags
        regs = {k: regs_d[k] for k in [
            "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
            "rip", "eflags",
            "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi", "eip",
        ] if k in regs_d}
    else:
        regs = {}

    # Disassembly at IP
    disasm = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=disasm_count)
        disasm_data = _raw_data(disasm_r)
        if isinstance(disasm_data, dict):
            instrs = disasm_data.get("instructions", [])
            disasm = [{"addr": i.get("address"), "instr": i.get("instruction"),
                       "bytes": i.get("bytes_text"), "branch": i.get("branch"),
                       "branch_dest": i.get("branch_dest"),
                       "resolved": _resolve_memory_operands(str(i.get("instruction") or ""), bridge)}
                      for i in instrs if isinstance(i, dict)]

    # Call stack (slim)
    callstack = None
    if ip:
        cs_r = get_call_stack(bridge, stack_words=0)
        cs_data = _raw_data(cs_r)
        if isinstance(cs_data, dict):
            frames = cs_data.get("callstack", [])
            callstack = []
            for i, f in enumerate(frames if isinstance(frames, list) else []):
                if not isinstance(f, dict):
                    continue
                ret = f.get("to") or f.get("return_to")
                comment = f.get("comment", "")
                callstack.append({
                    "index": i,
                    "current": i == 0,
                    "ret": ret,
                    "symbol": comment if comment else str(ret or ""),
                })
                if len(callstack) >= stack_frames:
                    break

    # Threads summary
    threads_summary = None
    if include_threads:
        thr_r = get_threads(bridge)
        thr_data = _raw_data(thr_r)
        if isinstance(thr_data, dict):
            threads_raw = thr_data.get("threads", [])
            current_thr = thr_data.get("current_thread")
            threads_summary = {
                "count": len(threads_raw) if isinstance(threads_raw, list) else 0,
                "current": current_thr,
                "list": [
                    {"id": t.get("thread_id"), "name": t.get("name", ""),
                     "cip": t.get("cip"), "suspend": t.get("suspend_count")}
                    for t in (threads_raw if isinstance(threads_raw, list) else [])
                    if isinstance(t, dict)
                ],
            }

    # Breakpoints summary
    bps_summary = None
    if include_breakpoints:
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        if isinstance(bp_data, list):
            bps_summary = [{"addr": b.get("address"), "enabled": b.get("enabled"),
                            "type": b.get("type"), "condition": b.get("break_condition"),
                            "name": b.get("name")}
                           for b in bp_data if isinstance(b, dict)]

    # Module
    module = _resolve_module_for(bridge, ip) if ip else None
    module_display = _build_module_display(module)

    # Label & comment
    label_text = None
    comment_text = None
    if ip:
        label_r = get_label(bridge, ip)
        label_d = _raw_data(label_r)
        if isinstance(label_d, dict):
            label_text = label_d.get("label")

        comment_r = get_comment(bridge, ip)
        comment_d = _raw_data(comment_r)
        if isinstance(comment_d, dict):
            comment_text = comment_d.get("comment")

    summary = f"Debugger {st} at {ip or '?'}"
    if module_display:
        summary += f" ({module_display})"

    return _ok(summary,
               state=st, ip=ip, module=module_display,
               label=label_text if label_text else None,
               comment=comment_text if comment_text else None,
               regs=regs,
               xmm=non_zero_xmm if non_zero_xmm else None,
               disasm=disasm,
               callstack=callstack,
               threads=threads_summary,
               breakpoints=bps_summary)


def _step_and_report(args: dict[str, Any], bridge: BridgeCall,
                     step_fn, label: str) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    before_r = get_registers(bridge)
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        before_d = {}

    # Watch: snapshot memory before step
    has_watch = False
    watch_addrs_str: list[str] = []
    before_mem: dict[str, str | None] = {}
    watch_addrs = args.get("watch_addrs")
    if watch_addrs and isinstance(watch_addrs, list) and len(watch_addrs) > 0:
        watch_addrs_str = [str(a) for a in watch_addrs]
        has_watch = True
        before_mem = _snapshot_memory(bridge, watch_addrs_str)

    # Step
    step_fn(bridge)

    # Wait for stop
    _wait_while_running(bridge, timeout_ms=10000)
    state_r = get_debug_state(bridge)
    st = _state_text(state_r)

    # Watch: snapshot memory after step
    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    # Get regs after
    after_r = get_registers(bridge)
    after_d = _raw_data(after_r)
    if not isinstance(after_d, dict):
        after_d = {}

    # Diff
    changes = _changed_regs(before_d, after_d)
    ip = after_d.get("rip") or after_d.get("eip")
    old_ip = before_d.get("rip") or before_d.get("eip")

    # Get current instruction
    instr = None
    module_display = None
    disasm_list = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=3 if _bool_arg(args, "include_disasm", True) else 1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                instr = {"addr": instrs[0].get("address"), "instr": instrs[0].get("instruction"),
                         "bytes": instrs[0].get("bytes_text")}
                if len(instrs) > 1:
                    disasm_list = [{"addr": i.get("address"), "instr": i.get("instruction"),
                                   "bytes": i.get("bytes_text")}
                                  for i in instrs if isinstance(i, dict)]

        module = _resolve_module_for(bridge, ip)
        module_display = _build_module_display(module)

    summary = f"{label}: {old_ip} → {ip}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    # Check if we hit a breakpoint — if so, return full state
    bp = _check_breakpoint_hit(bridge, ip)
    if bp:
        return _state({}, bridge)

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
               module=module_display,
               instruction=instr,
               disasm=disasm_list,
               changed_regs=changes if changes else None,
               watched_memory=watched if watched else None)


def _step_into(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    return _step_and_report(args, bridge, debug_step_in, "Step into")


def _step_over(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    return _step_and_report(args, bridge, debug_step_over, "Step over")


def _step_out(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    before_r = get_registers(bridge)
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        before_d = {}
    old_ip = before_d.get("rip") or before_d.get("eip")

    # Watch memory
    has_watch = False
    watch_addrs_str: list[str] = []
    before_mem: dict[str, str | None] = {}
    watch_addrs = args.get("watch_addrs")
    if watch_addrs and isinstance(watch_addrs, list) and len(watch_addrs) > 0:
        watch_addrs_str = [str(a) for a in watch_addrs]
        has_watch = True
        before_mem = _snapshot_memory(bridge, watch_addrs_str)

    debug_step_out(bridge)
    _wait_while_running(bridge, timeout_ms=30000)

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    after_r = get_registers(bridge)
    after_d = _raw_data(after_r)
    if not isinstance(after_d, dict):
        after_d = {}
    ip = after_d.get("rip") or after_d.get("eip")

    changes = _changed_regs(before_d, after_d)

    instr = None
    module_display = None
    disasm_list = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=3 if _bool_arg(args, "include_disasm", True) else 1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                instr = {"addr": instrs[0].get("address"), "instr": instrs[0].get("instruction"),
                         "bytes": instrs[0].get("bytes_text")}
                if len(instrs) > 1:
                    disasm_list = [{"addr": i.get("address"), "instr": i.get("instruction"),
                                   "bytes": i.get("bytes_text")}
                                  for i in instrs if isinstance(i, dict)]
        module = _resolve_module_for(bridge, ip)
        module_display = _build_module_display(module)

    summary = f"Step out: {old_ip} → {ip}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    bp = _check_breakpoint_hit(bridge, ip)
    if bp:
        return _state({}, bridge)

    return _ok(summary,
               state="paused",
               ip=ip,
               old_ip=old_ip,
               module=module_display,
               instruction=instr,
               disasm=disasm_list,
               changed_regs=changes if changes else None,
               watched_memory=watched if watched else None)


def _go_to(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "go_to requires addr")

    before_r = get_registers(bridge)
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        before_d = {}
    old_ip = before_d.get("rip") or before_d.get("eip")

    # Watch memory
    has_watch = False
    watch_addrs_str: list[str] = []
    before_mem: dict[str, str | None] = {}
    watch_addrs = args.get("watch_addrs")
    if watch_addrs and isinstance(watch_addrs, list) and len(watch_addrs) > 0:
        watch_addrs_str = [str(a) for a in watch_addrs]
        has_watch = True
        before_mem = _snapshot_memory(bridge, watch_addrs_str)

    set_breakpoint(bridge, addr, bp_type="normal")
    run_to(bridge, addr)
    state_r = _wait_while_running(bridge, timeout_ms=30000)
    st = _state_text(state_r)

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    delete_breakpoint(bridge, addr)

    after_r = get_registers(bridge)
    after_d = _raw_data(after_r)
    if not isinstance(after_d, dict):
        after_d = {}
    ip = after_d.get("rip") or after_d.get("eip")

    changes = _changed_regs(before_d, after_d)
    hit = ip == addr if ip else False

    instr = None
    module_display = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                instr = {"addr": instrs[0].get("address"), "instr": instrs[0].get("instruction"),
                         "bytes": instrs[0].get("bytes_text")}
        module = _resolve_module_for(bridge, ip)
        module_display = _build_module_display(module)

    timed_out = st == "running"
    if not hit and ip:
        bp = _check_breakpoint_hit(bridge, ip)
        if bp:
            return _state({}, bridge)

    summary = f"Go to {addr}: {'hit' if hit else 'missed'}"
    summary += f" | {old_ip} → {ip or '?'}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
                target=addr,
                hit=hit,
                timed_out=timed_out,
                module=module_display,
                instruction=instr,
                changed_regs=changes if changes else None,
                watched_memory=watched if watched else None)


def _run(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    timeout_ms = _int_arg(args, "timeout_ms", 30000, 0, 600000)
    debug_run(bridge)
    state_r = _wait_while_running(bridge, timeout_ms=timeout_ms)
    st = _state_text(state_r)
    if st == "running":
        return _ok("Still running (timeout)", state="running", ip=None, timed_out=True)
    if st == "stopped":
        return _ok("Debugged process exited", state="stopped", ip=None)
    return _state({"disasm_count": "8", "stack_frames": "3",
                   "include_threads": "true", "include_breakpoints": "true"}, bridge)


def _examine(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    size = _int_arg(args, "size", 256, 1, 4096)
    if not addr:
        return _error("MISSING_PARAM", "examine requires addr")

    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")

    # Resolve module and page
    module = _resolve_module_for(bridge, addr)
    module_display = _build_module_display(module)
    page = _resolve_page_for(bridge, addr)

    # Label & comment
    label_r = get_label(bridge, addr)
    label_d = _raw_data(label_r)
    label_text = label_d.get("label") if isinstance(label_d, dict) else None

    comment_r = get_comment(bridge, addr)
    comment_d = _raw_data(comment_r)
    comment_text = comment_d.get("comment") if isinstance(comment_d, dict) else None

    # Decide type: code section → disassemble
    is_exec = page and _is_executable_page(page)

    if is_exec:
        # Try function info
        func_r = get_function_info(bridge, addr)
        func_d = _raw_data(func_r)

        # Disassemble
        disasm_r = disassemble(bridge, addr, count=8)
        disasm_d = _raw_data(disasm_r)
        instrs = []
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])

        disasm_slim = [{"addr": i.get("address"), "instr": i.get("instruction"),
                        "bytes": i.get("bytes_text"), "branch": i.get("branch"),
                        "branch_dest": i.get("branch_dest")}
                       for i in instrs if isinstance(i, dict)]

        summary = f"Code at {addr}"
        if module_display:
            summary += f" ({module_display})"
        if isinstance(func_d, dict) and func_d.get("ok"):
            summary += f" | function {func_d.get('start')}–{func_d.get('end')}"

        return _ok(summary, type="code", addr=addr,
                   module=module_display,
                   label=label_text if label_text else None,
                   comment=comment_text if comment_text else None,
                   disasm=disasm_slim,
                   function=func_d if isinstance(func_d, dict) and func_d.get("ok") else None)

    # Try string
    str_r = get_string(bridge, addr)
    str_d = _raw_data(str_r)
    if isinstance(str_d, dict) and str_d.get("hex"):
        hex_data = str_d["hex"]
        try:
            raw = bytes.fromhex(hex_data[2:] if hex_data.startswith("0x") else hex_data)
            null_idx = raw.find(b'\x00')
            if null_idx >= 0:
                raw = raw[:null_idx]
            for encoding in ["utf-16-le", "ascii", "utf-8"]:
                try:
                    text = raw.decode(encoding).rstrip("\x00")
                    if text and len(text) >= 2 and all(c >= ' ' or c in '\t\n\r' for c in text):
                        summary = f"String at {addr}: \"{text[:80]}{'...' if len(text)>80 else ''}\""
                        return _ok(summary, type="string", addr=addr,
                                   module=module_display, string=text, encoding=encoding,
                                   label=label_text if label_text else None,
                                   comment=comment_text if comment_text else None)
                except UnicodeDecodeError:
                    continue
        except (ValueError, UnicodeDecodeError):
            pass

    # Fallback: hex dump
    mem_r = read_memory(bridge, addr, size=size)
    mem_d = _raw_data(mem_r)
    hex_str = ""
    ascii_str = ""
    if isinstance(mem_d, dict) and mem_d.get("data"):
        try:
            hex_data = mem_d["data"]
            raw = bytes.fromhex(hex_data[2:] if hex_data.startswith("0x") else hex_data)
            hex_str = " ".join(f"{b:02X}" for b in raw[:min(len(raw), 128)])
            ascii_str = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in raw[:min(len(raw), 128)])
        except (ValueError, TypeError):
            hex_str = str(mem_d.get("data", ""))
    summary = f"Data at {addr}"
    if module_display:
        summary += f" ({module_display})"
    return _ok(summary, type="data", addr=addr,
               module=module_display, hex=hex_str, ascii=ascii_str,
               label=label_text if label_text else None,
               comment=comment_text if comment_text else None)


def _stack(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    depth = _int_arg(args, "count", 16, 1, 128)
    cs_r = get_call_stack(bridge, stack_words=0)
    cs_data = _raw_data(cs_r)

    frames = []
    if isinstance(cs_data, dict):
        raw_frames = cs_data.get("callstack", [])
        for f in (raw_frames if isinstance(raw_frames, list) else []):
            if not isinstance(f, dict):
                continue
            ret = f.get("to") or f.get("return_to")
            comment = f.get("comment", "")
            module = ""
            to_details = f.get("to_details", {})
            if isinstance(to_details, dict) and to_details.get("module"):
                module = str(to_details["module"])
            frames.append({
                "ret": ret,
                "symbol": comment if comment else str(ret or ""),
                "module": module,
            })
            if len(frames) >= depth:
                break

    total = cs_data.get("total") if isinstance(cs_data, dict) else len(frames)
    summary = f"Call stack: {len(frames)}/{total} frames"
    return _ok(summary, depth=len(frames), total=total, frames=frames)


def _xrefs(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "xrefs requires addr")

    xr = get_xrefs(bridge, addr)
    xr_data = _raw_data(xr)
    xref_list = []
    if isinstance(xr_data, dict):
        raw_xrefs = xr_data.get("xrefs", [])
        for x in (raw_xrefs if isinstance(raw_xrefs, list) else []):
            if not isinstance(x, dict):
                continue
            x_addr = x.get("addr")
            x_type = x.get("type", "unknown")
            # Annotate with module and instruction
            x_module = None
            x_instr = None
            if x_addr:
                mod = _resolve_module_for(bridge, str(x_addr))
                x_module = _build_module_display(mod)
                ds = disassemble(bridge, str(x_addr), count=1)
                ds_d = _raw_data(ds)
                if isinstance(ds_d, dict):
                    ds_instrs = ds_d.get("instructions", [])
                    if isinstance(ds_instrs, list) and ds_instrs:
                        x_instr = ds_instrs[0].get("instruction")
            xref_list.append({
                "addr": x_addr, "type": x_type,
                "module": x_module, "instruction": x_instr,
            })

    count = len(xref_list)
    summary = f"Xrefs to {addr}: {count} reference(s)"
    return _ok(summary, addr=addr, count=count, xrefs=xref_list)


def _info(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "info requires addr")

    module = _resolve_module_for(bridge, addr)
    page = _resolve_page_for(bridge, addr)

    label_r = get_label(bridge, addr)
    label_d = _raw_data(label_r)

    comment_r = get_comment(bridge, addr)
    comment_d = _raw_data(comment_r)

    func_r = get_function_info(bridge, addr)
    func_d = _raw_data(func_r)

    xrefs_data = None
    if _bool_arg(args, "include_xrefs", False):
        xr = get_xrefs(bridge, addr)
        xrefs_data = _raw_data(xr)

    parts = [addr]
    if module:
        name = module.get("name", "")
        if name:
            parts.append(str(name))
    summary = "Info: " + ", ".join(parts)

    return _ok(summary,
               addr=addr,
               module=module,
               page=page,
               label=label_d.get("label") if isinstance(label_d, dict) else None,
               comment=comment_d.get("comment") if isinstance(comment_d, dict) else None,
               function=func_d if isinstance(func_d, dict) and func_d.get("ok") else None,
               xrefs=xrefs_data,
               )


def _set(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    name = _str_arg(args, "name")
    value = _str_arg(args, "value")
    if not name or not value:
        return _error("MISSING_PARAM", "set requires name and value")

    # Get old value
    old_val = None
    if name.lower() in ("eip", "rip"):
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            old_val = regs_d.get("rip") or regs_d.get("eip")
        set_eip(bridge, value)
    else:
        regs_r = get_registers(bridge, name=name)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            old_val = regs_d.get("value")
        set_register(bridge, name, value)

    # Get new value
    new_val = None
    if name.lower() in ("eip", "rip"):
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            new_val = regs_d.get("rip") or regs_d.get("eip")
    else:
        regs_r = get_registers(bridge, name=name)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            new_val = regs_d.get("value")

    summary = f"Set {name}: {old_val} → {new_val}"
    return _ok(summary, name=name, old=old_val, new=new_val)


def _patch(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    instruction = _str_arg(args, "instruction")
    raw_bytes = _str_arg(args, "bytes")
    nop_count = _str_arg(args, "nop_count")

    if not addr:
        return _error("MISSING_PARAM", "patch requires addr")
    if not instruction and not raw_bytes and not nop_count:
        return _error("MISSING_PARAM", "patch requires instruction, bytes, or nop_count")

    # Save original bytes
    orig_r = read_memory(bridge, addr, size=32)
    orig_d = _raw_data(orig_r)
    if isinstance(orig_d, dict) and orig_d.get("data"):
        _save_undo(addr, orig_d["data"])

    # Determine what to write
    if nop_count:
        np = _int_arg(args, "nop_count", 1, 1, 64)
        hex_bytes = "90" * np
        write_memory(bridge, addr, hex_bytes)
        new_r = read_memory(bridge, addr, size=np)
        new_d = _raw_data(new_r)
        summary = f"Patched {addr}: wrote {np} NOP(s)"
        return _ok(summary, addr=addr, nop_count=np,
                   old_bytes=orig_d.get("data") if isinstance(orig_d, dict) else None,
                   new_bytes=new_d.get("data") if isinstance(new_d, dict) else hex_bytes,
                   remaining_undos=len(_undo_history))

    if instruction:
        asm_r = assemble(bridge, addr, instruction)
        asm_d = _raw_data(asm_r)
        if not isinstance(asm_d, dict) or not asm_d.get("ok"):
            return _error("ASSEMBLE_FAILED",
                          f"Cannot assemble '{instruction}': {asm_d.get('error') if isinstance(asm_d, dict) else 'unknown'}",
                          addr=addr, instruction=instruction)
        summary = f"Patched {addr}: {instruction}"
        return _ok(summary, addr=addr, instruction=instruction,
                   old_bytes=orig_d.get("data") if isinstance(orig_d, dict) else None,
                   assembler_ok=True,
                   remaining_undos=len(_undo_history))

    if raw_bytes:
        write_memory(bridge, addr, raw_bytes)
        summary = f"Patched {addr}: wrote bytes"
        return _ok(summary, addr=addr,
                   old_bytes=orig_d.get("data") if isinstance(orig_d, dict) else None,
                   new_bytes=raw_bytes,
                   remaining_undos=len(_undo_history))

    return _error("UNKNOWN", "patch: unknown error")


def _undo(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr") or None
    entry = _pop_undo(addr)
    if not entry:
        return _error("NOTHING_TO_UNDO", "No patches to undo" + (f" at {addr}" if addr else ""))
    addr_restore = entry["addr"]
    old_bytes = entry["bytes"]
    # Clean old_bytes (strip 0x prefix)
    if old_bytes.startswith("0x"):
        old_bytes = old_bytes[2:]
    write_memory(bridge, addr_restore, old_bytes)
    remaining = len(_undo_history)
    summary = f"Undo: restored {addr_restore} ({remaining} undos remaining)"
    return _ok(summary, restored_addr=addr_restore, restored_bytes=old_bytes, remaining_undos=remaining)


def _breakpoint(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    action = _str_arg(args, "action")
    if action != "list":
        if (err := _require_paused(bridge)):
            return err
    addr = _str_arg(args, "addr")
    bp_type = _str_arg(args, "type", "normal")
    condition = _str_arg(args, "condition")
    conditions = args.get("conditions")
    op = _str_arg(args, "op", "and")
    hw_type = _str_arg(args, "hw_type", "execute")
    hw_size = _str_arg(args, "hw_size", "dword")

    if action == "list":
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        bps = []
        if isinstance(bp_data, list):
            bps = [{"addr": b.get("address"), "enabled": b.get("enabled"),
                    "type": b.get("type"), "condition": b.get("break_condition"),
                    "name": b.get("name")}
                   for b in bp_data if isinstance(b, dict)]
        return _ok(f"{len(bps)} breakpoint(s)", breakpoints=bps)

    if not addr:
        return _error("MISSING_PARAM", f"breakpoint {action} requires addr")

    if action == "set":
        set_breakpoint(bridge, addr, bp_type=bp_type, hw_type=hw_type, hw_size=hw_size)
        if conditions and isinstance(conditions, list) and len(conditions) > 0:
            set_breakpoint_condition(bridge, addr, conditions=conditions, op=op, bp_type=bp_type)
        elif condition:
            set_breakpoint_condition(bridge, addr, condition=condition, bp_type=bp_type)
        # Verify
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        found = None
        if isinstance(bp_data, list):
            for b in bp_data:
                if isinstance(b, dict) and b.get("address") == addr:
                    found = {"addr": b.get("address"), "enabled": b.get("enabled"),
                             "type": b.get("type"), "condition": b.get("break_condition")}
                    break
        return _ok(f"Breakpoint set at {addr}", addr=addr, breakpoint=found)

    elif action == "delete":
        delete_breakpoint(bridge, addr)
        return _ok(f"Breakpoint deleted at {addr}", addr=addr, deleted=True)

    elif action == "toggle":
        toggle_breakpoint(bridge, addr)
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        found = None
        if isinstance(bp_data, list):
            for b in bp_data:
                if isinstance(b, dict) and b.get("address") == addr:
                    found = {"addr": b.get("address"), "enabled": b.get("enabled")}
                    break
        return _ok(f"Breakpoint toggled at {addr}",
                   addr=addr,
                   enabled=found.get("enabled") if found else None)

    elif action == "condition":
        if conditions and isinstance(conditions, list) and len(conditions) > 0:
            set_breakpoint_condition(bridge, addr, conditions=conditions, op=op, bp_type=bp_type)
        elif condition:
            set_breakpoint_condition(bridge, addr, condition=condition, bp_type=bp_type)
        else:
            return _error("MISSING_PARAM", "breakpoint condition requires 'condition' or 'conditions' parameter")
        # Verify
        cond_r = get_breakpoint_condition(bridge, addr, bp_type=bp_type)
        cond_d = _raw_data(cond_r)
        final_condition = cond_d.get("condition") if isinstance(cond_d, dict) else condition
        return _ok(f"Condition set at {addr}",
                   addr=addr,
                   condition=final_condition,
                   verified=final_condition)

    return _error("INVALID_ACTION", f"Unknown breakpoint action: {action}")


def _search(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    find = _str_arg(args, "find")
    pattern = _str_arg(args, "pattern")
    max_results = _int_arg(args, "count", 20, 1, 100)

    if not find or not pattern:
        return _error("MISSING_PARAM", "search requires find and pattern")

    if find == "bytes":
        sr = find_bytes(bridge, pattern)
    elif find == "string":
        sr = find_string(bridge, pattern)
    else:
        return _error("INVALID_PARAM", f"Unknown search type: {find}")

    sr_data = _raw_data(sr)
    matches = []
    if isinstance(sr_data, dict):
        raw_matches = sr_data.get("matches", [])
        for m in (raw_matches if isinstance(raw_matches, list) else []):
            if not isinstance(m, dict):
                continue
            m_addr = m.get("addr")
            entry = {"addr": m_addr, "module": m.get("module")}
            # Add context: for string results, include the string text
            if find == "string":
                entry["string"] = m.get("string")
            # For bytes results, include nearby instruction
            if find == "bytes" and m_addr:
                ds = disassemble(bridge, str(m_addr), count=1)
                ds_d = _raw_data(ds)
                if isinstance(ds_d, dict):
                    ds_instrs = ds_d.get("instructions", [])
                    if isinstance(ds_instrs, list) and ds_instrs:
                        entry["instruction"] = ds_instrs[0].get("instruction")
            matches.append(entry)
            if len(matches) >= max_results:
                break

    summary = f"Search '{find}': {len(matches)} match(es) for '{pattern}'"
    return _ok(summary, find=find, pattern=pattern, count=len(matches), matches=matches)


def _symbols(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    query = _str_arg(args, "query").lower()
    module_filter = _str_arg(args, "module").lower()
    if not query:
        return _error("MISSING_PARAM", "symbols requires query")

    mods_r = get_modules(bridge)
    mods_d = _raw_data(mods_r)
    modules_list = mods_d.get("modules") if isinstance(mods_d, dict) else []

    results = []
    for mod in (modules_list if isinstance(modules_list, list) else []):
        if not isinstance(mod, dict):
            continue
        mod_name = str(mod.get("name", "")).lower()
        if module_filter and module_filter not in mod_name:
            continue
        mod_base = mod.get("base")
        if not mod_base:
            continue
        syms_r = get_symbols(bridge, str(mod_base))
        syms_d = _raw_data(syms_r)
        if not isinstance(syms_d, dict):
            continue
        syms_list = syms_d.get("symbols", [])
        for s in (syms_list if isinstance(syms_list, list) else []):
            if not isinstance(s, dict):
                continue
            name = str(s.get("undecorated") or s.get("decorated") or "").lower()
            if query in name:
                results.append({
                    "name": s.get("undecorated") or s.get("decorated"),
                    "addr": s.get("address"),
                    "module": mod_name,
                    "type": s.get("type"),
                })
                if len(results) >= 50:
                    break
        if len(results) >= 50:
            break

    summary = f"Symbols matching '{query}': {len(results)} found"
    return _ok(summary, query=query, count=len(results), symbols=results)


def _strings(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    module = _str_arg(args, "module")
    addr = _str_arg(args, "addr")
    size = _int_arg(args, "size", 0, 0, 1024 * 1024 * 1024)
    min_len = _int_arg(args, "min_length", 4, 1, 256)
    max_results = _int_arg(args, "count", 100, 1, 500)

    # Determine scan range
    if module:
        # Module name or base address
        mod_base = _addr_to_int(module)
        if mod_base is None:
            mod_base = None
            # Try to find by name
            mods_r = get_modules(bridge)
            mods_d = _raw_data(mods_r)
            if isinstance(mods_d, dict):
                for m in mods_d.get("modules", []):
                    if isinstance(m, dict) and module.lower() in str(m.get("name", "")).lower():
                        mod_base = _addr_to_int(m.get("base"))
                        size = _addr_to_int(m.get("size")) or (256 * 1024)
                        break
        if mod_base is None:
            return _error("NOT_FOUND", f"Module not found: {module}")
        addr = _hex(mod_base)

    if not addr:
        return _error("MISSING_PARAM", "strings requires module or addr[+size]")
    if not size:
        size = 65536  # Default 64K

    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")

    # Read memory and extract strings
    mem_r = read_memory(bridge, addr, size=min(size, 1024 * 1024))
    mem_d = _raw_data(mem_r)
    if not isinstance(mem_d, dict) or not mem_d.get("data"):
        return _error("READ_FAILED", f"Cannot read memory at {addr}")

    try:
        hex_data = mem_d["data"]
        raw = bytes.fromhex(hex_data[2:] if hex_data.startswith("0x") else hex_data)
    except (ValueError, TypeError):
        return _error("PARSE_ERROR", "Failed to parse memory data")

    results = []
    current_start = -1
    current_bytes: list[int] = []

    for i, b in enumerate(raw):
        is_printable = 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D)
        if is_printable:
            if current_start < 0:
                current_start = i
            current_bytes.append(b)
        else:
            if current_start >= 0 and len(current_bytes) >= min_len:
                text = bytes(current_bytes).decode("ascii")
                results.append({
                    "addr": _hex(addr_int + current_start),
                    "text": text[:200],
                    "length": len(current_bytes),
                })
            current_start = -1
            current_bytes = []
            if len(results) >= max_results:
                break

    # Catch tail
    if current_start >= 0 and len(current_bytes) >= min_len and len(results) < max_results:
        text = bytes(current_bytes).decode("ascii")
        results.append({
            "addr": _hex(addr_int + current_start),
            "text": text[:200],
            "length": len(current_bytes),
        })

    summary = f"Strings in range: {len(results)} found (min length={min_len})"
    return _ok(summary, addr=addr, size=size, min_length=min_len, count=len(results), strings=results)


def _cmd_exec(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    command = _str_arg(args, "command")
    if not command:
        return _error("MISSING_PARAM", "cmd_exec requires command")
    r = cmd_exec(bridge, command)
    return r


def _evaluate(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    expression = _str_arg(args, "expression")
    if not expression:
        return _error("MISSING_PARAM", "evaluate requires expression")
    r = evaluate(bridge, expression)
    d = _raw_data(r)
    if isinstance(d, dict) and d.get("success"):
        return _ok(f"{expression} = {d.get('value')}", expression=expression, value=str(d.get("value")))
    return _remap_bridge_error(r, f"evaluate '{expression}'")


def _labels(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    r = enum_labels(bridge)
    d = _raw_data(r)
    if isinstance(d, dict):
        labels_list = d.get("labels", [])
        return _ok(f"{d.get('count', len(labels_list))} label(s)", labels=labels_list)
    return _remap_bridge_error(r, "labels")


def _comments(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    r = enum_comments(bridge)
    d = _raw_data(r)
    if isinstance(d, dict):
        comments_list = d.get("comments", [])
        return _ok(f"{d.get('count', len(comments_list))} comment(s)", comments=comments_list)
    return _remap_bridge_error(r, "comments")
