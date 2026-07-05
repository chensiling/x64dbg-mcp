"""
Agent tools for x64dbg MCP — the only tools exposed to the LLM.
Every tool answers one debugging intent by composing internal bridge primitives.
"""
from __future__ import annotations

import re
import time
import unicodedata
from copy import deepcopy
from typing import Any, Callable

from mcp.types import Tool

from bridge_commands import (
    BridgeCall, read_memory, write_memory, get_memory_map,
    disassemble, get_registers, set_register,
    get_debug_state, debug_run, debug_pause,
    debug_step_in, debug_step_over, debug_step_out,
    get_breakpoints, set_breakpoint, delete_breakpoint, toggle_breakpoint,
    get_breakpoint_condition, set_breakpoint_condition,
    get_modules, get_module_info, get_symbols, evaluate,
    get_call_stack, get_label, get_comment,
    assemble, get_function_info, get_xrefs,
    get_threads, enum_labels, enum_comments, enum_imports, enum_exports,
    cmd_exec,
)

# ── Tool definitions ────────────────────────────────────────────────

ADDRESS_HELP = "Hex address string (e.g. '0x7FF642030338')."
ADDRESS_REQ = "Hex address string (e.g. '0x7FF642030338'). Required."

AGENT_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (

    # ── Orient ──────────────────────────────────────────────────────

    {
        "name": "status",
        "description": (
            "Get lightweight debugger/session status without requiring pause. "
            "Returns debugger state, current IP when safely available, and counts for modules, "
            "threads, and breakpoints when reachable. Use first when unsure whether the target "
            "is running, paused, stopped, or bridge-connected. Works in any debugger state."
        ),
        "inputSchema": {"type": "object", "properties": {}},
    },
    {
        "name": "pause",
        "description": (
            "Pause a running debuggee, wait until x64dbg reports paused, then return compact state. "
            "Use after DEBUGGER_RUNNING or before analysis tools that require pause. "
            "Returns timeout information if the process cannot be paused in time."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "timeout_ms": {
                    "type": "string", "default": "5000",
                    "description": "Max wait time in milliseconds.",
                },
            },
        },
    },
    {
        "name": "state",
        "description": (
            "Get full debug context: state, registers (non-zero XMM only), disassembly at IP, "
            "call stack (top 5 with symbol only), thread summary, and breakpoint list. "
            "~800-1200 tokens. "
            "Use when you need to understand the complete situation before making a decision. "
            "Requires debugger paused; use status/pause first if the target may be running."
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
            "Waits for x64dbg to finish the async step so stale same-IP samples are not reported as success. "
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
            "then return state with changed registers highlighted. Waits for x64dbg to finish the async step. "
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
            "If x64dbg first stops on the RET instruction, the Agent executes that RET and verifies the caller address. "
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
            "Continue execution. The debuggee keeps running until a breakpoint, exception, exit, or manual pause occurs. "
            "timeout_ms only limits how long this MCP call waits; timeout does not pause the debuggee. "
            "Returns context and stop_reason when a stop occurs, or state='running' with timed_out=true if still running. "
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
    {
        "name": "module_summary",
        "description": (
            "Build a reverse-engineering summary for one loaded module: module identity, "
            "imports/exports samples, symbol counts, string samples, executable/RWX pages, "
            "findings, evidence, warnings, and suggested next actions. "
            "Use at the start of triage or when deciding what a module likely does. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "module": {
                    "type": "string",
                    "description": "Module name or base address. Defaults to the current IP module.",
                },
                "count": {
                    "type": "string", "default": "25",
                    "description": "Max imports, exports, strings, and pages to return in samples.",
                },
            },
        },
    },
    {
        "name": "analyze_function",
        "description": (
            "Analyze a function around addr: function boundaries, slim disassembly, calls, "
            "API-looking targets, referenced strings, callers/xrefs, possible current call args, "
            "findings, evidence, warnings, and next actions. "
            "Use when you need semantic evidence for what code does instead of stepping line by line. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {
                    "type": "string",
                    "description": "Function address. Defaults to current RIP/EIP.",
                },
                "count": {
                    "type": "string", "default": "80",
                    "description": "Max instructions to inspect.",
                },
                "include_disasm": {
                    "type": "string", "default": "true",
                    "description": "Return slim disassembly when true.",
                },
            },
        },
    },
    {
        "name": "current_call_args",
        "description": (
            "Interpret the current instruction using the Windows x64 calling convention. "
            "Returns RCX/RDX/R8/R9, optional stack arguments, and pointer dereference hints "
            "such as strings/modules. Use when stopped before a CALL or inside API triage. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "stack_args": {
                    "type": "string", "default": "4",
                    "description": "Additional stack arguments to read after the 32-byte shadow space.",
                },
            },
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
            "action='clear_all' — clear all software breakpoints and verify none remain. "
            "action='condition' — set a break condition expression. "
            "After set/delete/toggle/condition/clear_all, auto-verifies by listing the breakpoint state. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["set", "delete", "toggle", "list", "condition", "clear_all"],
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
        "status":      _status,
        "pause":       _pause,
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
        "module_summary": _module_summary,
        "analyze_function": _analyze_function,
        "current_call_args": _current_call_args,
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


def _workflow_fields(findings: list[dict[str, Any]] | None = None,
                     evidence: list[dict[str, Any]] | None = None,
                     next_actions: list[dict[str, Any]] | None = None,
                     warnings: list[str] | None = None,
                     truncated: bool = False) -> dict[str, Any]:
    return {
        "findings": findings or [],
        "evidence": evidence or [],
        "next_actions": next_actions or [],
        "warnings": warnings or [],
        "truncated": truncated,
    }


# ── P1: Error code refinement ───────────────────────────────────────

def _require_paused(bridge: BridgeCall) -> dict | None:
    """Return None if debugger is paused, otherwise an error dict with actionable message."""
    r = get_debug_state(bridge)
    d = _raw_data(r)
    st = d.get("state") if isinstance(d, dict) else "unknown"
    if st == "paused":
        return None
    if st == "running":
        return _error("DEBUGGER_RUNNING", "Debugger is running. Call pause first, then retry.")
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


def _count_value(value: Any, default: int = 0) -> int:
    if isinstance(value, int):
        return value
    if isinstance(value, str) and value.strip():
        text = value.strip()
        try:
            return int(text, 0)
        except ValueError:
            try:
                return int(text, 16)
            except ValueError:
                return default
    return default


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


MAX_MEMORY_CHUNK = 64 * 1024
MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100


def _hex_to_bytes(hex_text: str) -> bytes | None:
    cleaned = "".join(ch for ch in str(hex_text).strip()
                      if ch not in " \t\r\n,_-")
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) == 0 or len(cleaned) % 2 != 0:
        return None
    try:
        return bytes.fromhex(cleaned)
    except ValueError:
        return None


def _bytes_to_hex(data: bytes) -> str:
    return data.hex().upper()


def _read_memory_bytes(bridge: BridgeCall, addr: str | int, size: int) -> bytes | None:
    if size <= 0:
        return b""
    if size > MAX_MEMORY_CHUNK:
        return None
    addr_text = _hex(addr) if isinstance(addr, int) else str(addr)
    mem_r = read_memory(bridge, addr_text, size=size)
    mem_d = _raw_data(mem_r)
    if not isinstance(mem_d, dict) or not mem_d.get("data"):
        return None
    return _hex_to_bytes(str(mem_d["data"]))


def _is_readable_page(page: dict) -> bool:
    state = _addr_to_int(page.get("state"))
    protect = _addr_to_int(page.get("protect"))
    if state is not None and state != MEM_COMMIT:
        return False
    if protect is None:
        return True
    return not bool(protect & (PAGE_NOACCESS | PAGE_GUARD))


def _iter_readable_ranges(bridge: BridgeCall):
    mm = get_memory_map(bridge)
    pages_data = _raw_data(mm)
    pages = pages_data.get("pages") if isinstance(pages_data, dict) else []
    for page in pages if isinstance(pages, list) else []:
        if not isinstance(page, dict) or not _is_readable_page(page):
            continue
        base = _addr_to_int(page.get("base"))
        size = _addr_to_int(page.get("size"))
        if base is None or size is None or size <= 0:
            continue
        yield base, size, str(page.get("info") or "")


def _is_printable_text(text: str) -> bool:
    return bool(text) and all(ch >= " " or ch in "\t\n\r" for ch in text)


TEXT_HINTS = (
    "\\", "/", ":", ".", "_", "-", "@", "http", "https", "www.",
    ".dll", ".exe", ".pdb", ".sys", ".json", ".xml", ".ini", ".dat",
    "software\\", "system32", "error", "fail", "exception", "debug",
    "create", "open", "read", "write", "query", "process", "thread",
)


def _looks_like_useful_text(text: str, encoding: str, strict: bool) -> bool:
    stripped = text.strip("\x00\r\n\t ")
    if not stripped:
        return False
    if not _is_printable_text(stripped):
        return False

    length = len(stripped)
    lower = stripped.lower()
    has_hint = any(hint in lower for hint in TEXT_HINTS)
    if length < 2:
        return False
    if strict and length < 4 and not has_hint:
        return False

    control_count = 0
    private_or_invalid = 0
    ascii_visible = 0
    alnum = 0
    cjk = 0
    punctuation = 0
    for ch in stripped:
        code = ord(ch)
        category = unicodedata.category(ch)
        if ch in "\t\n\r":
            continue
        if code < 0x20 or 0x7F <= code < 0xA0:
            control_count += 1
        if category in {"Co", "Cs", "Cn"}:
            private_or_invalid += 1
        if 0x20 <= code < 0x7F:
            ascii_visible += 1
        if ch.isalnum():
            alnum += 1
        elif not ch.isspace():
            punctuation += 1
        if 0x3400 <= code <= 0x9FFF or 0xF900 <= code <= 0xFAFF:
            cjk += 1

    if control_count or private_or_invalid:
        return False

    ascii_ratio = ascii_visible / max(1, length)
    alnum_ratio = alnum / max(1, length)
    punctuation_ratio = punctuation / max(1, length)
    cjk_ratio = cjk / max(1, length)

    if ascii_ratio >= 0.5:
        return True
    if has_hint:
        return True
    if strict and cjk_ratio > 0.7 and length < 8:
        return False
    if encoding == "utf-16-le" and strict and ascii_visible == 0 and length < 8:
        return False
    return length >= 8 and alnum_ratio >= 0.5 and punctuation_ratio <= 0.35


def _decode_string_from_bytes(raw: bytes, strict: bool = False) -> tuple[str, str] | None:
    if len(raw) < 2:
        return None

    utf16_end = None
    for i in range(0, max(0, len(raw) - 1), 2):
        if raw[i:i + 2] == b"\x00\x00":
            utf16_end = i
            break
    if utf16_end and utf16_end >= 4:
        try:
            text = raw[:utf16_end].decode("utf-16-le").rstrip("\x00")
            if _looks_like_useful_text(text, "utf-16-le", strict):
                return "utf-16-le", text
        except UnicodeDecodeError:
            pass

    ascii_raw = raw.split(b"\x00", 1)[0]
    for encoding in ("utf-8", "ascii"):
        try:
            text = ascii_raw.decode(encoding).rstrip("\x00")
            if _looks_like_useful_text(text, encoding, strict):
                return encoding, text
        except UnicodeDecodeError:
            continue
    return None


def _normalize_search_text(text: str) -> str:
    skip = set(" ,!.?;:'\"\t\r\n")
    return "".join(ch.lower() for ch in text if ch not in skip)


def _extract_ascii_strings(raw: bytes, base: int, min_len: int = 2):
    start = -1
    current: list[int] = []
    for i, b in enumerate(raw):
        if 0x20 <= b < 0x7F or b in (0x09, 0x0A, 0x0D):
            if start < 0:
                start = i
            current.append(b)
        else:
            if start >= 0 and len(current) >= min_len:
                yield base + start, bytes(current).decode("ascii", errors="ignore")
            start = -1
            current = []
    if start >= 0 and len(current) >= min_len:
        yield base + start, bytes(current).decode("ascii", errors="ignore")


def _search_bytes_python(bridge: BridgeCall, pattern: str, max_results: int) -> list[dict[str, Any]] | dict:
    needle = _hex_to_bytes(pattern)
    if not needle:
        return _error("INVALID_PARAM", "byte search pattern must be even-length hex")
    matches: list[dict[str, Any]] = []
    overlap = max(0, len(needle) - 1)
    for base, size, module in _iter_readable_ranges(bridge):
        offset = 0
        carry = b""
        while offset < size:
            chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
            chunk = _read_memory_bytes(bridge, base + offset, chunk_size)
            if chunk is None:
                offset += chunk_size
                carry = b""
                continue
            scan = carry + chunk
            scan_base = base + offset - len(carry)
            pos = scan.find(needle)
            while pos >= 0:
                addr = scan_base + pos
                matches.append({"addr": _hex(addr), "module": module})
                if len(matches) >= max_results:
                    return matches
                pos = scan.find(needle, pos + 1)
            carry = scan[-overlap:] if overlap else b""
            offset += chunk_size
    return matches


def _search_string_python(bridge: BridgeCall, pattern: str, max_results: int) -> list[dict[str, Any]] | dict:
    normalized = _normalize_search_text(pattern)
    if not normalized:
        return _error("INVALID_PARAM", "string search pattern is empty after normalization")
    matches: list[dict[str, Any]] = []
    carry = 256
    for base, size, module in _iter_readable_ranges(bridge):
        offset = 0
        previous_tail = b""
        while offset < size:
            chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
            chunk = _read_memory_bytes(bridge, base + offset, chunk_size)
            if chunk is None:
                offset += chunk_size
                previous_tail = b""
                continue
            scan = previous_tail + chunk
            scan_base = base + offset - len(previous_tail)
            for addr, text in _extract_ascii_strings(scan, scan_base, min_len=2):
                if normalized in _normalize_search_text(text):
                    matches.append({"addr": _hex(addr), "module": module, "string": text[:512]})
                    if len(matches) >= max_results:
                        return matches
            previous_tail = scan[-carry:]
            offset += chunk_size
    return matches


def _build_break_condition_expr(condition: str, conditions: Any, op: str) -> str | dict:
    if condition:
        expr = condition
    else:
        if not isinstance(conditions, list) or not conditions:
            return _error("MISSING_PARAM", "breakpoint condition requires 'condition' or 'conditions' parameter")
        items = [str(item) for item in conditions if str(item)]
        if len(items) != len(conditions):
            return _error("INVALID_PARAM", "conditions must contain only non-empty strings")
        if op not in ("and", "or"):
            return _error("INVALID_PARAM", "op must be 'and' or 'or'")
        joiner = "&&" if op == "and" else "||"
        expr = joiner.join(f"({item})" for item in items)
    if len(expr) >= 256:
        return _error("INVALID_PARAM", "breakpoint condition is too long")
    return expr


def _write_memory_checked(bridge: BridgeCall, addr: str, data: bytes | str, op: str) -> dict | None:
    hex_data = _bytes_to_hex(data) if isinstance(data, bytes) else str(data)
    expected = len(hex_data[2:] if hex_data.startswith(("0x", "0X")) else hex_data) // 2
    result = write_memory(bridge, addr, hex_data)
    if not result.get("ok"):
        return _remap_bridge_error(result, op)
    written = None
    data_obj = _raw_data(result)
    if isinstance(data_obj, dict):
        written = _addr_to_int(data_obj.get("written"))
    if written is not None and written != expected:
        return _error("WRITE_FAILED", f"{op}: expected to write {expected} byte(s), wrote {written}")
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


def _regs_data(bridge: BridgeCall) -> dict[str, Any]:
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    return regs_d if isinstance(regs_d, dict) else {}


def _ip_from_regs(regs: dict[str, Any]) -> str | None:
    ip = regs.get("rip") or regs.get("eip")
    return str(ip) if ip else None


def _wait_after_debug_command(bridge: BridgeCall, old_ip: str | None = None,
                              timeout_ms: int = 10000, poll_ms: int = 25,
                              same_ip_grace_ms: int = 750) -> dict[str, Any]:
    """Wait for an async x64dbg command to actually complete.

    x64dbg may still report "paused" for a few polls immediately after DbgCmdExec.
    For stepping commands, do not accept a same-IP paused sample until a short grace
    window expires; otherwise the Agent can return stale pre-step context.
    """
    start = time.monotonic()
    deadline = start + timeout_ms / 1000
    same_ip_deadline = start + min(timeout_ms, same_ip_grace_ms) / 1000
    saw_running = False
    polls = 0
    last_state = "unknown"
    last_regs: dict[str, Any] = {}
    last_ip = None

    while True:
        polls += 1
        state_r = get_debug_state(bridge)
        last_state = _state_text(state_r)

        if last_state == "running":
            saw_running = True
            if time.monotonic() >= deadline:
                return {
                    "state": last_state,
                    "regs": last_regs,
                    "ip": last_ip,
                    "saw_running": saw_running,
                    "polls": polls,
                    "timed_out": True,
                    "did_not_advance": False,
                }
            time.sleep(poll_ms / 1000)
            continue

        if last_state == "paused":
            last_regs = _regs_data(bridge)
            last_ip = _ip_from_regs(last_regs)
            advanced = old_ip is None or (last_ip is not None and last_ip != old_ip)
            now = time.monotonic()
            if advanced or saw_running or now >= same_ip_deadline or now >= deadline:
                return {
                    "state": last_state,
                    "regs": last_regs,
                    "ip": last_ip,
                    "saw_running": saw_running,
                    "polls": polls,
                    "timed_out": False,
                    "did_not_advance": bool(old_ip and last_ip == old_ip),
                }

        else:
            return {
                "state": last_state,
                "regs": last_regs,
                "ip": last_ip,
                "saw_running": saw_running,
                "polls": polls,
                "timed_out": False,
                "did_not_advance": False,
            }

        if time.monotonic() >= deadline:
            return {
                "state": last_state,
                "regs": last_regs,
                "ip": last_ip,
                "saw_running": saw_running,
                "polls": polls,
                "timed_out": True,
                "did_not_advance": bool(old_ip and last_ip == old_ip),
            }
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


def _is_rwx_page(page: dict) -> bool:
    protect = _addr_to_int(page.get("protect"))
    return bool(protect is not None and protect & 0x40)


def _protect_text(protect_value: Any) -> str:
    protect = _addr_to_int(protect_value)
    if protect is None:
        return str(protect_value or "")
    base = protect & 0xFF
    names = {
        0x01: "NOACCESS",
        0x02: "R",
        0x04: "RW",
        0x08: "WC",
        0x10: "X",
        0x20: "XR",
        0x40: "XRW",
        0x80: "XWC",
    }
    suffix = []
    if protect & PAGE_GUARD:
        suffix.append("GUARD")
    name = names.get(base, _hex(protect))
    return "|".join([name, *suffix]) if suffix else name


def _get_modules_list(bridge: BridgeCall) -> list[dict[str, Any]]:
    mods_r = get_modules(bridge)
    mods_d = _raw_data(mods_r)
    mods = mods_d.get("modules") if isinstance(mods_d, dict) else []
    return [m for m in mods if isinstance(m, dict)] if isinstance(mods, list) else []


def _merge_module_info(bridge: BridgeCall, module: dict[str, Any]) -> dict[str, Any]:
    result = dict(module)
    base = result.get("base")
    if base:
        info_r = get_module_info(bridge, addr=str(base))
        info_d = _raw_data(info_r)
        if isinstance(info_d, dict):
            for key in ("base", "name", "path", "size"):
                if info_d.get(key):
                    result[key] = info_d[key]
    return result


def _resolve_module_arg(bridge: BridgeCall, module_arg: str = "") -> dict[str, Any] | None:
    if not module_arg:
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None
        return _resolve_module_for(bridge, str(ip)) if ip else None

    module_arg = str(module_arg).strip()
    module_addr = _addr_to_int(module_arg)
    modules = _get_modules_list(bridge)

    if module_addr is not None:
        for mod in modules:
            base = _addr_to_int(mod.get("base"))
            size = _addr_to_int(mod.get("size"))
            if base is not None and size is not None and base <= module_addr < base + size:
                enriched = _merge_module_info(bridge, mod)
                enriched["rva"] = _hex(module_addr - base)
                return enriched
        info_r = get_module_info(bridge, addr=_hex(module_addr))
        info_d = _raw_data(info_r)
        return info_d if isinstance(info_d, dict) and info_d.get("base") else None

    info_r = get_module_info(bridge, name=module_arg)
    info_d = _raw_data(info_r)
    if isinstance(info_d, dict) and info_d.get("base"):
        return info_d

    needle = module_arg.lower()
    for mod in modules:
        if needle in str(mod.get("name", "")).lower():
            return _merge_module_info(bridge, mod)
    return None


def _module_pages(bridge: BridgeCall, module: dict[str, Any], limit: int) -> tuple[list[dict[str, Any]], int, int]:
    base = _addr_to_int(module.get("base"))
    size = _addr_to_int(module.get("size"))
    if base is None or size is None:
        return [], 0, 0

    mm_r = get_memory_map(bridge)
    mm_d = _raw_data(mm_r)
    raw_pages = mm_d.get("pages") if isinstance(mm_d, dict) else []

    pages: list[dict[str, Any]] = []
    exec_count = 0
    rwx_count = 0
    for page in raw_pages if isinstance(raw_pages, list) else []:
        if not isinstance(page, dict):
            continue
        page_base = _addr_to_int(page.get("base"))
        if page_base is None or not (base <= page_base < base + size):
            continue
        entry = {
            "base": page.get("base"),
            "size": page.get("size"),
            "protect": _protect_text(page.get("protect")),
            "type": page.get("type"),
            "info": page.get("info") or "",
        }
        if _is_executable_page(page):
            exec_count += 1
            if len(pages) < limit:
                pages.append(entry)
        if _is_rwx_page(page):
            rwx_count += 1
    return pages, exec_count, rwx_count


API_GROUPS: tuple[tuple[str, tuple[str, ...]], ...] = (
    ("anti_debug", ("isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
                    "outputdebugstring", "debugactiveprocess", "queryperformancecounter")),
    ("dynamic_import", ("loadlibrary", "getprocaddress", "ldrload", "ldrgetprocedureaddress")),
    ("process_thread", ("createprocess", "openprocess", "virtualalloc", "virtualprotect",
                        "writeprocessmemory", "createremotethread", "createfilemapping", "mapviewoffile")),
    ("file", ("createfile", "readfile", "writefile", "deletefile", "movefile", "gettemp", "findfirstfile")),
    ("registry", ("regopen", "regcreate", "regset", "regquery", "regdelete")),
    ("network", ("winhttp", "internet", "wsastartup", "connect", "send", "recv", "http", "url")),
    ("crypto", ("crypt", "bcrypt", "advapi", "hash", "encrypt", "decrypt")),
    ("service", ("openscmanager", "createservice", "startservice", "controlservice")),
)


def _api_categories(name: Any) -> list[str]:
    text = str(name or "").lower()
    if not text:
        return []
    return [group for group, keywords in API_GROUPS if any(keyword in text for keyword in keywords)]


def _pick_name(item: dict[str, Any]) -> str:
    return str(item.get("undecorated_name") or item.get("undecorated") or item.get("name") or item.get("decorated") or "")


def _limited_named_items(items: list[Any], limit: int, addr_key: str) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = _pick_name(item)
        if not name:
            continue
        entry = {"name": name}
        if item.get(addr_key):
            entry["addr"] = item.get(addr_key)
        if item.get("iat_va"):
            entry["iat_va"] = item.get("iat_va")
        if item.get("forwarded") is not None:
            entry["forwarded"] = item.get("forwarded")
        categories = _api_categories(name)
        if categories:
            entry["categories"] = categories
        result.append(entry)
        if len(result) >= limit:
            break
    return result


def _read_pointer(bridge: BridgeCall, addr: int) -> str | None:
    raw = _read_memory_bytes(bridge, addr, 8)
    if raw is None or len(raw) < 8:
        return None
    return _hex(int.from_bytes(raw[:8], "little"))


def _describe_value(bridge: BridgeCall, value: Any, decode_string: bool = True) -> dict[str, Any]:
    addr = _addr_to_int(value)
    if addr is None:
        return {"value": str(value)}

    text = _hex(addr)
    result: dict[str, Any] = {"value": text}
    module = _resolve_module_for(bridge, text)
    module_display = _build_module_display(module)
    if module_display:
        result["module"] = module_display

    page = _resolve_page_for(bridge, text)
    executable_page = False
    if page:
        executable_page = _is_executable_page(page)
        result["page"] = {
            "base": page.get("base"),
            "protect": _protect_text(page.get("protect")),
            "info": page.get("info") or "",
        }

    if decode_string and not executable_page:
        raw = _read_memory_bytes(bridge, addr, min(512, MAX_MEMORY_CHUNK))
    else:
        raw = None
    if raw:
        decoded = _decode_string_from_bytes(raw, strict=True)
        if decoded:
            encoding, text_value = decoded
            result["string"] = text_value[:300]
            result["encoding"] = encoding
    return result


def _current_call_args_data(bridge: BridgeCall, stack_args: int) -> tuple[dict[str, Any] | None, str | None]:
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    if not isinstance(regs_d, dict):
        return None, "registers are unavailable"

    ip = regs_d.get("rip") or regs_d.get("eip")
    instruction = None
    target = None
    is_call_site = False
    if ip:
        disasm_r = disassemble(bridge, str(ip), count=1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                ins = instrs[0]
                if isinstance(ins, dict):
                    instruction = {"addr": ins.get("address"), "instr": ins.get("instruction")}
                    instr_text = str(ins.get("instruction") or "")
                    is_call_site = instr_text.strip().lower().startswith("call")
                    if instr_text.strip().lower().startswith("call") and ins.get("branch_dest"):
                        target = _describe_value(bridge, ins.get("branch_dest"), decode_string=False)

    args: dict[str, Any] = {}
    for reg_name in ("rcx", "rdx", "r8", "r9"):
        if regs_d.get(reg_name) is not None:
            args[reg_name] = _describe_value(bridge, regs_d.get(reg_name))

    rsp = _addr_to_int(regs_d.get("rsp") or regs_d.get("esp"))
    stack: list[dict[str, Any]] = []
    if rsp is not None:
        for idx in range(stack_args):
            offset = 0x20 + idx * 8
            value = _read_pointer(bridge, rsp + offset)
            stack.append({
                "index": idx + 5,
                "addr": _hex(rsp + offset),
                "value": _describe_value(bridge, value) if value else None,
            })

    data = {
        "ip": ip,
        "instruction": instruction,
        "is_call_site": is_call_site,
        "call_target": target,
        "convention": "win64",
        "register_args": args,
        "stack_args": stack,
    }
    return data, None


def _xref_summary(bridge: BridgeCall, addr: str, limit: int) -> list[dict[str, Any]]:
    xr = get_xrefs(bridge, addr)
    xr_data = _raw_data(xr)
    raw_xrefs = xr_data.get("xrefs", []) if isinstance(xr_data, dict) else []
    result: list[dict[str, Any]] = []
    for xref in raw_xrefs if isinstance(raw_xrefs, list) else []:
        if not isinstance(xref, dict):
            continue
        x_addr = xref.get("addr")
        entry = {"addr": x_addr, "type": xref.get("type", "unknown")}
        if x_addr:
            mod = _resolve_module_for(bridge, str(x_addr))
            module_display = _build_module_display(mod)
            if module_display:
                entry["module"] = module_display
        result.append(entry)
        if len(result) >= limit:
            break
    return result


def _instruction_immediates(instruction: str) -> list[str]:
    values = []
    for match in re.findall(r"0x[0-9A-Fa-f]+", instruction):
        addr = _addr_to_int(match)
        if addr is not None and addr >= 0x10000:
            values.append(_hex(addr))
    return values


def _symbol_bounds_for_addr(bridge: BridgeCall, addr: str) -> dict[str, Any] | None:
    target = _addr_to_int(addr)
    module = _resolve_module_for(bridge, addr)
    if target is None or not module or not module.get("base"):
        return None

    syms_r = get_symbols(bridge, str(module["base"]))
    syms_d = _raw_data(syms_r)
    raw_symbols = syms_d.get("symbols", []) if isinstance(syms_d, dict) else []
    if not isinstance(raw_symbols, list):
        return None

    symbols: list[tuple[int, dict[str, Any]]] = []
    for sym in raw_symbols:
        if not isinstance(sym, dict):
            continue
        sym_addr = _addr_to_int(sym.get("address"))
        name = _pick_name(sym)
        if sym_addr is None or not name:
            continue
        symbols.append((sym_addr, sym))
    if not symbols:
        return None

    symbols.sort(key=lambda item: item[0])
    previous: tuple[int, dict[str, Any]] | None = None
    following: tuple[int, dict[str, Any]] | None = None
    for sym_addr, sym in symbols:
        if sym_addr <= target:
            previous = (sym_addr, sym)
            continue
        following = (sym_addr, sym)
        break

    if not previous:
        return None
    start_addr, start_sym = previous
    distance = target - start_addr
    if distance > 0x2000:
        return None

    end_addr = following[0] if following and 0 < following[0] - start_addr <= 0x20000 else None
    confidence = "medium" if distance <= 0x400 else "low"
    result = {
        "start": _hex(start_addr),
        "end": _hex(end_addr) if end_addr else None,
        "size": _hex(end_addr - start_addr) if end_addr else None,
        "source": "symbols",
        "confidence": confidence,
        "symbol": _pick_name(start_sym),
    }
    return result


def _resolve_memory_operands(instr_text: str, bridge: BridgeCall) -> str | None:
    """Extract [addr] from instruction and resolve memory value."""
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
    ip_int = _addr_to_int(ip)
    bp_r = get_breakpoints(bridge)
    bp_data = _raw_data(bp_r)
    if not isinstance(bp_data, list):
        return None
    for b in bp_data:
        if not isinstance(b, dict):
            continue
        bp_addr = _addr_to_int(b.get("address"))
        if ip_int is not None and bp_addr == ip_int and b.get("enabled"):
            return {"addr": b.get("address"), "type": b.get("type"),
                    "condition": b.get("break_condition"), "name": b.get("name")}
    return None


def _breakpoint_list(bridge: BridgeCall) -> list[dict[str, Any]]:
    bp_r = get_breakpoints(bridge)
    bp_data = _raw_data(bp_r)
    if not isinstance(bp_data, list):
        return []
    return [b for b in bp_data if isinstance(b, dict)]


def _breakpoint_summary_items(bridge: BridgeCall) -> list[dict[str, Any]]:
    return [{"addr": b.get("address"), "enabled": b.get("enabled"),
             "type": b.get("type"), "condition": b.get("break_condition"),
             "name": b.get("name")}
            for b in _breakpoint_list(bridge)]


def _stop_reason(bridge: BridgeCall, state: str, ip: str | None,
                 timed_out: bool = False) -> dict[str, Any]:
    if state == "running":
        return {
            "type": "wait_timeout" if timed_out else "running",
            "message": "debuggee is still running" if timed_out else "debuggee is running",
        }
    if state == "stopped":
        return {"type": "process_exit", "message": "debuggee is stopped or exited"}
    if state != "paused":
        return {"type": "unknown_state", "message": f"debugger state is {state}"}

    bp = _check_breakpoint_hit(bridge, ip)
    if bp:
        return {"type": "breakpoint", "message": "stopped at enabled breakpoint", "breakpoint": bp}

    instr = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs and isinstance(instrs[0], dict):
                instr = str(instrs[0].get("instruction") or "")
    if instr and instr.strip().lower().startswith("int3"):
        return {"type": "trap_or_exception", "message": "paused at int3/trap instruction", "instruction": instr}

    return {"type": "unknown_paused", "message": "paused for an unknown debugger event"}


def _find_breakpoint(bridge: BridgeCall, addr: str, bp_type: str | None = None) -> dict | None:
    target = _addr_to_int(addr)
    if target is None:
        return None
    bp_r = get_breakpoints(bridge)
    bp_data = _raw_data(bp_r)
    if not isinstance(bp_data, list):
        return None
    for bp in bp_data:
        if not isinstance(bp, dict):
            continue
        bp_addr = _addr_to_int(bp.get("address"))
        if bp_addr == target and (bp_type is None or bp.get("type") == bp_type):
            return bp
    return None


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

def _status(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    _ = args
    state_r = get_debug_state(bridge)
    if not state_r.get("ok"):
        return _remap_bridge_error(state_r, "status")

    state_d = _raw_data(state_r)
    st = state_d.get("state") if isinstance(state_d, dict) else "unknown"
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [{"type": "debugger_state", "state": st}]
    next_actions: list[dict[str, Any]] = []

    modules = _get_modules_list(bridge)
    module_count = len(modules)

    thread_count = None
    current_thread = None
    thr_r = get_threads(bridge)
    thr_d = _raw_data(thr_r)
    if isinstance(thr_d, dict):
        threads = thr_d.get("threads", [])
        thread_count = len(threads) if isinstance(threads, list) else 0
        current_thread = thr_d.get("current_thread")

    breakpoint_count = None
    bp_r = get_breakpoints(bridge)
    bp_d = _raw_data(bp_r)
    if isinstance(bp_d, list):
        breakpoint_count = len(bp_d)

    ip = None
    module_display = None
    if st == "paused":
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            ip = regs_d.get("rip") or regs_d.get("eip")
            if ip:
                module_display = _build_module_display(_resolve_module_for(bridge, str(ip)))
                evidence.append({"type": "ip", "addr": ip, "module": module_display})
        next_actions.extend([
            {"tool": "state", "args": {}, "reason": "get full paused context"},
            {"tool": "analyze_function", "args": {"addr": str(ip)} if ip else {}, "reason": "summarize code at current IP"},
            {"tool": "module_summary", "args": {}, "reason": "triage current module"},
        ])
    elif st == "running":
        findings.append({"type": "state", "message": "debuggee is running; analysis tools require pause"})
        next_actions.append({"tool": "pause", "args": {}, "reason": "pause the target before analysis"})
    elif st == "stopped":
        warnings.append("No active debug target is loaded.")

    summary = f"Debugger {st}"
    if ip:
        summary += f" at {ip}"
    if module_display:
        summary += f" ({module_display})"

    return _ok(summary,
               state=st,
               ip=ip,
               module=module_display,
               modules=module_count,
               threads={"count": thread_count, "current": current_thread},
               breakpoints=breakpoint_count,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings))


def _pause(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    timeout_ms = _int_arg(args, "timeout_ms", 5000, 0, 60000)
    state_r = get_debug_state(bridge)
    if not state_r.get("ok"):
        return _remap_bridge_error(state_r, "pause status")

    st = _state_text(state_r)
    if st == "stopped":
        return _error("DEBUGGER_STOPPED", "No debug target is loaded. Open an executable first.")

    if st != "paused":
        pause_r = debug_pause(bridge)
        if not pause_r.get("ok"):
            return _remap_bridge_error(pause_r, "pause")
        state_r = _wait_while_running(bridge, timeout_ms=timeout_ms)
        st = _state_text(state_r)

    if st == "running":
        return _ok("Pause timed out; debuggee is still running",
                   state="running",
                   timed_out=True,
                   **_workflow_fields(
                       findings=[{"type": "state", "message": "debuggee did not pause before timeout"}],
                       next_actions=[{"tool": "pause", "args": {"timeout_ms": str(max(timeout_ms, 10000))},
                                      "reason": "retry with a longer timeout"}],
                       warnings=["x64dbg still reports running; paused-only analysis tools will fail."],
                   ))

    if st != "paused":
        return _ok(f"Debugger is {st}", state=st,
                   **_workflow_fields(warnings=[f"Unexpected debugger state after pause: {st}"]))

    result = _state({"disasm_count": "8", "stack_frames": "3",
                     "include_threads": "true", "include_breakpoints": "true"}, bridge)
    if result.get("ok") and isinstance(result.get("data"), dict):
        result["data"].update(_workflow_fields(
            evidence=[{"type": "debugger_state", "state": "paused"}],
            next_actions=[
                {"tool": "analyze_function", "args": {}, "reason": "summarize code at current IP"},
                {"tool": "module_summary", "args": {}, "reason": "triage current module"},
            ],
        ))
    return result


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
    step_r = step_fn(bridge)
    if not step_r.get("ok"):
        return _remap_bridge_error(step_r, label.lower())

    old_ip = before_d.get("rip") or before_d.get("eip")

    # Wait for the async step command to complete. x64dbg can briefly report
    # paused with the old RIP immediately after DbgCmdExec.
    wait_info = _wait_after_debug_command(bridge, old_ip=str(old_ip) if old_ip else None,
                                          timeout_ms=10000)
    st = str(wait_info.get("state") or "unknown")

    # Watch: snapshot memory after step
    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    # Get regs after
    after_d = wait_info.get("regs")
    if not isinstance(after_d, dict) or not after_d:
        after_d = _regs_data(bridge)

    # Diff
    changes = _changed_regs(before_d, after_d)
    ip = after_d.get("rip") or after_d.get("eip")
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [{
        "type": "step_wait",
        "polls": wait_info.get("polls"),
        "saw_running": wait_info.get("saw_running"),
        "timed_out": wait_info.get("timed_out"),
    }]
    if wait_info.get("did_not_advance"):
        warnings.append("Step command completed but instruction pointer did not advance.")
        findings.append({
            "type": "step_did_not_advance",
            "message": "RIP/EIP is unchanged after stepping; a breakpoint or debugger event may have re-stopped at the same address.",
        })
    if wait_info.get("timed_out"):
        warnings.append("Timed out waiting for step command to complete.")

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
    bp = _check_breakpoint_hit(bridge, str(ip) if ip else None)
    if bp and not wait_info.get("did_not_advance"):
        return _state({}, bridge)

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
               module=module_display,
               instruction=instr,
               disasm=disasm_list,
               changed_regs=changes if changes else None,
               watched_memory=watched if watched else None,
               **_workflow_fields(findings=findings, evidence=evidence, warnings=warnings))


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

    step_r = debug_step_out(bridge)
    if not step_r.get("ok"):
        return _remap_bridge_error(step_r, "step out")

    wait_info = _wait_after_debug_command(bridge, old_ip=str(old_ip) if old_ip else None,
                                          timeout_ms=30000)
    st = str(wait_info.get("state") or "unknown")
    after_d = wait_info.get("regs")
    if not isinstance(after_d, dict) or not after_d:
        after_d = _regs_data(bridge)
    ip = after_d.get("rip") or after_d.get("eip")

    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [{
        "type": "step_out_wait",
        "polls": wait_info.get("polls"),
        "saw_running": wait_info.get("saw_running"),
        "timed_out": wait_info.get("timed_out"),
    }]

    stopped_at_ret = False
    executed_ret = False
    return_addr = None
    if st == "paused" and ip:
        ret_disasm_r = disassemble(bridge, str(ip), count=1)
        ret_disasm_d = _raw_data(ret_disasm_r)
        ret_instr = None
        if isinstance(ret_disasm_d, dict):
            instrs = ret_disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs and isinstance(instrs[0], dict):
                ret_instr = str(instrs[0].get("instruction") or "").strip().lower()
        if ret_instr and ret_instr.startswith("ret"):
            stopped_at_ret = True
            ret_eval = evaluate(bridge, "[rsp]" if "rsp" in after_d else "[esp]")
            ret_eval_d = _raw_data(ret_eval)
            if isinstance(ret_eval_d, dict):
                return_addr = ret_eval_d.get("value")
            evidence.append({"type": "step_out_ret", "ret_ip": ip, "return_addr": return_addr})

            ret_step_r = debug_step_in(bridge)
            if ret_step_r.get("ok"):
                ret_wait = _wait_after_debug_command(bridge, old_ip=str(ip), timeout_ms=10000)
                evidence.append({
                    "type": "step_out_execute_ret",
                    "polls": ret_wait.get("polls"),
                    "saw_running": ret_wait.get("saw_running"),
                    "timed_out": ret_wait.get("timed_out"),
                })
                st = str(ret_wait.get("state") or "unknown")
                final_regs = ret_wait.get("regs")
                if isinstance(final_regs, dict) and final_regs:
                    after_d = final_regs
                else:
                    after_d = _regs_data(bridge)
                ip = after_d.get("rip") or after_d.get("eip")
                executed_ret = True
                if ret_wait.get("timed_out"):
                    warnings.append("Timed out while executing RET during step_out.")
                if return_addr and ip and _addr_to_int(str(ip)) != _addr_to_int(str(return_addr)):
                    warnings.append(f"step_out executed RET but stopped at {ip}, not expected return address {return_addr}.")
                    findings.append({
                        "type": "step_out_unexpected_ip",
                        "message": "RET execution did not stop at the stack return address.",
                        "expected": return_addr,
                        "actual": ip,
                    })
            else:
                warnings.append("step_out stopped at RET but failed to execute RET to caller.")
                findings.append({
                    "type": "step_out_stopped_before_return",
                    "message": "Underlying StepOut stopped at RET and the follow-up RET step failed.",
                    "ret_ip": ip,
                    "return_addr": return_addr,
                })

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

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

    bp = _check_breakpoint_hit(bridge, str(ip) if ip else None)
    if bp:
        return _state({}, bridge)

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
               return_addr=return_addr,
               stopped_at_ret=stopped_at_ret,
               executed_ret=executed_ret,
               module=module_display,
               instruction=instr,
               disasm=disasm_list,
               changed_regs=changes if changes else None,
               watched_memory=watched if watched else None,
               **_workflow_fields(findings=findings, evidence=evidence, warnings=warnings))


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

    existing_bp = _find_breakpoint(bridge, addr, bp_type="normal")
    created_temp_bp = False
    toggled_existing_bp = False
    if existing_bp:
        if not existing_bp.get("enabled"):
            toggle_r = toggle_breakpoint(bridge, addr)
            if not toggle_r.get("ok"):
                return _remap_bridge_error(toggle_r, f"go_to enable breakpoint at {addr}")
            toggled_existing_bp = True
    else:
        set_r = set_breakpoint(bridge, addr, bp_type="normal")
        if not set_r.get("ok"):
            return _remap_bridge_error(set_r, f"go_to set temporary breakpoint at {addr}")
        created_temp_bp = True

    run_r = debug_run(bridge)
    if not run_r.get("ok"):
        if created_temp_bp:
            delete_breakpoint(bridge, addr)
        elif toggled_existing_bp:
            toggle_breakpoint(bridge, addr)
        return _remap_bridge_error(run_r, "go_to run")

    state_r = _wait_while_running(bridge, timeout_ms=30000)
    st = _state_text(state_r)

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    if created_temp_bp:
        delete_breakpoint(bridge, addr)
    elif toggled_existing_bp:
        toggle_breakpoint(bridge, addr)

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
    before_d = _regs_data(bridge)
    old_ip = _ip_from_regs(before_d)
    run_r = debug_run(bridge)
    if not run_r.get("ok"):
        return _remap_bridge_error(run_r, "run")
    wait_info = _wait_after_debug_command(bridge, old_ip=old_ip, timeout_ms=timeout_ms,
                                          same_ip_grace_ms=750)
    st = str(wait_info.get("state") or "unknown")
    if st == "running":
        reason = _stop_reason(bridge, st, None, timed_out=True)
        return _ok("Still running (timeout)",
                   state="running", ip=None, timed_out=True,
                   stop_reason=reason,
                   **_workflow_fields(
                       evidence=[{"type": "run_wait", "timeout_ms": timeout_ms,
                                  "polls": wait_info.get("polls")}],
                       warnings=["MCP wait timed out; debuggee is still running and was not paused."],
                   ))
    if st == "stopped":
        return _ok("Debugged process exited",
                   state="stopped", ip=None, timed_out=False,
                   stop_reason=_stop_reason(bridge, st, None))
    result = _state({"disasm_count": "8", "stack_frames": "3",
                     "include_threads": "true", "include_breakpoints": "true"}, bridge)
    if result.get("ok") and isinstance(result.get("data"), dict):
        ip = result["data"].get("ip")
        result["data"]["timed_out"] = False
        result["data"]["stop_reason"] = _stop_reason(bridge, st, str(ip) if ip else None)
        result["data"].setdefault("evidence", [])
        if isinstance(result["data"]["evidence"], list):
            result["data"]["evidence"].append({
                "type": "run_wait",
                "timeout_ms": timeout_ms,
                "polls": wait_info.get("polls"),
                "saw_running": wait_info.get("saw_running"),
            })
    return result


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

    # Try string via primitive read_memory + Python decoding.
    raw_string = _read_memory_bytes(bridge, addr, min(1024, MAX_MEMORY_CHUNK))
    if raw_string:
        decoded = _decode_string_from_bytes(raw_string)
        if decoded:
            encoding, text = decoded
            summary = f"String at {addr}: \"{text[:80]}{'...' if len(text)>80 else ''}\""
            return _ok(summary, type="string", addr=addr,
                       module=module_display, string=text, encoding=encoding,
                       label=label_text if label_text else None,
                       comment=comment_text if comment_text else None)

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


def _module_summary(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err

    module_arg = _str_arg(args, "module")
    limit = _int_arg(args, "count", 25, 1, 100)
    module = _resolve_module_arg(bridge, module_arg)
    if not module or not module.get("base"):
        target = module_arg or "current IP module"
        return _error("NOT_FOUND", f"Module not found: {target}")

    module = _merge_module_info(bridge, module)
    base = str(module.get("base"))
    name = str(module.get("name") or base)
    size = module.get("size")
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [
        {"type": "module", "name": name, "base": base, "size": size, "path": module.get("path")}
    ]

    imports_raw: list[Any] = []
    imports_count = 0
    imports_source = "enum_imports"
    imports_r = enum_imports(bridge, addr=base)
    imports_d = _raw_data(imports_r)
    imports_enum_ok = isinstance(imports_d, dict)
    if isinstance(imports_d, dict):
        imports_raw = imports_d.get("imports", []) if isinstance(imports_d.get("imports"), list) else []
        imports_count = _count_value(imports_d.get("count"), len(imports_raw))

    exports_raw: list[Any] = []
    exports_count = 0
    exports_source = "enum_exports"
    exports_r = enum_exports(bridge, addr=base)
    exports_d = _raw_data(exports_r)
    exports_enum_ok = isinstance(exports_d, dict)
    if isinstance(exports_d, dict):
        exports_raw = exports_d.get("exports", []) if isinstance(exports_d.get("exports"), list) else []
        exports_count = _count_value(exports_d.get("count"), len(exports_raw))

    symbols_sample: list[dict[str, Any]] = []
    symbols_raw: list[Any] = []
    symbols_count = 0
    symbols_r = get_symbols(bridge, base)
    symbols_d = _raw_data(symbols_r)
    if isinstance(symbols_d, dict):
        symbols_raw = symbols_d.get("symbols", [])
        if isinstance(symbols_raw, list):
            symbols_count = len(symbols_raw)
            for sym in symbols_raw:
                if not isinstance(sym, dict):
                    continue
                name_text = _pick_name(sym)
                if not name_text:
                    continue
                symbols_sample.append({
                    "name": name_text,
                    "addr": sym.get("address"),
                    "type": sym.get("type"),
                })
                if len(symbols_sample) >= limit:
                    break
    else:
        warnings.append("Symbols could not be enumerated for this module.")

    symbol_imports = [
        sym for sym in symbols_raw
        if isinstance(sym, dict) and str(sym.get("type", "")).lower() == "import"
    ] if isinstance(symbols_raw, list) else []
    symbol_exports = [
        sym for sym in symbols_raw
        if isinstance(sym, dict) and str(sym.get("type", "")).lower() == "export"
    ] if isinstance(symbols_raw, list) else []

    import_addr_key = "iat_va"
    if (not imports_enum_ok or imports_count == 0) and symbol_imports:
        imports_raw = symbol_imports
        imports_count = len(symbol_imports)
        imports_source = "symbols"
        import_addr_key = "address"
        warnings.append("enum_imports unavailable or empty; imports derived from symbols.")
    elif not imports_enum_ok:
        warnings.append("Imports could not be enumerated for this module.")

    export_addr_key = "va"
    if (not exports_enum_ok or exports_count == 0) and symbol_exports:
        exports_raw = symbol_exports
        exports_count = len(symbol_exports)
        exports_source = "symbols"
        export_addr_key = "address"
        warnings.append("enum_exports unavailable or empty; exports derived from symbols.")
    elif not exports_enum_ok:
        warnings.append("Exports could not be enumerated for this module.")

    evidence.append({"type": "imports", "count": imports_count, "source": imports_source})
    evidence.append({"type": "exports", "count": exports_count, "source": exports_source})

    import_sample = _limited_named_items(imports_raw, limit, import_addr_key)
    export_sample = _limited_named_items(exports_raw, limit, export_addr_key)
    interesting_imports = [item for item in import_sample if item.get("categories")]

    category_counts: dict[str, int] = {}
    for item in imports_raw:
        if not isinstance(item, dict):
            continue
        for category in _api_categories(_pick_name(item)):
            category_counts[category] = category_counts.get(category, 0) + 1

    for category, count in sorted(category_counts.items()):
        findings.append({
            "type": "api_surface",
            "category": category,
            "count": count,
            "message": f"imports suggest {category.replace('_', ' ')} behavior",
        })

    pages, executable_page_count, rwx_page_count = _module_pages(bridge, module, limit)
    evidence.append({"type": "memory_pages", "executable": executable_page_count, "rwx": rwx_page_count})
    if rwx_page_count:
        findings.append({
            "type": "memory_permission",
            "severity": "suspicious",
            "message": f"{rwx_page_count} executable writable page(s) in module range",
        })

    strings_data = None
    strings_result = _strings({"module": base, "count": str(limit), "min_length": "4"}, bridge)
    if strings_result.get("ok"):
        strings_data = strings_result.get("data")
        if isinstance(strings_data, dict):
            evidence.append({"type": "strings", "sample_count": strings_data.get("count")})
    else:
        warnings.append("String scan failed for this module.")

    current_ip = None
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    if isinstance(regs_d, dict):
        current_ip = regs_d.get("rip") or regs_d.get("eip")

    next_actions: list[dict[str, Any]] = [
        {"tool": "symbols", "args": {"query": "CreateFile", "module": name}, "reason": "search for concrete file APIs if file behavior matters"},
        {"tool": "strings", "args": {"module": base, "count": str(limit)}, "reason": "expand embedded string evidence"},
    ]
    current_module = _resolve_module_for(bridge, str(current_ip)) if current_ip else None
    if current_module and current_module.get("base") == base:
        next_actions.insert(0, {"tool": "analyze_function", "args": {"addr": str(current_ip)}, "reason": "summarize current function in this module"})
    if interesting_imports:
        first_iat = interesting_imports[0].get("iat_va") or interesting_imports[0].get("addr")
        if first_iat:
            next_actions.append({"tool": "xrefs",
                                 "args": {"addr": str(first_iat)},
                                 "reason": "find code references to the first interesting import thunk"})

    truncated = (
        len(imports_raw) > limit or len(exports_raw) > limit or
        symbols_count > limit or executable_page_count > len(pages) or
        (isinstance(strings_data, dict) and _count_value(strings_data.get("count")) >= limit)
    )

    summary = (
        f"Module {name} at {base}: {imports_count} import(s), {exports_count} export(s), "
        f"{symbols_count} symbol(s), {executable_page_count} executable page(s)"
    )
    if category_counts:
        summary += " | API surface: " + ", ".join(f"{k}={v}" for k, v in sorted(category_counts.items()))

    return _ok(summary,
               module={
                   "name": name,
                   "base": base,
                   "size": size,
                   "path": module.get("path"),
               },
               imports={"count": imports_count, "source": imports_source,
                        "sample": import_sample, "interesting": interesting_imports},
               exports={"count": exports_count, "source": exports_source, "sample": export_sample},
               symbols={"count": symbols_count, "sample": symbols_sample},
               strings=strings_data,
               executable_pages={"count": executable_page_count, "rwx_count": rwx_page_count, "sample": pages},
               api_categories=category_counts,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings, truncated=truncated))


def _analyze_function(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err

    addr = _str_arg(args, "addr")
    if not addr:
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        addr = str(regs_d.get("rip") or regs_d.get("eip") or "") if isinstance(regs_d, dict) else ""
    if not addr:
        return _error("MISSING_PARAM", "analyze_function requires addr or a paused current IP")
    if _addr_to_int(addr) is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")

    max_instr = _int_arg(args, "count", 80, 1, 200)
    include_disasm = _bool_arg(args, "include_disasm", True)
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    next_actions: list[dict[str, Any]] = []

    func_r = get_function_info(bridge, addr)
    func_d = _raw_data(func_r)
    if isinstance(func_d, dict) and func_d.get("ok"):
        start = str(func_d.get("start"))
        end = str(func_d.get("end"))
        function = {
            "start": start,
            "end": end,
            "size": func_d.get("size"),
            "source": "x64dbg",
            "confidence": "high",
        }
    else:
        symbol_bounds = _symbol_bounds_for_addr(bridge, addr)
        if symbol_bounds:
            start = str(symbol_bounds.get("start"))
            end = str(symbol_bounds.get("end")) if symbol_bounds.get("end") else None
            function = symbol_bounds
            warnings.append("x64dbg has no function boundary for this address; using nearest symbol bounds.")
            findings.append({
                "type": "function_boundary",
                "message": "function boundary derived from nearest symbols",
                "confidence": symbol_bounds.get("confidence"),
            })
        else:
            start = addr
            end = None
            function = {
                "start": start,
                "end": None,
                "size": None,
                "source": "heuristic_window",
                "confidence": "low",
            }
            warnings.append("x64dbg has no function boundary for this address; analysis uses a forward instruction window.")
            findings.append({"type": "function_boundary", "message": "function boundary is unknown", "confidence": "low"})

    module_display = _build_module_display(_resolve_module_for(bridge, start))
    evidence.append({
        "type": "function",
        "start": start,
        "end": end,
        "module": module_display,
        "source": function.get("source"),
        "confidence": function.get("confidence"),
    })

    disasm_r = disassemble(bridge, start, count=max_instr, end=end)
    disasm_d = _raw_data(disasm_r)
    instrs = disasm_d.get("instructions", []) if isinstance(disasm_d, dict) else []
    if not isinstance(instrs, list):
        instrs = []

    disasm_slim: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    branches: list[dict[str, Any]] = []
    string_refs: list[dict[str, Any]] = []
    returns: list[dict[str, Any]] = []
    seen_strings: set[str] = set()
    api_category_counts: dict[str, int] = {}

    for instr in instrs:
        if not isinstance(instr, dict):
            continue
        instr_addr = instr.get("address")
        text = str(instr.get("instruction") or "")
        lower = text.strip().lower()
        branch_dest = instr.get("branch_dest")
        entry = {"addr": instr_addr, "instr": text}
        if instr.get("branch"):
            entry["branch_dest"] = branch_dest
        if include_disasm:
            disasm_slim.append(entry)

        if lower.startswith("call"):
            call_entry: dict[str, Any] = {"addr": instr_addr, "instr": text}
            if branch_dest:
                target_desc = _describe_value(bridge, branch_dest, decode_string=False)
                call_entry["target"] = target_desc
                for category in _api_categories(text + " " + str(target_desc.get("module", ""))):
                    api_category_counts[category] = api_category_counts.get(category, 0) + 1
                if target_desc.get("module"):
                    call_entry["module"] = target_desc.get("module")
            else:
                for category in _api_categories(text):
                    api_category_counts[category] = api_category_counts.get(category, 0) + 1
            categories = _api_categories(text + " " + str(call_entry.get("module", "")))
            if categories:
                call_entry["categories"] = categories
            calls.append(call_entry)
        elif instr.get("branch"):
            branches.append({"addr": instr_addr, "instr": text, "dest": branch_dest})

        if lower.startswith("ret"):
            returns.append({"addr": instr_addr, "instr": text})

        probe_addrs = _instruction_immediates(text)
        for probe in probe_addrs:
            desc = _describe_value(bridge, probe)
            if desc.get("string"):
                key = str(desc.get("value"))
                if key not in seen_strings:
                    seen_strings.add(key)
                    string_refs.append({
                        "addr": instr_addr,
                        "ref": desc.get("value"),
                        "string": desc.get("string"),
                        "encoding": desc.get("encoding"),
                        "page": desc.get("page"),
                    })
                    if len(string_refs) >= 25:
                        break

    callers = _xref_summary(bridge, start, 25)
    evidence.append({"type": "disassembly", "inspected": len(instrs), "requested": max_instr})
    evidence.append({"type": "xrefs", "callers_sample": len(callers)})
    if calls:
        evidence.append({"type": "calls", "count": len(calls)})
    if string_refs:
        evidence.append({"type": "strings", "count": len(string_refs)})
        findings.append({"type": "string_refs", "message": f"{len(string_refs)} referenced string(s) found"})
    for category, count in sorted(api_category_counts.items()):
        findings.append({
            "type": "api_call",
            "category": category,
            "count": count,
            "message": f"function calls APIs associated with {category.replace('_', ' ')}",
        })

    current_args = None
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    current_ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None
    start_int = _addr_to_int(start)
    end_int = _addr_to_int(end) if end else None
    ip_int = _addr_to_int(current_ip)
    if ip_int is not None and start_int is not None and (end_int is None or start_int <= ip_int <= end_int):
        current_args, arg_warning = _current_call_args_data(bridge, stack_args=4)
        if arg_warning:
            warnings.append(arg_warning)
        elif current_args:
            evidence.append({"type": "current_call_args", "ip": current_args.get("ip")})

    next_actions.append({"tool": "xrefs", "args": {"addr": start}, "reason": "inspect callers and references"})
    if calls:
        first_target = calls[0].get("target") if isinstance(calls[0].get("target"), dict) else None
        target_value = first_target.get("value") if isinstance(first_target, dict) else None
        if target_value:
            next_actions.append({"tool": "examine", "args": {"addr": str(target_value)}, "reason": "inspect first call target"})
    if string_refs:
        next_actions.append({"tool": "xrefs", "args": {"addr": str(string_refs[0]["ref"])}, "reason": "find other uses of the first referenced string"})
    if current_args:
        next_actions.append({"tool": "current_call_args", "args": {}, "reason": "refresh call-site argument interpretation before stepping"})

    truncated = len(instrs) >= max_instr and bool(end)
    summary = f"Function {start}"
    if end:
        summary += f"-{end}"
    summary += f": inspected {len(instrs)} instruction(s), {len(calls)} call(s), {len(string_refs)} string ref(s), {len(callers)} xref sample(s)"

    return _ok(summary,
               addr=addr,
               module=module_display,
               function=function,
               disasm=disasm_slim if include_disasm else None,
               calls=calls,
               branches=branches[:50],
               returns=returns,
               string_refs=string_refs,
               xrefs=callers,
               current_call_args=current_args,
               api_categories=api_category_counts,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings, truncated=truncated))


def _current_call_args(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err

    stack_args = _int_arg(args, "stack_args", 4, 0, 16)
    data, warning = _current_call_args_data(bridge, stack_args=stack_args)
    if data is None:
        return _error("COMMAND_FAILED", warning or "current call arguments are unavailable")

    warnings = [warning] if warning else []
    instruction = data.get("instruction")
    instr_text = str(instruction.get("instr") if isinstance(instruction, dict) else "")
    findings: list[dict[str, Any]] = []
    is_call_site = bool(data.get("is_call_site"))
    if instr_text and not is_call_site:
        warnings.append("Current instruction is not a CALL; values are register/stack state, not guaranteed call-site arguments.")
        findings.append({
            "type": "not_call_site",
            "message": "current instruction is not a CALL; returned values are a register/stack snapshot",
        })

    evidence = [{"type": "calling_convention", "name": "win64", "register_args": ["rcx", "rdx", "r8", "r9"]}]
    if instruction:
        evidence.append({"type": "instruction", **instruction})

    next_actions: list[dict[str, Any]] = []
    target = data.get("call_target")
    if isinstance(target, dict) and target.get("value"):
        next_actions.append({"tool": "examine", "args": {"addr": str(target["value"])}, "reason": "inspect current call target"})

    if is_call_site:
        summary = f"Current call args at {data.get('ip')}"
    else:
        summary = f"Current register/stack snapshot at {data.get('ip')} (not a call site)"
    if instr_text:
        summary += f": {instr_text}"

    return _ok(summary,
               **data,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings))


def _set(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    name = _str_arg(args, "name")
    value = _str_arg(args, "value")
    if not name or not value:
        return _error("MISSING_PARAM", "set requires name and value")

    reg_name = name.lower()

    # Get old value
    old_val = None
    if reg_name in ("eip", "rip"):
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            old_val = regs_d.get("rip") or regs_d.get("eip")
    else:
        regs_r = get_registers(bridge, name=name)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            old_val = regs_d.get("value")

    set_r = set_register(bridge, reg_name, value)
    if not set_r.get("ok"):
        return _remap_bridge_error(set_r, f"set {reg_name}")

    # Get new value
    new_val = None
    if reg_name in ("eip", "rip"):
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

    # Determine what to write
    if nop_count:
        np = _int_arg(args, "nop_count", 1, 1, 64)
        patch_bytes = b"\x90" * np
        old_bytes = _read_memory_bytes(bridge, addr, size=np)
        if old_bytes is None:
            return _error("READ_FAILED", f"Cannot read original bytes at {addr}")
        if (err := _write_memory_checked(bridge, addr, patch_bytes, "patch nop")):
            return err
        _save_undo(addr, _bytes_to_hex(old_bytes))
        new_r = read_memory(bridge, addr, size=np)
        new_d = _raw_data(new_r)
        summary = f"Patched {addr}: wrote {np} NOP(s)"
        return _ok(summary, addr=addr, nop_count=np,
                   old_bytes=_bytes_to_hex(old_bytes),
                   new_bytes=new_d.get("data") if isinstance(new_d, dict) else _bytes_to_hex(patch_bytes),
                   remaining_undos=len(_undo_history))

    if instruction:
        asm_r = assemble(bridge, addr, instruction, write=False)
        asm_d = _raw_data(asm_r)
        if not isinstance(asm_d, dict) or not asm_d.get("ok"):
            return _error("ASSEMBLE_FAILED",
                          f"Cannot assemble '{instruction}': {asm_d.get('error') if isinstance(asm_d, dict) else 'unknown'}",
                          addr=addr, instruction=instruction)
        patch_bytes = _hex_to_bytes(str(asm_d.get("bytes", "")))
        if not patch_bytes:
            return _error("ASSEMBLE_FAILED", f"Cannot assemble '{instruction}': no bytes returned",
                          addr=addr, instruction=instruction)
        old_bytes = _read_memory_bytes(bridge, addr, size=len(patch_bytes))
        if old_bytes is None:
            return _error("READ_FAILED", f"Cannot read original bytes at {addr}")
        if (err := _write_memory_checked(bridge, addr, patch_bytes, "patch instruction")):
            return err
        _save_undo(addr, _bytes_to_hex(old_bytes))
        summary = f"Patched {addr}: {instruction}"
        return _ok(summary, addr=addr, instruction=instruction,
                   old_bytes=_bytes_to_hex(old_bytes),
                   new_bytes=_bytes_to_hex(patch_bytes),
                   assembler_ok=True,
                   remaining_undos=len(_undo_history))

    if raw_bytes:
        patch_bytes = _hex_to_bytes(raw_bytes)
        if not patch_bytes:
            return _error("INVALID_PARAM", "bytes must be even-length hex")
        old_bytes = _read_memory_bytes(bridge, addr, size=len(patch_bytes))
        if old_bytes is None:
            return _error("READ_FAILED", f"Cannot read original bytes at {addr}")
        if (err := _write_memory_checked(bridge, addr, patch_bytes, "patch bytes")):
            return err
        _save_undo(addr, _bytes_to_hex(old_bytes))
        summary = f"Patched {addr}: wrote bytes"
        return _ok(summary, addr=addr,
                   old_bytes=_bytes_to_hex(old_bytes),
                   new_bytes=_bytes_to_hex(patch_bytes),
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
    old_bytes = str(entry["bytes"])
    restore_bytes = _hex_to_bytes(old_bytes)
    if restore_bytes is None:
        return _error("PARSE_ERROR", "Stored undo bytes are not valid hex", restored_addr=addr_restore)
    if (err := _write_memory_checked(bridge, addr_restore, restore_bytes, "undo")):
        return err
    remaining = len(_undo_history)
    summary = f"Undo: restored {addr_restore} ({remaining} undos remaining)"
    return _ok(summary, restored_addr=addr_restore,
               restored_bytes=_bytes_to_hex(restore_bytes),
               restored_size=len(restore_bytes),
               remaining_undos=remaining)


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
        bps = _breakpoint_summary_items(bridge)
        return _ok(f"{len(bps)} breakpoint(s)", breakpoints=bps)

    if action == "clear_all":
        before = _breakpoint_summary_items(bridge)
        clear_r = cmd_exec(bridge, "bpc")
        if not clear_r.get("ok"):
            return _remap_bridge_error(clear_r, "clear all breakpoints")
        clear_d = _raw_data(clear_r)
        if isinstance(clear_d, dict) and clear_d.get("ok") is False:
            return _error("COMMAND_FAILED", "clear all breakpoints: x64dbg bpc command failed")
        after = _breakpoint_summary_items(bridge)
        if after:
            return _error("COMMAND_FAILED",
                          f"clear all breakpoints: {len(after)} breakpoint(s) remain",
                          before=before, breakpoints=after)
        return _ok("All breakpoints cleared",
                   cleared=len(before),
                   breakpoints=[],
                   command="bpc")

    if not addr:
        return _error("MISSING_PARAM", f"breakpoint {action} requires addr")

    if action == "set":
        set_r = set_breakpoint(bridge, addr, bp_type=bp_type, hw_type=hw_type, hw_size=hw_size)
        if not set_r.get("ok"):
            return _remap_bridge_error(set_r, f"set breakpoint at {addr}")
        if conditions and isinstance(conditions, list) and len(conditions) > 0:
            expr = _build_break_condition_expr("", conditions, op)
            if isinstance(expr, dict):
                return expr
            cond_r = set_breakpoint_condition(bridge, addr, expr, bp_type=bp_type)
            if not cond_r.get("ok"):
                return _remap_bridge_error(cond_r, f"set breakpoint condition at {addr}")
        elif condition:
            cond_r = set_breakpoint_condition(bridge, addr, condition, bp_type=bp_type)
            if not cond_r.get("ok"):
                return _remap_bridge_error(cond_r, f"set breakpoint condition at {addr}")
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
        del_r = delete_breakpoint(bridge, addr)
        if not del_r.get("ok"):
            return _remap_bridge_error(del_r, f"delete breakpoint at {addr}")
        return _ok(f"Breakpoint deleted at {addr}", addr=addr, deleted=True)

    elif action == "toggle":
        toggle_r = toggle_breakpoint(bridge, addr)
        if not toggle_r.get("ok"):
            return _remap_bridge_error(toggle_r, f"toggle breakpoint at {addr}")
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
        expr = _build_break_condition_expr(condition, conditions, op)
        if isinstance(expr, dict):
            return expr
        cond_set_r = set_breakpoint_condition(bridge, addr, expr, bp_type=bp_type)
        if not cond_set_r.get("ok"):
            return _remap_bridge_error(cond_set_r, f"set breakpoint condition at {addr}")
        # Verify
        cond_r = get_breakpoint_condition(bridge, addr, bp_type=bp_type)
        cond_d = _raw_data(cond_r)
        final_condition = cond_d.get("condition") if isinstance(cond_d, dict) else expr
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
        search_result = _search_bytes_python(bridge, pattern, max_results)
    elif find == "string":
        search_result = _search_string_python(bridge, pattern, max_results)
    else:
        return _error("INVALID_PARAM", f"Unknown search type: {find}")

    if isinstance(search_result, dict) and search_result.get("ok") is False:
        return search_result

    matches = []
    for m in search_result if isinstance(search_result, list) else []:
        if not isinstance(m, dict):
            continue
        m_addr = m.get("addr")
        entry = {"addr": m_addr, "module": m.get("module")}
        if find == "string":
            entry["string"] = m.get("string")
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
    return _ok(summary, find=find, pattern=pattern, count=len(matches), matches=matches,
               **_workflow_fields(truncated=len(matches) >= max_results))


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
    return _ok(summary, query=query, count=len(results), symbols=results,
               **_workflow_fields(truncated=len(results) >= 50))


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

    results = []
    offset = 0
    previous_tail = b""
    any_read = False
    while offset < size and len(results) < max_results:
        chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
        chunk = _read_memory_bytes(bridge, addr_int + offset, chunk_size)
        if chunk is None:
            offset += chunk_size
            previous_tail = b""
            continue
        any_read = True
        scan = previous_tail + chunk
        scan_base = addr_int + offset - len(previous_tail)
        for s_addr, text in _extract_ascii_strings(scan, scan_base, min_len=min_len):
            results.append({
                "addr": _hex(s_addr),
                "text": text[:200],
                "length": len(text),
            })
            if len(results) >= max_results:
                break
        previous_tail = scan[-256:]
        offset += chunk_size

    if not any_read:
        return _error("READ_FAILED", f"Cannot read memory at {addr}")

    summary = f"Strings in range: {len(results)} found (min length={min_len})"
    return _ok(summary, addr=addr, size=size, min_length=min_len, count=len(results), strings=results,
               **_workflow_fields(truncated=len(results) >= max_results))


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
