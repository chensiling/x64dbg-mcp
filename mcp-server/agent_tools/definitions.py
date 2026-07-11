from __future__ import annotations

from typing import Any

ADDRESS_HELP = "Hex address string (e.g. '0x7FF642030338')."
ADDRESS_REQ = "Hex address string (e.g. '0x7FF642030338'). Required."
ADDRESS_PATTERN = r"^0[xX][0-9A-Fa-f]+$"
QUANTITY_PATTERN = r"^(?:[0-9]+|0[xX][0-9A-Fa-f]+)$"
POSITIVE_QUANTITY_PATTERN = r"^(?:0*[1-9][0-9]*|0[xX]0*[1-9A-Fa-f][0-9A-Fa-f]*)$"
HEX_BYTES_PATTERN = (
    r"^[ \t\r\n,_-]*(?:0[ \t\r\n,_-]*[xX])?"
    r"(?:(?:[ \t\r\n,_-]*[0-9A-Fa-f]){2})+[ \t\r\n,_-]*$"
)
SEARCH_BYTES_PATTERN = (
    r"^[ \t\r\n,_-]*(?:0[ \t\r\n,_-]*[xX])?"
    r"(?:(?:[ \t\r\n,_-]*[0-9A-Fa-f]){2}){1,256}[ \t\r\n,_-]*$"
)
NOP_COUNT_PATTERN = (
    r"^(?:0*[1-9]|0*[1-5][0-9]|0*6[0-4]|"
    r"0[xX]0*(?:[1-9A-Fa-f]|[1-3][0-9A-Fa-f]|40))$"
)

AGENT_OUTPUT_SCHEMA: dict[str, Any] = {
    "type": "object",
    "additionalProperties": False,
    "required": [
        "schema_version", "ok", "context", "request", "data", "observations",
        "derivations", "signals", "limitations", "verification", "error",
    ],
    "properties": {
        "schema_version": {"type": "string", "const": "1"},
        "ok": {"type": "boolean"},
        "context": {"type": "object"},
        "request": {
            "type": "object",
            "additionalProperties": False,
            "required": ["tool", "requested", "effective"],
            "properties": {
                "tool": {"type": "string"},
                "requested": {"type": "object"},
                "effective": {"type": "object"},
            },
        },
        "data": {"type": ["object", "null"]},
        "observations": {"type": "array", "items": {"type": "object"}},
        "derivations": {"type": "array", "items": {"type": "object"}},
        "signals": {"type": "array", "items": {"type": "object"}},
        "limitations": {
            "type": "object",
            "additionalProperties": False,
            "required": ["warnings", "failed_sources", "partial", "truncated", "has_more", "cursor"],
            "properties": {
                "warnings": {"type": "array", "items": {"type": "string"}},
                "failed_sources": {"type": "array", "items": {"type": "string"}},
                "partial": {"type": "boolean"},
                "truncated": {"type": "boolean"},
                "has_more": {"type": "boolean"},
                "cursor": {"type": ["string", "null"]},
            },
        },
        "verification": {"type": ["object", "null"]},
        "error": {
            "anyOf": [
                {"type": "null"},
                {
                    "type": "object",
                    "additionalProperties": False,
                    "required": ["code", "message"],
                    "properties": {
                        "code": {"type": "string"},
                        "message": {"type": "string"},
                        "details": {},
                    },
                },
            ],
        },
    },
}

AGENT_TOOL_DEFINITIONS: tuple[dict[str, Any], ...] = (

    # ── Orient ──────────────────────────────────────────────────────

    {
        "name": "status",
        "description": (
            "Get lightweight debugger/session status without requiring pause. "
            "Separates the debuggee target identity from the module containing the current IP, "
            "and returns debugger event metadata plus counts for modules, "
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
                    "description": "Max wait time in milliseconds (0-60000).",
                },
            },
        },
    },
    {
        "name": "state",
        "description": (
            "Get full debug context: state, general-purpose registers and flags, non-zero XMM registers, "
            "disassembly at IP, "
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
                    "description": "Instructions to disassemble at IP (1-64).",
                },
                "stack_frames": {
                    "type": "string", "default": "5",
                    "description": "Call stack frames to include (1-32).",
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
            "Use when you want to skip function internals. "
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
            "Continue execution toward addr, creating and later removing a temporary breakpoint when needed. "
            "A pre-existing breakpoint is preserved, including its original enabled state. "
            "Returns state when the target breakpoint is hit. "
            "Use to jump to a specific location for analysis. "
            "Times out after 30 seconds if not hit; returns current state then. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "pattern": ADDRESS_PATTERN, "description": ADDRESS_REQ},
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
                    "description": "Max MCP wait time in milliseconds (0-600000); timeout does not pause the target.",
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
                    "description": "Bytes to read for the hex-dump fallback (1-4096).",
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
                    "description": "Max frames to return (1-128).",
                },
            },
        },
    },
    {
        "name": "xrefs",
        "description": (
            "Get recorded cross-references to an address — callers, jumps, and data uses. "
            "Each returned reference is optionally annotated with module and instruction text. "
            "Because DbgXrefGet cannot distinguish no records from an internal failure, an empty producer "
            "result is partial with failed source EMPTY_UNVERIFIED and must not be reported as 'no xrefs'. "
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
                "include_xrefs": {
                    "type": "boolean",
                    "default": False,
                    "description": "Include raw xref records; an empty producer result remains partial and unverified.",
                },
            },
            "required": ["addr"],
        },
    },
    {
        "name": "module_summary",
        "description": (
            "Collect a reverse-engineering evidence summary for one loaded module: module identity, "
            "imports/exports samples, symbol counts, string samples, executable/RWX pages, "
            "rule signals, limitations, and suggested next actions. The default scope is explicitly "
            "reported as the module containing the current IP. "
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
                    "description": "Max sample items per source (1-100); full source counts are retained.",
                },
            },
        },
    },
    {
        "name": "analyze_function",
        "description": (
            "Collect function evidence around addr: boundary source, slim disassembly, calls, "
            "exactly resolved API targets, referenced strings, callers/xrefs, possible current call args, "
            "observations, limited rule signals, warnings, and next actions. Deterministic instruction facts "
            "come from structured bridge fields; display text is not parsed. Unverified boundaries describe "
            "only the observed window, and an empty DbgXrefGet result is partial/EMPTY_UNVERIFIED. "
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
                    "description": "Max instructions to inspect (1-200).",
                },
                "include_disasm": {
                    "type": "boolean", "default": True,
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
                    "description": "Additional stack arguments after the 32-byte shadow space (0-16).",
                },
            },
        },
    },

    # ── Modify ──────────────────────────────────────────────────────

    {
        "name": "set",
        "description": (
            "Set a register, including EIP/RIP, from a valid x64dbg expression. "
            "The expression is validated before mutation and the result is independently read back. "
            "Successful results include old, requested, and observed values. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "name": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Register name, including rip/eip for the instruction pointer.",
                },
                "value": {
                    "type": "string",
                    "minLength": 1,
                    "description": "x64dbg expression for the new value (e.g. '0x1000', 'rax+1', or a symbol).",
                },
            },
            "required": ["name", "value"],
        },
    },
    {
        "name": "patch",
        "description": (
            "Write assembly instructions or raw hex bytes at an address. "
            "Provide exactly one of 'instruction', 'bytes', or 'nop_count'. "
            "Original bytes enter the target-bound undo history only after verified writeback, or when "
            "needed to recover an unrolled partial write. Use undo to restore them. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "addr": {"type": "string", "description": ADDRESS_REQ},
                "instruction": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Assembly instruction to assemble and write (e.g. 'nop', 'xor eax, eax').",
                },
                "bytes": {
                    "type": "string",
                    "minLength": 1,
                    "pattern": HEX_BYTES_PATTERN,
                    "description": "Raw hex bytes to write (e.g. '90 90' or '9090').",
                },
                "nop_count": {
                    "type": "string",
                    "pattern": NOP_COUNT_PATTERN,
                    "description": "Shortcut: write 1-64 NOP (0x90) bytes at addr.",
                },
            },
            "required": ["addr"],
            "oneOf": [
                {"required": ["instruction"]},
                {"required": ["bytes"]},
                {"required": ["nop_count"]},
            ],
        },
    },
    {
        "name": "undo",
        "description": (
            "Undo the most recent patch at an address, restoring original bytes. "
            "Each address has its own target-bound undo history. Empty params undoes the most recent patch globally. "
            "Requires debugger paused."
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
            "Mutation actions require debugger paused; action='list' is read-only and does not enforce that precondition."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "action": {
                    "type": "string",
                    "enum": ["set", "delete", "toggle", "list", "condition", "clear_all"],
                    "description": "Breakpoint action to perform.",
                },
                "addr": {
                    "type": "string",
                    "pattern": ADDRESS_PATTERN,
                    "description": "Address for set/delete/toggle/condition.",
                },
                "type": {
                    "type": "string", "enum": ["normal", "hardware", "memory"],
                    "default": "normal",
                    "description": "Breakpoint type (for set).",
                },
                "condition": {
                    "type": "string",
                    "minLength": 1,
                    "maxLength": 255,
                    "description": "x64dbg expression for conditional breakpoint (non-zero = break). For set/condition action.",
                },
                "conditions": {
                    "type": "array", "items": {"type": "string", "minLength": 1},
                    "minItems": 1,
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
            "allOf": [
                {
                    "if": {
                        "properties": {"action": {"enum": ["set", "delete", "toggle", "condition"]}},
                        "required": ["action"],
                    },
                    "then": {"required": ["addr"]},
                },
                {
                    "if": {"properties": {"action": {"const": "condition"}}, "required": ["action"]},
                    "then": {
                        "oneOf": [
                            {"required": ["condition"], "not": {"required": ["conditions"]}},
                            {"required": ["conditions"], "not": {"required": ["condition"]}},
                        ],
                    },
                },
                {
                    "if": {"properties": {"action": {"const": "set"}}, "required": ["action"]},
                    "then": {"not": {"required": ["condition", "conditions"]}},
                },
                {
                    "if": {
                        "properties": {
                            "action": {"enum": ["delete", "toggle", "list", "clear_all"]},
                        },
                        "required": ["action"],
                    },
                    "then": {
                        "not": {
                            "anyOf": [
                                {"required": ["condition"]},
                                {"required": ["conditions"]},
                            ],
                        },
                    },
                },
            ],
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
                "pattern": {
                    "type": "string",
                    "maxLength": 2048,
                    "description": "Search pattern: up to 256 decoded bytes for hex, or 256 characters for text.",
                },
                "count": {
                    "type": "string", "default": "20",
                    "description": "Max matches to return per page (1-100).",
                },
                "cursor": {
                    "type": "string",
                    "maxLength": 16384,
                    "description": "Continuation cursor returned by the previous identical search page.",
                },
            },
            "required": ["find", "pattern"],
            "allOf": [
                {
                    "if": {"properties": {"find": {"const": "string"}}, "required": ["find"]},
                    "then": {
                        "properties": {
                            "pattern": {
                                "minLength": 1,
                                "maxLength": 256,
                                "pattern": r"[^\W_]",
                            },
                        },
                    },
                },
                {
                    "if": {"properties": {"find": {"const": "bytes"}}, "required": ["find"]},
                    "then": {
                        "properties": {"pattern": {"pattern": SEARCH_BYTES_PATTERN}},
                    },
                },
            ],
        },
    },
    {
        "name": "symbols",
        "description": (
            "Search for symbols (functions, exports) across all loaded modules. "
            "Uses case-insensitive substring matching — 'MessageBox' matches 'MessageBoxW' and 'MessageBoxA'. "
            "Returns at most 50 matches and marks that cap as truncated. "
            "Use to find the address of a function by name. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "query": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Symbol-name substring to search for.",
                },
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
            "List ASCII and UTF-16LE strings in exactly one complete module or explicit addr+size range. "
            "Use to discover error messages, registry paths, URLs, and other text embedded in a binary. "
            "Coverage, ambiguity, partial reads, truncation, and a bound continuation cursor are explicit. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "module": {
                    "type": "string",
                    "minLength": 1,
                    "description": "Module name (e.g. 'kernel32.dll') or base address to scan.",
                },
                "addr": {
                    "type": "string",
                    "pattern": ADDRESS_PATTERN,
                    "description": "Start address of the range to scan.",
                },
                "size": {
                    "type": "string",
                    "pattern": POSITIVE_QUANTITY_PATTERN,
                    "description": "Positive size of the range to scan. Required if addr is given.",
                },
                "min_length": {
                    "type": "string", "default": "4",
                    "description": "Minimum string length (1-256).",
                },
                "count": {
                    "type": "string", "default": "100",
                    "description": "Max strings to return per page (1-500).",
                },
                "cursor": {
                    "type": "string",
                    "maxLength": 16384,
                    "description": "Continuation cursor returned by the previous identical strings page.",
                },
            },
            "oneOf": [
                {
                    "required": ["module"],
                    "not": {"anyOf": [{"required": ["addr"]}, {"required": ["size"]}]},
                },
                {
                    "required": ["addr", "size"],
                    "not": {"required": ["module"]},
                },
            ],
        },
    },

    # ── Query ────────────────────────────────────────────────────────

    {
        "name": "evaluate",
        "description": (
            "Evaluate an x64dbg expression and return its value. "
            "Supports registers ('rip'), memory dereferences ('[rsp+8]'), "
            "arithmetic ('rcx+0x18'), and x64dbg module/symbol syntax. "
            "Use to resolve addresses and compute offsets without manual calculation. "
            "Requires debugger paused."
        ),
        "inputSchema": {
            "type": "object",
            "properties": {
                "expression": {
                    "type": "string",
                    "minLength": 1,
                    "description": "x64dbg expression to evaluate (e.g. 'rip+0x100', '[rsp]', 'kernel32.GetProcAddress').",
                },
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

_READ_ONLY_TOOLS = {
    "status", "state", "examine", "stack", "xrefs", "info", "module_summary",
    "analyze_function", "current_call_args", "search", "symbols", "strings",
    "evaluate", "labels", "comments",
}
_EXECUTION_TOOLS = {"step_into", "step_over", "step_out", "go_to", "run"}
_DESTRUCTIVE_TOOLS = {"pause", "set", "patch", "undo", "breakpoint", *_EXECUTION_TOOLS}
_NON_IDEMPOTENT_TOOLS = {
    "set", "patch", "undo", "breakpoint", *_EXECUTION_TOOLS,
}
_QUANTITY_PROPERTIES = {
    "timeout_ms", "disasm_count", "stack_frames", "size", "count", "stack_args",
    "nop_count", "min_length",
}

for _definition in AGENT_TOOL_DEFINITIONS:
    _name = _definition["name"]
    _definition["outputSchema"] = AGENT_OUTPUT_SCHEMA
    _definition["annotations"] = {
        "readOnlyHint": _name in _READ_ONLY_TOOLS,
        "destructiveHint": _name in _DESTRUCTIVE_TOOLS,
        "idempotentHint": _name not in _NON_IDEMPOTENT_TOOLS,
        "openWorldHint": _name in _EXECUTION_TOOLS,
    }
    _definition["inputSchema"]["additionalProperties"] = False
    for _property_name, _property in _definition["inputSchema"].get("properties", {}).items():
        if _property_name == "addr":
            _property["pattern"] = ADDRESS_PATTERN
        elif _property_name == "watch_addrs":
            _property.setdefault("items", {})["pattern"] = ADDRESS_PATTERN
        elif _property_name in _QUANTITY_PROPERTIES and _property.get("type") == "string":
            _property.setdefault("pattern", QUANTITY_PATTERN)
