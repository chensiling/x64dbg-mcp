"""
Internal bridge command SDK.
Every x64dbg Bridge API atomic operation wrapped as a typed Python function.
NOT exposed as MCP tools — called only by agent_tools.py.
"""
from __future__ import annotations

from typing import Any, Callable

BridgeCall = Callable[[str, dict[str, Any] | None], dict[str, Any]]


def _ok(result: dict) -> bool:
    return isinstance(result, dict) and result.get("ok") is True


def _data(result: dict) -> Any:
    return result.get("data") if isinstance(result, dict) else None


# ── Memory ──────────────────────────────────────────────────────────

def read_memory(bridge: BridgeCall, addr: str, size: int = 256) -> dict:
    return bridge("read_memory", {"addr": addr, "size": str(size)})


def write_memory(bridge: BridgeCall, addr: str, data: str) -> dict:
    return bridge("write_memory", {"addr": addr, "data": data})


def get_memory_map(bridge: BridgeCall) -> dict:
    return bridge("get_memory_map", None)


# ── Disassembly ─────────────────────────────────────────────────────

def disassemble(bridge: BridgeCall, addr: str, count: int = 10, end: str | None = None) -> dict:
    params: dict[str, str] = {"addr": addr, "count": str(count)}
    if end:
        params["end"] = end
    return bridge("disassemble", params)


# ── Registers ───────────────────────────────────────────────────────

def get_registers(bridge: BridgeCall, name: str | None = None) -> dict:
    params: dict[str, str] | None = {"name": name} if name else None
    return bridge("get_registers", params)


def set_register(bridge: BridgeCall, name: str, value: str) -> dict:
    return bridge("set_register", {"name": name, "value": value})


# ── Debug control ───────────────────────────────────────────────────

def get_debug_state(bridge: BridgeCall) -> dict:
    return bridge("get_debug_state", None)


def debug_run(bridge: BridgeCall) -> dict:
    return bridge("run", None)


def debug_pause(bridge: BridgeCall) -> dict:
    return bridge("pause", None)


def debug_stop(bridge: BridgeCall) -> dict:
    return bridge("stop", None)


def debug_step_in(bridge: BridgeCall) -> dict:
    return bridge("step_in", None)


def debug_step_over(bridge: BridgeCall) -> dict:
    return bridge("step_over", None)


def debug_step_out(bridge: BridgeCall) -> dict:
    return bridge("step_out", None)


# ── Breakpoints ─────────────────────────────────────────────────────

def get_breakpoints(bridge: BridgeCall) -> dict:
    return bridge("get_breakpoints", None)


def set_breakpoint(bridge: BridgeCall, addr: str, bp_type: str = "normal",
                   hw_type: str = "execute", hw_size: str = "dword") -> dict:
    return bridge("set_breakpoint", {
        "addr": addr, "type": bp_type,
        "hw_type": hw_type, "hw_size": hw_size,
    })


def delete_breakpoint(bridge: BridgeCall, addr: str) -> dict:
    return bridge("delete_breakpoint", {"addr": addr})


def toggle_breakpoint(bridge: BridgeCall, addr: str) -> dict:
    return bridge("toggle_breakpoint", {"addr": addr})


def get_breakpoint_condition(bridge: BridgeCall, addr: str, bp_type: str = "auto") -> dict:
    return bridge("get_breakpoint_condition", {"addr": addr, "type": bp_type})


def set_breakpoint_condition(bridge: BridgeCall, addr: str, condition: str | None = None,
                             conditions: list[str] | None = None, op: str = "and",
                             bp_type: str = "auto") -> dict:
    params: dict[str, Any] = {"addr": addr, "type": bp_type}
    if condition:
        params["condition"] = condition
    if conditions:
        params["conditions"] = conditions
        params["op"] = op
    return bridge("set_breakpoint_condition", params)


def append_breakpoint_condition(bridge: BridgeCall, addr: str, condition: str | None = None,
                                conditions: list[str] | None = None, op: str = "and",
                                bp_type: str = "auto") -> dict:
    params: dict[str, Any] = {"addr": addr, "type": bp_type}
    if condition:
        params["condition"] = condition
    if conditions:
        params["conditions"] = conditions
        params["op"] = op
    return bridge("append_breakpoint_condition", params)


def clear_breakpoint_condition(bridge: BridgeCall, addr: str, bp_type: str = "auto") -> dict:
    return bridge("clear_breakpoint_condition", {"addr": addr, "type": bp_type})


# ── Modules & symbols ───────────────────────────────────────────────

def get_modules(bridge: BridgeCall) -> dict:
    return bridge("get_modules", None)


def get_module_info(bridge: BridgeCall, addr: str | None = None, name: str | None = None) -> dict:
    params: dict[str, str] = {}
    if addr:
        params["addr"] = addr
    if name:
        params["name"] = name
    return bridge("get_module_info", params if params else None)


def get_symbols(bridge: BridgeCall, module_base: str) -> dict:
    return bridge("get_symbols", {"module_base": module_base})


def evaluate(bridge: BridgeCall, expression: str) -> dict:
    return bridge("evaluate", {"expression": expression})


# ── Call stack ──────────────────────────────────────────────────────

def get_call_stack(bridge: BridgeCall, stack_words: int = 4) -> dict:
    return bridge("get_call_stack", {"stack_words": str(stack_words)})


# ── Labels & comments ───────────────────────────────────────────────

def get_label(bridge: BridgeCall, addr: str) -> dict:
    return bridge("get_label", {"addr": addr})


def set_label(bridge: BridgeCall, addr: str, label: str) -> dict:
    return bridge("set_label", {"addr": addr, "label": label})


def get_comment(bridge: BridgeCall, addr: str) -> dict:
    return bridge("get_comment", {"addr": addr})


def set_comment(bridge: BridgeCall, addr: str, comment: str) -> dict:
    return bridge("set_comment", {"addr": addr, "comment": comment})


# ── Assemble ────────────────────────────────────────────────────────

def assemble(bridge: BridgeCall, addr: str, instruction: str) -> dict:
    return bridge("assemble", {"addr": addr, "instruction": instruction})


# ── Strings ─────────────────────────────────────────────────────────

def get_string(bridge: BridgeCall, addr: str) -> dict:
    return bridge("get_string", {"addr": addr})


def find_string(bridge: BridgeCall, pattern: str) -> dict:
    return bridge("find_string", {"pattern": pattern})


# ── Search ──────────────────────────────────────────────────────────

def find_bytes(bridge: BridgeCall, pattern: str) -> dict:
    return bridge("find_bytes", {"pattern": pattern})


# ── Execution flow ──────────────────────────────────────────────────

def run_to(bridge: BridgeCall, addr: str) -> dict:
    return bridge("run_to", {"addr": addr})


def set_eip(bridge: BridgeCall, addr: str) -> dict:
    return bridge("set_eip", {"addr": addr})


def get_function_info(bridge: BridgeCall, addr: str) -> dict:
    return bridge("get_function_info", {"addr": addr})


def get_xrefs(bridge: BridgeCall, addr: str) -> dict:
    return bridge("get_xrefs", {"addr": addr})


# ── Threads ─────────────────────────────────────────────────────────

def get_threads(bridge: BridgeCall) -> dict:
    return bridge("get_threads", None)


# ── Bulk enumeration ────────────────────────────────────────────────

def enum_labels(bridge: BridgeCall) -> dict:
    return bridge("enum_labels", None)


def enum_comments(bridge: BridgeCall) -> dict:
    return bridge("enum_comments", None)


def enum_imports(bridge: BridgeCall, addr: str | None = None, name: str | None = None) -> dict:
    params: dict[str, str] = {}
    if addr:
        params["addr"] = addr
    if name:
        params["name"] = name
    return bridge("enum_imports", params if params else None)


def enum_exports(bridge: BridgeCall, addr: str | None = None, name: str | None = None) -> dict:
    params: dict[str, str] = {}
    if addr:
        params["addr"] = addr
    if name:
        params["name"] = name
    return bridge("enum_exports", params if params else None)


# ── Raw command ─────────────────────────────────────────────────────

def cmd_exec(bridge: BridgeCall, command: str) -> dict:
    return bridge("cmd_exec", {"command": command})
