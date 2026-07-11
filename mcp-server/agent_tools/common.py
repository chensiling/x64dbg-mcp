from __future__ import annotations

import re
import time
import unicodedata
from copy import deepcopy
from datetime import datetime, timezone
from typing import Any, Callable

from bridge_commands import (
    BridgeCall, read_memory, write_memory, get_memory_map,
    disassemble, get_registers, set_register,
    get_debug_state, debug_run, debug_pause,
    debug_step_in, debug_step_over, debug_step_out,
    get_breakpoints, set_breakpoint, delete_breakpoint, toggle_breakpoint,
    get_breakpoint_condition, set_breakpoint_condition, clear_breakpoint_condition,
    get_modules, get_module_info, get_symbols, evaluate,
    get_call_stack, get_label, get_comment,
    assemble, get_function_info, get_xrefs,
    get_threads, enum_labels, enum_comments, enum_imports, enum_exports,
    cmd_exec,
)

# ── Helpers ─────────────────────────────────────────────────────────

SCHEMA_VERSION = "1"
MAX_X64_ADDRESS = 0xFFFFFFFFFFFFFFFF
ADDRESS_RE = re.compile(r"^0[xX][0-9A-Fa-f]+$")
QUANTITY_RE = re.compile(r"^(?:[0-9]+|0[xX][0-9A-Fa-f]+)$")
TARGET_IDENTITY_FIELDS = ("plugin_id", "target_pid", "target_image", "target_generation")
DEBUGGER_STATES = frozenset({"paused", "running", "stopped"})


class AgentToolError(ValueError):
    """Typed public-input failure converted to an Agent Tool error envelope."""

    def __init__(self, code: str, message: str, **details: Any):
        super().__init__(message)
        self.code = code
        self.message = message
        self.details = details


def _parse_address(value: Any, name: str = "addr") -> str:
    if isinstance(value, bool) or not isinstance(value, str) or not ADDRESS_RE.fullmatch(value):
        raise AgentToolError(
            "INVALID_ADDRESS",
            f"{name} must be an unsigned 0x-prefixed hexadecimal string",
            parameter=name,
            value=value,
        )
    significant = value[2:].lstrip("0") or "0"
    if len(significant) > 16:
        raise AgentToolError(
            "INVALID_ADDRESS",
            f"{name} exceeds the x64 address range",
            parameter=name,
            value=value,
        )
    return _hex(int(significant, 16))


def _parse_quantity(value: Any, name: str, lo: int, hi: int) -> int:
    if isinstance(value, bool) or not isinstance(value, str) or not QUANTITY_RE.fullmatch(value):
        raise AgentToolError(
            "INVALID_PARAM",
            f"{name} must be an unsigned decimal or 0x-prefixed hexadecimal string",
            parameter=name,
            value=value,
            minimum=str(lo),
            maximum=str(hi),
        )
    hexadecimal = value.lower().startswith("0x")
    digits = value[2:] if hexadecimal else value
    significant = digits.lstrip("0") or "0"
    max_digits = len(f"{hi:X}") if hexadecimal else len(str(hi))
    if len(significant) > max_digits:
        raise AgentToolError(
            "INVALID_PARAM",
            f"{name} must be between {lo} and {hi}",
            parameter=name,
            value=value,
            minimum=str(lo),
            maximum=str(hi),
        )
    parsed = int(significant, 16 if hexadecimal else 10)
    if parsed < lo or parsed > hi:
        raise AgentToolError(
            "INVALID_PARAM",
            f"{name} must be between {lo} and {hi}",
            parameter=name,
            value=value,
            minimum=str(lo),
            maximum=str(hi),
        )
    return parsed


def _parse_bool(value: Any, name: str) -> bool:
    if isinstance(value, bool):
        return value
    if value == "true":
        return True
    if value == "false":
        return False
    raise AgentToolError(
        "INVALID_PARAM",
        f"{name} must be a JSON boolean",
        parameter=name,
        value=value,
    )

def _ok(summary: str, **data: Any) -> dict[str, Any]:
    return {"ok": True, "data": {"summary": summary, **data}, "error": None}


def _error(code: str, message: str, **extra: Any) -> dict[str, Any]:
    error: dict[str, Any] = {"code": code, "message": message}
    if extra:
        error["details"] = deepcopy(extra)
    return {"ok": False, "data": extra if extra else None, "error": error}


def _mutation_error(code: str, message: str, verification: dict[str, Any],
                    *, partial: bool = False, warnings: list[str] | None = None,
                    **data: Any) -> dict[str, Any]:
    result = _error(code, message, **data)
    result["verification"] = verification
    result["limitations"] = {
        "warnings": warnings or [],
        "failed_sources": [],
        "partial": partial,
        "truncated": False,
        "has_more": False,
        "cursor": None,
    }
    return result


def _finalize_tool_result(tool_name: str, requested: dict[str, Any],
                          effective: dict[str, Any], result: dict[str, Any],
                          context: dict[str, Any] | None = None) -> dict[str, Any]:
    """Add the public structured contract without removing legacy payload fields."""
    if not isinstance(result, dict):
        result = _error("INVALID_RESPONSE", "Agent Tool handler returned a non-object result")

    ok = result.get("ok") is True
    data = result.get("data")
    if ok and not isinstance(data, dict):
        result = _error("INVALID_RESPONSE", "Successful Agent Tool result must contain object data")
        ok = False
        data = result.get("data")
    elif not ok and data is not None and not isinstance(data, dict):
        data = {"details": data}
        result["data"] = data

    data_obj = data if isinstance(data, dict) else {}
    if ok:
        data_obj.setdefault("kind", tool_name)
        result["data"] = data_obj

    observations = result.get("observations")
    if not isinstance(observations, list):
        observations = data_obj.get("observations")
    if not isinstance(observations, list):
        observations = data_obj.get("evidence")
    if not isinstance(observations, list):
        observations = []
    observations = [item for item in observations if isinstance(item, dict)]

    derivations = result.get("derivations")
    if not isinstance(derivations, list):
        derivations = data_obj.get("derivations")
    if not isinstance(derivations, list):
        derivations = []
    derivations = [item for item in derivations if isinstance(item, dict)]

    signals = result.get("signals")
    if not isinstance(signals, list):
        signals = data_obj.get("signals")
    if not isinstance(signals, list):
        signals = []
    signals = [item for item in signals if isinstance(item, dict)]

    limitations = result.get("limitations")
    if not isinstance(limitations, dict):
        limitations = {}
    warnings = limitations.get("warnings", data_obj.get("warnings", []))
    failed_sources = limitations.get("failed_sources", data_obj.get("failed_sources", []))
    limitations = {
        "warnings": [str(item) for item in warnings] if isinstance(warnings, list) else [str(warnings)],
        "failed_sources": [str(item) for item in failed_sources]
        if isinstance(failed_sources, list) else [str(failed_sources)],
        "partial": bool(limitations.get("partial", data_obj.get("partial", False))),
        "truncated": bool(limitations.get("truncated", data_obj.get("truncated", False))),
        "has_more": bool(limitations.get("has_more", data_obj.get("has_more", False))),
        "cursor": (
            str(limitations.get("cursor", data_obj.get("cursor")))
            if limitations.get("cursor", data_obj.get("cursor")) is not None else None
        ),
    }

    final_context = dict(context or {})
    result_context = result.get("context")
    if isinstance(result_context, dict):
        final_context.update(result_context)
    final_context.setdefault("observed_at", datetime.now(timezone.utc).isoformat())

    error = result.get("error")
    if ok:
        error = None
    elif not isinstance(error, dict):
        error = {"code": "UNKNOWN_ERROR", "message": "Agent Tool failed without a typed error"}

    verification = result.get("verification", data_obj.get("verification"))
    return {
        "schema_version": SCHEMA_VERSION,
        "ok": ok,
        "context": final_context,
        "request": {
            "tool": tool_name,
            "requested": deepcopy(requested),
            "effective": deepcopy(effective),
        },
        "data": result.get("data") if result.get("data") is not None else None,
        "observations": observations,
        "derivations": derivations,
        "signals": signals,
        "limitations": limitations,
        "verification": verification if isinstance(verification, dict) else None,
        "error": error,
    }


def _workflow_fields(findings: list[dict[str, Any]] | None = None,
                     evidence: list[dict[str, Any]] | None = None,
                     next_actions: list[dict[str, Any]] | None = None,
                     warnings: list[str] | None = None,
                     truncated: bool = False,
                     failed_sources: list[str] | None = None,
                     partial: bool = False,
                     has_more: bool = False,
                     cursor: str | None = None) -> dict[str, Any]:
    return {
        "findings": findings or [],
        "evidence": evidence or [],
        "next_actions": next_actions or [],
        "warnings": warnings or [],
        "truncated": truncated,
        "failed_sources": failed_sources or [],
        "partial": partial,
        "has_more": has_more,
        "cursor": cursor,
    }


# ── P1: Error code refinement ───────────────────────────────────────

def _require_paused(bridge: BridgeCall) -> dict | None:
    """Return None if debugger is paused, otherwise an error dict with actionable message."""
    r = get_debug_state(bridge)
    d, state_error = _require_debug_state_payload(r, "read debugger state")
    if state_error:
        return state_error
    assert d is not None
    st = d["state"]
    if st == "paused":
        return None
    if st == "running":
        return _error("DEBUGGER_RUNNING", "Debugger is running. Call pause first, then retry.")
    if st == "stopped":
        return _error("DEBUGGER_STOPPED", "No debug target is loaded. Open an executable first.")
    return _error("UNEXPECTED_STATE", f"Unexpected debugger state '{st}'. Cannot proceed.")


def _read_target_identity(bridge: BridgeCall) -> tuple[dict[str, str] | None, dict[str, Any] | None]:
    result = get_debug_state(bridge)
    data, state_error = _require_debug_state_payload(result, "read target identity")
    if state_error:
        return None, state_error
    assert data is not None
    missing = [
        field for field in TARGET_IDENTITY_FIELDS
        if not isinstance(data.get(field), str) or not data.get(field)
    ]
    if missing:
        return None, _error(
            "TARGET_IDENTITY_UNAVAILABLE",
            "Debugger target identity is incomplete",
            missing_fields=missing,
        )
    return {field: str(data[field]) for field in TARGET_IDENTITY_FIELDS}, None


def _target_key(identity: dict[str, Any] | None) -> tuple[str, ...] | None:
    if not isinstance(identity, dict):
        return None
    values = tuple(identity.get(field) for field in TARGET_IDENTITY_FIELDS)
    if any(not isinstance(value, str) or not value for value in values):
        return None
    return values


def _same_target(left: dict[str, Any] | None, right: dict[str, Any] | None) -> bool:
    left_key = _target_key(left)
    return left_key is not None and left_key == _target_key(right)


def _remap_bridge_error(result: dict, op: str) -> dict:
    """Remap generic bridge error codes to actionable ones the LLM can self-correct."""
    if result.get("ok"):
        return result
    err = result.get("error") or {}
    if not isinstance(err, dict):
        err = {"code": "BRIDGE_ERROR", "message": str(err)}
    msg = str(err.get("message") or "").lower()
    code = str(err.get("code") or "UNKNOWN_ERROR")

    if code not in {"BRIDGE_ERROR", "COMMAND_FAILED", "UNKNOWN_ERROR"}:
        return _error(code, f"{op}: {err.get('message', 'unknown error')}", bridge_error=err)

    if any(kw in msg for kw in ("failed to read memory", "cannot read", "not readable")):
        return _error("INVALID_ADDRESS", f"{op}: address not readable (invalid or protected)", bridge_error=err)
    if "not found" in msg:
        return _error("NOT_FOUND", f"{op}: not found", bridge_error=err)
    if any(kw in msg for kw in ("timeout", "timed out")):
        return _error("TOOL_TIMEOUT", f"{op}: timed out", bridge_error=err)
    if "transport" in msg.lower() or "unavailable" in msg.lower():
        return _error("BRIDGE_UNAVAILABLE", f"{op}: x64dbg bridge not reachable", bridge_error=err)
    if "unknown method" in msg.lower():
        return _error("UNKNOWN_TOOL", f"{op}: tool or command not recognized", bridge_error=err)
    if "failed" in msg or "fail" in msg:
        return _error("COMMAND_FAILED", f"{op}: bridge command failed - check parameters or debugger state", bridge_error=err)

    return _error(code, f"{op}: {err.get('message', 'unknown error')}", bridge_error=err)


def _expression_failure(result: dict, expression: str, operation: str) -> dict[str, Any]:
    error = result.get("error") if isinstance(result.get("error"), dict) else {}
    data = result.get("data") if isinstance(result.get("data"), dict) else {}
    confirmed_invalid = error.get("code") == "INVALID_EXPRESSION" or data.get("success") is False
    if confirmed_invalid:
        return _error(
            "INVALID_EXPRESSION",
            str(error.get("message") or f"Invalid x64dbg expression: {expression}"),
            expression=expression,
            bridge_error=error or None,
        )
    return _remap_bridge_error(result, operation)


def _int_arg(args: dict[str, Any], name: str, default: int, lo: int, hi: int) -> int:
    if name not in args:
        return default
    return _parse_quantity(args[name], name, lo, hi)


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
    if name not in args:
        return default
    return _parse_bool(args[name], name)


def _str_arg(args: dict[str, Any], name: str, default: str = "") -> str:
    v = args.get(name, default)
    return str(v) if v else default


def _hex(v: int) -> str:
    return f"0x{v:X}"


def _raw_data(result: dict) -> Any:
    return result.get("data") if isinstance(result, dict) and result.get("ok") else None


def _require_debug_state_payload(result: dict, operation: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if not isinstance(data, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no debugger state object")
    state = data.get("state")
    if not isinstance(state, str) or state not in DEBUGGER_STATES:
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: bridge returned a missing or invalid debugger state",
            observed_state=state,
        )
    return data, None


def _require_list_payload(result: dict, key: str,
                          operation: str) -> tuple[list[Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if not isinstance(data, dict) or not isinstance(data.get(key), list):
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: bridge returned no valid {key} list",
            required_field=key,
        )
    return data[key], None


def _state_text(result: dict) -> str:
    d = _raw_data(result)
    if isinstance(d, dict):
        return str(d.get("state", "unknown"))
    return "unknown"


def _addr_to_int(value: Any) -> int | None:
    if isinstance(value, bool):
        return None
    if isinstance(value, int):
        if value < 0 or value > MAX_X64_ADDRESS:
            return None
        return value
    if not isinstance(value, str) or not ADDRESS_RE.fullmatch(value):
        return None
    parsed = int(value, 16)
    return parsed if parsed <= MAX_X64_ADDRESS else None


def _addresses_equal(left: Any, right: Any) -> bool:
    left_value = _addr_to_int(left)
    right_value = _addr_to_int(right)
    return left_value is not None and left_value == right_value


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


def _read_memory_bytes_checked(bridge: BridgeCall, addr: str | int, size: int,
                               operation: str) -> tuple[bytes | None, dict[str, Any] | None]:
    if size <= 0 or size > MAX_MEMORY_CHUNK:
        return None, _error("INVALID_PARAM", f"{operation}: size must be between 1 and {MAX_MEMORY_CHUNK}")
    addr_text = _hex(addr) if isinstance(addr, int) else str(addr)
    result = read_memory(bridge, addr_text, size=size)
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    raw = _hex_to_bytes(str(data.get("data", ""))) if isinstance(data, dict) else None
    if raw is None or len(raw) != size:
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: bridge returned {len(raw) if raw is not None else 0} of {size} requested byte(s)",
        )
    return raw, None


def _is_readable_page(page: dict) -> bool:
    state = _addr_to_int(page.get("state"))
    protect = _addr_to_int(page.get("protect"))
    if state is not None and state != MEM_COMMIT:
        return False
    if protect is None:
        return True
    return not bool(protect & (PAGE_NOACCESS | PAGE_GUARD))


def _iter_readable_ranges(bridge: BridgeCall):
    ranges, _ = _readable_ranges_checked(bridge)
    yield from ranges


def _readable_ranges_checked(bridge: BridgeCall) -> tuple[list[tuple[int, int, str]], dict[str, Any] | None]:
    mm = get_memory_map(bridge)
    if not mm.get("ok"):
        return [], _remap_bridge_error(mm, "enumerate readable memory ranges")
    pages_data = _raw_data(mm)
    if not isinstance(pages_data, dict) or not isinstance(pages_data.get("pages"), list):
        return [], _error("INVALID_RESPONSE", "enumerate readable memory ranges: missing page list")
    pages = pages_data["pages"]
    ranges: list[tuple[int, int, str]] = []
    for page in pages if isinstance(pages, list) else []:
        if not isinstance(page, dict) or not _is_readable_page(page):
            continue
        base = _addr_to_int(page.get("base"))
        size = _addr_to_int(page.get("size"))
        if base is None or size is None or size <= 0:
            continue
        ranges.append((base, size, str(page.get("info") or "")))
    return ranges, None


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


def _search_bytes_python(bridge: BridgeCall, pattern: str,
                         max_results: int) -> tuple[list[dict[str, Any]], list[str]] | dict:
    needle = _hex_to_bytes(pattern)
    if not needle:
        return _error("INVALID_PARAM", "byte search pattern must be even-length hex")
    matches: list[dict[str, Any]] = []
    failed_sources: list[str] = []
    any_read = False
    overlap = max(0, len(needle) - 1)
    ranges, range_error = _readable_ranges_checked(bridge)
    if range_error:
        return range_error
    for base, size, module in ranges:
        offset = 0
        carry = b""
        while offset < size:
            chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
            chunk, chunk_error = _read_memory_bytes_checked(
                bridge, base + offset, chunk_size, f"search bytes at {_hex(base + offset)}"
            )
            if chunk_error:
                failed_sources.append(f"read_memory:{_hex(base + offset)}")
                offset += chunk_size
                carry = b""
                continue
            assert chunk is not None
            any_read = True
            scan = carry + chunk
            scan_base = base + offset - len(carry)
            pos = scan.find(needle)
            while pos >= 0:
                addr = scan_base + pos
                matches.append({"addr": _hex(addr), "module": module})
                if len(matches) >= max_results:
                    return matches, failed_sources
                pos = scan.find(needle, pos + 1)
            carry = scan[-overlap:] if overlap else b""
            offset += chunk_size
    if ranges and not any_read and failed_sources:
        return _error("READ_FAILED", "All readable memory search ranges failed")
    return matches, failed_sources


def _search_string_python(bridge: BridgeCall, pattern: str,
                          max_results: int) -> tuple[list[dict[str, Any]], list[str]] | dict:
    normalized = _normalize_search_text(pattern)
    if not normalized:
        return _error("INVALID_PARAM", "string search pattern is empty after normalization")
    matches: list[dict[str, Any]] = []
    failed_sources: list[str] = []
    any_read = False
    carry = 256
    ranges, range_error = _readable_ranges_checked(bridge)
    if range_error:
        return range_error
    for base, size, module in ranges:
        offset = 0
        previous_tail = b""
        while offset < size:
            chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
            chunk, chunk_error = _read_memory_bytes_checked(
                bridge, base + offset, chunk_size, f"search string at {_hex(base + offset)}"
            )
            if chunk_error:
                failed_sources.append(f"read_memory:{_hex(base + offset)}")
                offset += chunk_size
                previous_tail = b""
                continue
            assert chunk is not None
            any_read = True
            scan = previous_tail + chunk
            scan_base = base + offset - len(previous_tail)
            for addr, text in _extract_ascii_strings(scan, scan_base, min_len=2):
                if normalized in _normalize_search_text(text):
                    matches.append({"addr": _hex(addr), "module": module, "string": text[:512]})
                    if len(matches) >= max_results:
                        return matches, failed_sources
            previous_tail = scan[-carry:]
            offset += chunk_size
    if ranges and not any_read and failed_sources:
        return _error("READ_FAILED", "All readable memory string-search ranges failed")
    return matches, failed_sources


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
        written = _count_value(data_obj.get("written"), default=-1)
        if written < 0:
            written = None
    if written is not None and written != expected:
        return _error("WRITE_FAILED", f"{op}: expected to write {expected} byte(s), wrote {written}")
    return None


def _wait_while_running(bridge: BridgeCall, timeout_ms: int = 30000, poll_ms: int = 50) -> dict:
    deadline = time.monotonic() + timeout_ms / 1000
    last = None
    while True:
        r = get_debug_state(bridge)
        last = r
        state_data, state_error = _require_debug_state_payload(r, "wait for debugger state")
        if state_error:
            return state_error
        assert state_data is not None
        if state_data["state"] != "running":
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
        if not state_r.get("ok"):
            return {
                "state": "unknown", "regs": {}, "ip": None, "saw_running": saw_running,
                "polls": polls, "timed_out": False, "did_not_advance": False,
                "failed_sources": ["get_debug_state:post_step"],
                "source_errors": [state_r.get("error")],
            }
        state_data, state_error = _require_debug_state_payload(state_r, "read post-command debugger state")
        if state_error:
            return {
                "state": "unknown", "regs": {}, "ip": None, "saw_running": saw_running,
                "polls": polls, "timed_out": False, "did_not_advance": False,
                "failed_sources": ["get_debug_state:post_step"],
                "source_errors": [state_error.get("error")],
            }
        assert state_data is not None
        last_state = state_data["state"]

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
            regs_result = get_registers(bridge)
            regs_data = _raw_data(regs_result)
            if not regs_result.get("ok") or not isinstance(regs_data, dict):
                return {
                    "state": last_state, "regs": {}, "ip": None, "saw_running": saw_running,
                    "polls": polls, "timed_out": False, "did_not_advance": False,
                    "failed_sources": ["get_registers:post_step"],
                    "source_errors": [regs_result.get("error")],
                }
            last_regs = regs_data
            last_ip = _ip_from_regs(last_regs)
            if last_ip is None:
                return {
                    "state": last_state, "regs": last_regs, "ip": None,
                    "saw_running": saw_running, "polls": polls, "timed_out": False,
                    "did_not_advance": False,
                    "failed_sources": ["get_registers:post_step"],
                    "source_errors": [{"code": "INVALID_RESPONSE", "message": "instruction pointer is missing"}],
                }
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
    module, _ = _resolve_module_for_checked(bridge, addr)
    return module


def _resolve_module_for_checked(bridge: BridgeCall, addr: str) -> tuple[dict | None, list[str]]:
    modules_result = get_modules(bridge)
    modules_list = _raw_data(modules_result)
    addr_int = _addr_to_int(addr)
    if not modules_result.get("ok"):
        return None, ["get_modules"]
    if not isinstance(modules_list, dict) or addr_int is None:
        return None, ["get_modules:invalid_response"]
    mods = modules_list.get("modules")
    if not isinstance(mods, list):
        return None, ["get_modules:invalid_response"]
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
                return selected, []
            if not info.get("ok"):
                return selected, ["get_module_info"]
            return selected, ["get_module_info:invalid_response"]
    return None, []


def _resolve_page_for(bridge: BridgeCall, addr: str) -> dict | None:
    page, _ = _resolve_page_for_checked(bridge, addr)
    return page


def _resolve_page_for_checked(bridge: BridgeCall, addr: str) -> tuple[dict | None, list[str]]:
    mm = get_memory_map(bridge)
    pages_data = _raw_data(mm)
    addr_int = _addr_to_int(addr)
    if not mm.get("ok"):
        return None, ["get_memory_map"]
    if not isinstance(pages_data, dict) or addr_int is None:
        return None, ["get_memory_map:invalid_response"]
    pages = pages_data.get("pages")
    if not isinstance(pages, list):
        return None, ["get_memory_map:invalid_response"]
    for page in pages:
        if not isinstance(page, dict):
            continue
        base = _addr_to_int(page.get("base"))
        size = _addr_to_int(page.get("size"))
        if base is not None and size is not None and base <= addr_int < base + size:
            return ({"base": str(page.get("base")), "size": str(page.get("size")),
                     "protect": str(page.get("protect")), "type": str(page.get("type")),
                     "info": str(page.get("info") or "")}, [])
    return None, []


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

def _snapshot_memory(bridge: BridgeCall, addrs: list[str],
                     phase: str) -> tuple[dict[str, str | None], list[str]]:
    snap: dict[str, str | None] = {}
    failed_sources: list[str] = []
    for addr in addrs:
        r = read_memory(bridge, addr, size=8)
        d = _raw_data(r)
        raw = _hex_to_bytes(str(d.get("data", ""))) if isinstance(d, dict) else None
        if raw is not None and len(raw) == 8:
            snap[addr] = str(d["data"])
        else:
            snap[addr] = None
            failed_sources.append(f"read_memory:{phase}:{addr}")
    return snap, failed_sources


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
    breakpoint, _ = _check_breakpoint_hit_checked(bridge, ip)
    return breakpoint


def _check_breakpoint_hit_checked(bridge: BridgeCall,
                                  ip: str | None) -> tuple[dict | None, list[str]]:
    if not ip:
        return None, []
    ip_int = _addr_to_int(ip)
    bp_r = get_breakpoints(bridge)
    bp_data = _raw_data(bp_r)
    if not bp_r.get("ok"):
        return None, ["get_breakpoints:stop_reason"]
    if not isinstance(bp_data, list):
        return None, ["get_breakpoints:invalid_response"]
    for b in bp_data:
        if not isinstance(b, dict):
            continue
        bp_addr = _addr_to_int(b.get("address"))
        if ip_int is not None and bp_addr == ip_int and b.get("enabled"):
            return ({"addr": b.get("address"), "type": b.get("type"),
                     "condition": b.get("break_condition"), "name": b.get("name")}, [])
    return None, []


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


def _save_undo(addr: str, original_bytes: str, target: dict[str, str]):
    canonical = _parse_address(addr)
    if _target_key(target) is None:
        raise AgentToolError("TARGET_IDENTITY_UNAVAILABLE", "Cannot save undo without a complete target identity")
    _undo_history.append({"addr": canonical, "bytes": original_bytes, "target": deepcopy(target)})


def _peek_undo(addr: str | None = None,
               target: dict[str, Any] | None = None) -> tuple[int, dict[str, Any]] | None:
    if not _undo_history:
        return None
    addr_value = _addr_to_int(addr) if addr is not None else None
    for index in range(len(_undo_history) - 1, -1, -1):
        entry = _undo_history[index]
        if addr is not None and (addr_value is None or _addr_to_int(entry.get("addr")) != addr_value):
            continue
        if target is not None and not _same_target(entry.get("target"), target):
            continue
        return index, entry
    return None


def _remove_undo(index: int, entry: dict[str, Any]) -> bool:
    if 0 <= index < len(_undo_history) and _undo_history[index] is entry:
        _undo_history.pop(index)
        return True
    return False


def _pop_undo(addr: str | None = None,
              target: dict[str, Any] | None = None) -> dict[str, Any] | None:
    found = _peek_undo(addr, target)
    if not found:
        return None
    index, entry = found
    return _undo_history.pop(index)


__all__ = [name for name in globals() if not name.startswith("__")]
