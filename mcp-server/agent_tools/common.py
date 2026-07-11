from __future__ import annotations

import base64
import bisect
import hashlib
import hmac
import json
import re
import secrets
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
ANALYSIS_CONTEXT_FIELDS = ("plugin_id", "target_pid", "target_generation", "event_seq")
DEBUGGER_STATES = frozenset({"paused", "running", "stopped"})
ANALYSIS_CURSOR_SCHEMA = "x64dbg-analysis-cursor-v1"
_CURSOR_SECRET = secrets.token_bytes(32)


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
                     derivations: list[dict[str, Any]] | None = None,
                     signals: list[dict[str, Any]] | None = None,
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
        "derivations": derivations or [],
        "signals": signals or [],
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


def _read_analysis_context(bridge: BridgeCall,
                           operation: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    result = get_debug_state(bridge)
    data, state_error = _require_debug_state_payload(result, operation)
    if state_error:
        return None, state_error
    assert data is not None
    missing = [
        field for field in ANALYSIS_CONTEXT_FIELDS
        if not isinstance(data.get(field), str) or not data.get(field)
    ]
    if missing:
        return None, _error(
            "TARGET_IDENTITY_UNAVAILABLE",
            f"{operation}: debugger target/event identity is incomplete",
            missing_fields=missing,
        )
    snapshot = {field: str(data[field]) for field in ANALYSIS_CONTEXT_FIELDS}
    snapshot["state"] = data["state"]
    if isinstance(data.get("target_image"), str):
        snapshot["target_image"] = data["target_image"]
    return snapshot, None


def _analysis_context_key(snapshot: dict[str, Any] | None) -> tuple[str, ...] | None:
    if not isinstance(snapshot, dict):
        return None
    values = tuple(snapshot.get(field) for field in ANALYSIS_CONTEXT_FIELDS)
    if any(not isinstance(value, str) or not value for value in values):
        return None
    return values


def _ensure_analysis_context(bridge: BridgeCall, before: dict[str, Any],
                             operation: str) -> dict[str, Any] | None:
    after, error = _read_analysis_context(bridge, f"{operation} completion context")
    if error:
        return error
    if _analysis_context_key(before) != _analysis_context_key(after):
        return _error(
            "CONTEXT_CHANGED",
            f"{operation}: target or debugger event changed while data was collected; retry",
            before=before,
            after=after,
        )
    return None


def _range_plan_hash(ranges: list[tuple[int, int, str]]) -> str:
    plan = [
        {"base": _hex(base), "size": _hex(size), "label": label}
        for base, size, label in ranges
    ]
    encoded = json.dumps(plan, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    return hashlib.sha256(encoded).hexdigest()


_CURSOR_BINDING_FIELDS = (
    "schema", "tool", "mode", "query", "scope", "min_length", "encodings",
    "sort", "count", "range_plan_hash", "plugin_id", "target_pid",
    "target_generation", "event_seq",
)
_CURSOR_FIELDS = frozenset((*_CURSOR_BINDING_FIELDS, "resume", "last_key"))


def _encode_analysis_cursor(binding: dict[str, Any], resume: dict[str, Any],
                            last_key: list[str]) -> str:
    payload = {**binding, "resume": resume, "last_key": last_key}
    if set(payload) != _CURSOR_FIELDS:
        raise ValueError("analysis cursor payload is incomplete")
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    encoded = base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")
    signature = hmac.new(_CURSOR_SECRET, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    return f"{encoded}.{signature}"


def _decode_analysis_cursor(cursor: str) -> dict[str, Any] | None:
    if not isinstance(cursor, str) or not cursor or len(cursor) > 16384:
        return None
    try:
        encoded, signature = cursor.split(".", 1)
        if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded) or not re.fullmatch(r"[0-9a-f]{64}", signature):
            return None
        expected = hmac.new(_CURSOR_SECRET, encoded.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        padding = "=" * (-len(encoded) % 4)
        raw = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
        if base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii") != encoded:
            return None
        payload = json.loads(raw.decode("ascii"))
    except (ValueError, TypeError, UnicodeError, json.JSONDecodeError):
        return None
    if not isinstance(payload, dict) or set(payload) != _CURSOR_FIELDS:
        return None
    if any(not isinstance(payload.get(field), str) for field in _CURSOR_BINDING_FIELDS
           if field not in {"scope", "encodings"}):
        return None
    if not isinstance(payload.get("scope"), dict):
        return None
    if not isinstance(payload.get("encodings"), list) or any(
            not isinstance(item, str) for item in payload["encodings"]):
        return None
    if not isinstance(payload.get("resume"), dict) or not isinstance(payload.get("last_key"), list):
        return None
    return payload


def _cursor_binding(tool: str, mode: str, query: str, scope: dict[str, Any],
                    min_length: int, encodings: list[str], sort: str, count: int,
                    plan_hash: str, context: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema": ANALYSIS_CURSOR_SCHEMA,
        "tool": tool,
        "mode": mode,
        "query": query,
        "scope": scope,
        "min_length": str(min_length),
        "encodings": encodings,
        "sort": sort,
        "count": str(count),
        "range_plan_hash": plan_hash,
        "plugin_id": context["plugin_id"],
        "target_pid": context["target_pid"],
        "target_generation": context["target_generation"],
        "event_seq": context["event_seq"],
    }


def _validate_analysis_cursor(cursor: str, binding: dict[str, Any]) -> tuple[dict[str, Any] | None,
                                                                            dict[str, Any] | None]:
    payload = _decode_analysis_cursor(cursor)
    if payload is None:
        return None, _error("INVALID_CURSOR", "Cursor is damaged or has an invalid signature")
    mismatches = [field for field in _CURSOR_BINDING_FIELDS if payload.get(field) != binding.get(field)]
    if mismatches:
        return None, _error(
            "INVALID_CURSOR",
            "Cursor does not match the current query, range plan, or target event",
            mismatched_fields=mismatches,
        )
    return payload, None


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
MAX_FAILED_SOURCES = 128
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


def _readable_ranges_checked(bridge: BridgeCall) -> tuple[list[tuple[int, int, str]], dict[str, Any] | None]:
    mm = get_memory_map(bridge)
    if not mm.get("ok"):
        return [], _remap_bridge_error(mm, "enumerate readable memory ranges")
    pages_data = _raw_data(mm)
    if not isinstance(pages_data, dict) or not isinstance(pages_data.get("pages"), list):
        return [], _error("INVALID_RESPONSE", "enumerate readable memory ranges: missing page list")
    pages = pages_data["pages"]
    ranges: list[tuple[int, int, str]] = []
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            return [], _error("INVALID_RESPONSE", "memory map contains a non-object page", page_index=index)
        base = _addr_to_int(page.get("base"))
        size = _addr_to_int(page.get("size"))
        state = _addr_to_int(page.get("state"))
        protect = _addr_to_int(page.get("protect"))
        if base is None or size is None or size <= 0 or state is None or protect is None:
            return [], _error(
                "INVALID_RESPONSE",
                "memory map contains malformed page metadata",
                page_index=index,
            )
        if base > MAX_X64_ADDRESS - (size - 1):
            return [], _error("INVALID_RESPONSE", "memory map page exceeds the x64 address range", page_index=index)
        if not _is_readable_page(page):
            continue
        ranges.append((base, size, str(page.get("info") or "")))
    ranges.sort(key=lambda item: (item[0], item[1], item[2]))

    normalized: list[tuple[int, int, str]] = []
    for base, size, label in ranges:
        end = base + size
        if normalized:
            previous_base, previous_size, previous_label = normalized[-1]
            previous_end = previous_base + previous_size
            if base <= previous_end and label == previous_label:
                normalized[-1] = (previous_base, max(previous_end, end) - previous_base, label)
                continue
            if base < previous_end:
                base = previous_end
                size = end - base
                if size <= 0:
                    continue
        normalized.append((base, size, label))
    return normalized, None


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


SEARCH_TEXT_SKIP = frozenset(" ,!.?;:'\"\t\r\n")


def _normalize_search_text(text: str) -> str:
    return "".join(ch.lower() for ch in text if ch not in SEARCH_TEXT_SKIP)


def _scan_coverage(ranges: list[tuple[int, int, str]]) -> dict[str, Any]:
    total_bytes = sum(size for _, size, _ in ranges)
    return {
        "ranges_planned": len(ranges),
        "ranges_completed": 0,
        "chunks_planned": sum((size + MAX_MEMORY_CHUNK - 1) // MAX_MEMORY_CHUNK for _, size, _ in ranges),
        "chunks_read": 0,
        "bytes_planned": str(total_bytes),
        "bytes_read": "0",
        "complete": False,
    }


def _scan_bytes_ranges(bridge: BridgeCall, ranges: list[tuple[int, int, str]], needle: bytes,
                       limit: int, resume_at: int | None = None) -> tuple[
                           list[dict[str, Any]], list[str], dict[str, Any], bool
                       ] | dict[str, Any]:
    if not needle:
        return _error("INVALID_PARAM", "byte search pattern must be even-length hex")
    matches: list[dict[str, Any]] = []
    failed_sources: list[str] = []
    failed_chunks = 0
    coverage = _scan_coverage(ranges)
    bytes_read = 0
    attempted_chunks = 0
    read_chunks = 0
    overlap = len(needle) - 1
    exhausted = True
    seen: set[int] = set()

    for base, size, label in ranges:
        range_end = base + size
        minimum_match = max(base, resume_at or base)
        if minimum_match >= range_end:
            continue
        scan_start = max(base, minimum_match - overlap)
        cursor = scan_start
        carry = b""
        range_failed = False
        while cursor < range_end:
            chunk_size = min(MAX_MEMORY_CHUNK, range_end - cursor)
            attempted_chunks += 1
            chunk, chunk_error = _read_memory_bytes_checked(
                bridge, cursor, chunk_size, f"search bytes at {_hex(cursor)}"
            )
            if chunk_error:
                failed_chunks += 1
                if len(failed_sources) < MAX_FAILED_SOURCES:
                    failed_sources.append(f"read_memory:{_hex(cursor)}")
                range_failed = True
                carry = b""
                cursor += chunk_size
                continue
            assert chunk is not None
            read_chunks += 1
            bytes_read += len(chunk)
            scan = carry + chunk
            scan_base = cursor - len(carry)
            position = scan.find(needle)
            while position >= 0:
                address = scan_base + position
                if minimum_match <= address < range_end and address not in seen:
                    seen.add(address)
                    matches.append({"addr": _hex(address), "module": label})
                    if len(matches) >= limit:
                        exhausted = False
                        break
                position = scan.find(needle, position + 1)
            if not exhausted:
                break
            carry = scan[-overlap:] if overlap else b""
            cursor += chunk_size
        if exhausted and not range_failed:
            coverage["ranges_completed"] += 1
        if not exhausted:
            break

    coverage["chunks_read"] = read_chunks
    coverage["failed_chunks"] = failed_chunks
    coverage["failed_sources_truncated"] = failed_chunks > len(failed_sources)
    coverage["bytes_read"] = str(bytes_read)
    coverage["complete"] = exhausted and failed_chunks == 0
    if attempted_chunks and read_chunks == 0 and failed_chunks:
        return _error("READ_FAILED", "All selected memory search reads failed", failed_sources=failed_sources)
    return matches, failed_sources, coverage, exhausted


class _StreamingStringExtractor:
    def __init__(self, min_length: int, emit: Callable[[dict[str, Any]], None],
                 normalized_query: str = ""):
        self.min_length = min_length
        self.emit = emit
        self.query = normalized_query
        self.ascii_run: dict[str, Any] | None = None
        self.wide_runs: dict[int, dict[str, Any] | None] = {0: None, 1: None}
        self.pending: dict[int, tuple[int, int] | None] = {0: None, 1: None}

    def _new_run(self, start: int) -> dict[str, Any]:
        return {
            "start": start,
            "length": 0,
            "preview": [],
            "normalized_tail": "",
            "matched": not self.query,
            "zero_low": 0,
            "zero_high": 0,
            "ascii_pairs": 0,
        }

    def _append(self, run: dict[str, Any], char: str, low: int, high: int) -> None:
        run["length"] += 1
        if len(run["preview"]) < 512:
            run["preview"].append(char)
        if low == 0:
            run["zero_low"] += 1
        if high == 0:
            run["zero_high"] += 1
        if 0x20 <= low < 0x7F and 0x20 <= high < 0x7F:
            run["ascii_pairs"] += 1
        if self.query and not run["matched"]:
            normalized = _normalize_search_text(char)
            combined = run["normalized_tail"] + normalized
            if self.query in combined:
                run["matched"] = True
            keep = max(0, len(self.query) - 1)
            run["normalized_tail"] = combined[-keep:] if keep else ""

    def _finish_run(self, run: dict[str, Any] | None, encoding: str,
                    emit_partial: bool, terminated: bool = False) -> None:
        if not emit_partial or not run or run["length"] < self.min_length or not run["matched"]:
            return
        if encoding == "utf-16-le":
            length = run["length"]
            if run["zero_low"] * 2 > length and run["zero_high"] * 2 < length:
                return
            if run["ascii_pairs"] * 2 > length and run["zero_high"] * 2 < length:
                return
            byte_length = length * 2
        else:
            byte_length = run["length"]
        self.emit({
            "addr": _hex(run["start"]),
            "text": "".join(run["preview"]),
            "length": run["length"],
            "encoding": encoding,
            "byte_length": byte_length,
            "text_truncated": run["length"] > len(run["preview"]),
            "terminated": terminated,
        })

    def _consume_wide(self, alignment: int, start: int, low: int, high: int) -> None:
        try:
            char = bytes((low, high)).decode("utf-16-le")
        except UnicodeDecodeError:
            char = ""
        category = unicodedata.category(char) if char else "Cn"
        valid = bool(char and char != "\x00" and char.isprintable() and not category.startswith("C"))
        if not valid:
            self._finish_run(self.wide_runs[alignment], "utf-16-le", True, True)
            self.wide_runs[alignment] = None
            return
        run = self.wide_runs[alignment]
        if run is None:
            run = self._new_run(start)
            self.wide_runs[alignment] = run
        self._append(run, char, low, high)

    def feed(self, base: int, raw: bytes) -> None:
        for offset, byte in enumerate(raw):
            address = base + offset
            if 0x20 <= byte < 0x7F or byte in (0x09, 0x0A, 0x0D):
                if self.ascii_run is None:
                    self.ascii_run = self._new_run(address)
                self._append(self.ascii_run, chr(byte), byte, 0)
            else:
                self._finish_run(self.ascii_run, "ascii", True, True)
                self.ascii_run = None

            for alignment in (0, 1):
                pending = self.pending[alignment]
                if pending is not None and pending[0] + 1 == address:
                    self._consume_wide(alignment, pending[0], pending[1], byte)
                    self.pending[alignment] = None
            alignment = address & 1
            self.pending[alignment] = (address, byte)

    def reset(self, emit_partial: bool) -> None:
        self._finish_run(self.ascii_run, "ascii", emit_partial)
        self.ascii_run = None
        for alignment in (0, 1):
            self._finish_run(self.wide_runs[alignment], "utf-16-le", emit_partial)
            self.wide_runs[alignment] = None
            self.pending[alignment] = None


def _string_key(item: dict[str, Any]) -> tuple[int, str, int] | None:
    address = _addr_to_int(item.get("addr"))
    encoding = item.get("encoding")
    byte_length = item.get("byte_length")
    if address is None or not isinstance(encoding, str) or isinstance(byte_length, bool) or not isinstance(byte_length, int):
        return None
    return address, encoding, byte_length


def _serialized_string_key(item: dict[str, Any]) -> list[str]:
    key = _string_key(item)
    if key is None:
        raise ValueError("invalid string record")
    return [_hex(key[0]), key[1], str(key[2])]


def _parse_string_cursor_key(value: Any) -> tuple[int, str, int] | None:
    if not isinstance(value, list) or len(value) != 3:
        return None
    address = _addr_to_int(value[0])
    encoding = value[1]
    try:
        byte_length = int(value[2], 10) if isinstance(value[2], str) and value[2].isdigit() else -1
    except ValueError:
        return None
    if address is None or encoding not in {"ascii", "utf-16-le"} or byte_length <= 0:
        return None
    return address, encoding, byte_length


def _scan_string_ranges(bridge: BridgeCall, ranges: list[tuple[int, int, str]], min_length: int,
                        limit: int, last_key: tuple[int, str, int] | None = None,
                        normalized_query: str = "") -> tuple[
                            list[dict[str, Any]], list[str], dict[str, Any]
                        ] | dict[str, Any]:
    selected: list[tuple[tuple[int, str, int], dict[str, Any]]] = []
    selected_keys: set[tuple[int, str, int]] = set()

    def collect(item: dict[str, Any]) -> None:
        key = _string_key(item)
        if key is None or (last_key is not None and key <= last_key) or key in selected_keys:
            return
        position = bisect.bisect_left([candidate[0] for candidate in selected], key)
        selected.insert(position, (key, item))
        selected_keys.add(key)
        if len(selected) > limit:
            removed_key, _ = selected.pop()
            selected_keys.remove(removed_key)

    coverage = _scan_coverage(ranges)
    failed_sources: list[str] = []
    failed_chunks = 0
    attempted_chunks = 0
    read_chunks = 0
    bytes_read = 0
    for base, size, label in ranges:
        def collect_labeled(item: dict[str, Any], range_label: str = label) -> None:
            if range_label:
                item["module"] = range_label
            collect(item)

        extractor = _StreamingStringExtractor(min_length, collect_labeled, normalized_query)
        offset = 0
        range_failed = False
        last_read_succeeded = False
        while offset < size:
            chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
            attempted_chunks += 1
            chunk, chunk_error = _read_memory_bytes_checked(
                bridge, base + offset, chunk_size, f"scan strings at {_hex(base + offset)}"
            )
            if chunk_error:
                failed_chunks += 1
                if len(failed_sources) < MAX_FAILED_SOURCES:
                    failed_sources.append(f"read_memory:{_hex(base + offset)}")
                range_failed = True
                last_read_succeeded = False
                extractor.reset(False)
                offset += chunk_size
                continue
            assert chunk is not None
            read_chunks += 1
            bytes_read += len(chunk)
            last_read_succeeded = True
            extractor.feed(base + offset, chunk)
            offset += chunk_size
        extractor.reset(last_read_succeeded)
        if not range_failed:
            coverage["ranges_completed"] += 1

    coverage["chunks_read"] = read_chunks
    coverage["failed_chunks"] = failed_chunks
    coverage["failed_sources_truncated"] = failed_chunks > len(failed_sources)
    coverage["bytes_read"] = str(bytes_read)
    coverage["complete"] = failed_chunks == 0
    if attempted_chunks and read_chunks == 0 and failed_chunks:
        return _error("READ_FAILED", "All selected string scan reads failed", failed_sources=failed_sources)
    return [item for _, item in selected], failed_sources, coverage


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


def _validated_module_info(result: dict[str, Any], operation: str) -> tuple[
        dict[str, Any] | None, dict[str, Any] | None]:
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if not isinstance(data, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no module object")
    base = _addr_to_int(data.get("base"))
    size = _addr_to_int(data.get("size"))
    if base is None or size is None or size <= 0 or base > MAX_X64_ADDRESS - (size - 1):
        return None, _error("INVALID_RESPONSE", f"{operation}: module base/size is malformed")
    if not isinstance(data.get("name"), str) or not data.get("name"):
        return None, _error("INVALID_RESPONSE", f"{operation}: module name is missing")
    return {**data, "base": _hex(base), "size": _hex(size)}, None


def _resolve_module_arg_checked(bridge: BridgeCall, module_arg: str = "",
                                require_base_match: bool = False) -> tuple[
                                    dict[str, Any] | None, str | None, dict[str, Any] | None]:
    if not module_arg:
        registers = get_registers(bridge)
        if not registers.get("ok"):
            return None, None, _remap_bridge_error(registers, "resolve current module registers")
        register_data = _raw_data(registers)
        ip = register_data.get("rip") or register_data.get("eip") if isinstance(register_data, dict) else None
        if _addr_to_int(ip) is None:
            return None, None, _error("INVALID_RESPONSE", "resolve current module: instruction pointer is missing")
        info, error = _validated_module_info(
            get_module_info(bridge, addr=str(ip)), "resolve current module metadata"
        )
        return info, "current_ip", error

    value = str(module_arg)
    if value.lower().startswith("0x"):
        try:
            requested_base = _parse_address(value, "module")
        except AgentToolError as exc:
            return None, None, _error(exc.code, exc.message, **exc.details)
        info, error = _validated_module_info(
            get_module_info(bridge, addr=requested_base), "resolve module base metadata"
        )
        if error:
            return None, None, error
        assert info is not None
        if require_base_match and not _addresses_equal(info.get("base"), requested_base):
            return None, None, _error(
                "INVALID_PARAM",
                "module address must be the canonical module base",
                requested=requested_base,
                resolved_base=info.get("base"),
            )
        return info, "module_base", None

    modules_result = get_modules(bridge)
    if not modules_result.get("ok"):
        return None, None, _remap_bridge_error(modules_result, "resolve module name")
    modules_data = _raw_data(modules_result)
    modules = modules_data.get("modules") if isinstance(modules_data, dict) else None
    if not isinstance(modules, list):
        return None, None, _error("INVALID_RESPONSE", "resolve module name: bridge returned no module list")
    needle = value.casefold()
    matches = [
        module for module in modules
        if isinstance(module, dict) and isinstance(module.get("name"), str)
        and module["name"].casefold() == needle
    ]
    if not matches:
        return None, None, _error("NOT_FOUND", f"Module not found: {value}")
    if len(matches) > 1:
        return None, None, _error(
            "AMBIGUOUS_MODULE",
            f"Module name is ambiguous: {value}",
            matches=[str(module.get("base")) for module in matches],
        )
    base = matches[0].get("base")
    if _addr_to_int(base) is None:
        return None, None, _error("INVALID_RESPONSE", "resolve module name: matched module has invalid base")
    info, error = _validated_module_info(
        get_module_info(bridge, addr=str(base)), "resolve module name metadata"
    )
    return info, "module_name", error


def _module_pages_checked(bridge: BridgeCall, module: dict[str, Any], limit: int) -> tuple[
        list[dict[str, Any]], int, int, dict[str, Any] | None]:
    base = _addr_to_int(module.get("base"))
    size = _addr_to_int(module.get("size"))
    if base is None or size is None:
        return [], 0, 0, _error("INVALID_RESPONSE", "module page scan requires valid module base and size")

    mm_r = get_memory_map(bridge)
    if not mm_r.get("ok"):
        return [], 0, 0, _remap_bridge_error(mm_r, "enumerate module memory pages")
    mm_d = _raw_data(mm_r)
    raw_pages = mm_d.get("pages") if isinstance(mm_d, dict) else None
    if not isinstance(raw_pages, list):
        return [], 0, 0, _error("INVALID_RESPONSE", "enumerate module memory pages: missing page list")

    pages: list[dict[str, Any]] = []
    exec_count = 0
    rwx_count = 0
    for index, page in enumerate(raw_pages):
        if not isinstance(page, dict):
            return [], 0, 0, _error("INVALID_RESPONSE", "module memory map contains non-object page", page_index=index)
        page_base = _addr_to_int(page.get("base"))
        page_size = _addr_to_int(page.get("size"))
        if (page_base is None or page_size is None or page_size <= 0
                or _addr_to_int(page.get("state")) is None
                or _addr_to_int(page.get("protect")) is None):
            return [], 0, 0, _error("INVALID_RESPONSE", "module memory map contains malformed page", page_index=index)
        if page_base + page_size <= base or page_base >= base + size:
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
    return pages, exec_count, rwx_count, None


API_RULES: tuple[dict[str, Any], ...] = (
    {"rule_id": "api.anti_debug.query", "category": "anti_debug",
     "names": frozenset({"isdebuggerpresent", "checkremotedebuggerpresent", "ntqueryinformationprocess",
                         "outputdebugstringa", "outputdebugstringw", "debugactiveprocess"})},
    {"rule_id": "api.dynamic_import.resolve", "category": "dynamic_import",
     "names": frozenset({"loadlibrarya", "loadlibraryw", "loadlibraryexa", "loadlibraryexw",
                         "getprocaddress", "ldrloaddll", "ldrgetprocedureaddress"})},
    {"rule_id": "api.process.memory", "category": "process_memory",
     "names": frozenset({"openprocess", "virtualalloc", "virtualallocex", "virtualprotect",
                         "virtualprotectex", "writeprocessmemory", "readprocessmemory",
                         "createremotethread", "createremotethreadex"})},
    {"rule_id": "api.file.io", "category": "file_io",
     "names": frozenset({"createfilea", "createfilew", "readfile", "writefile", "deletefilea",
                         "deletefilew", "movefilea", "movefilew", "findfirstfilea", "findfirstfilew"})},
    {"rule_id": "api.registry.access", "category": "registry",
     "names": frozenset({"regopenkeyexa", "regopenkeyexw", "regcreatekeyexa", "regcreatekeyexw",
                         "regsetvalueexa", "regsetvalueexw", "regqueryvalueexa", "regqueryvalueexw",
                         "regdeletekeya", "regdeletekeyw"})},
    {"rule_id": "api.network.socket", "category": "network",
     "names": frozenset({"wsastartup", "socket", "connect", "send", "sendto", "recv", "recvfrom",
                         "getaddrinfo", "freeaddrinfo", "closesocket"})},
    {"rule_id": "api.network.http", "category": "network",
     "names": frozenset({"winhttpopen", "winhttpconnect", "winhttpopenrequest", "winhttpsendrequest",
                         "winhttpreceiveresponse", "internetopena", "internetopenw", "internetopenurla",
                         "internetopenurlw", "httpsendrequesta", "httpsendrequestw"})},
    {"rule_id": "api.ui.message", "category": "user_interface",
     "names": frozenset({"sendmessagea", "sendmessagew", "postmessagea", "postmessagew",
                         "messageboxa", "messageboxw"})},
    {"rule_id": "api.crypto.primitive", "category": "cryptography",
     "names": frozenset({"cryptacquirecontexta", "cryptacquirecontextw", "cryptencrypt", "cryptdecrypt",
                         "crypthashdata", "bcryptencrypt", "bcryptdecrypt", "bcrypthashdata"})},
    {"rule_id": "api.service.control", "category": "service_control",
     "names": frozenset({"openscmanagera", "openscmanagerw", "createservicea", "createservicew",
                         "startservicea", "startservicew", "controlservice"})},
)


def _normalize_api_name(name: Any) -> str:
    text = str(name or "").strip()
    if not text:
        return ""
    for separator in ("!", "."):
        if separator in text:
            text = text.rsplit(separator, 1)[-1]
    lowered = text.casefold()
    lowered = re.sub(r"@[0-9]+$", "", lowered)
    changed = True
    while changed and lowered:
        changed = False
        for prefix in ("__imp_", "_imp_", "j_", "_"):
            if lowered.startswith(prefix):
                lowered = lowered[len(prefix):]
                changed = True
                break
    return lowered


def _api_rule_matches(name: Any) -> list[dict[str, str]]:
    normalized = _normalize_api_name(name)
    if not normalized:
        return []
    return [
        {"rule_id": str(rule["rule_id"]), "category": str(rule["category"]),
         "normalized_name": normalized}
        for rule in API_RULES if normalized in rule["names"]
    ]


def _api_categories(name: Any) -> list[str]:
    return list(dict.fromkeys(match["category"] for match in _api_rule_matches(name)))


def _api_signals(name: str, evidence: dict[str, Any], source: str) -> list[dict[str, Any]]:
    return [
        {
            "rule_id": match["rule_id"],
            "category": match["category"],
            "match_method": "normalized_exact_name",
            "evidence": {**evidence, "api_name": name, "normalized_name": match["normalized_name"],
                         "name_source": source},
            "limitations": [
                "An API name or call target alone does not establish intent, successful execution, or a runtime action."
            ],
        }
        for match in _api_rule_matches(name)
    ]


def _rwx_signal(page_count: int, module: dict[str, Any]) -> dict[str, Any]:
    return {
        "rule_id": "memory.permission.rwx",
        "category": "memory_permissions",
        "match_method": "exact_page_protection",
        "evidence": {"module": module.get("name"), "base": module.get("base"), "rwx_pages": page_count},
        "limitations": [
            "RWX protection can be legitimate and does not prove that the page was written or executed."
        ],
    }


def _string_signals(item: dict[str, Any], source: str) -> list[dict[str, Any]]:
    text = str(item.get("text") or item.get("string") or "")
    lowered = text.casefold()
    matches: list[tuple[str, str, str]] = []
    if lowered.startswith(("http://", "https://")):
        matches.append(("string.url.scheme", "network_indicator", "anchored_url_scheme"))
    if lowered.startswith(("hkey_local_machine\\", "hkey_current_user\\", "software\\")):
        matches.append(("string.registry.path", "registry_indicator", "anchored_registry_path"))
    return [
        {
            "rule_id": rule_id,
            "category": category,
            "match_method": method,
            "evidence": {
                "source": source,
                "address": item.get("addr") or item.get("ref"),
                "encoding": item.get("encoding"),
                "text": text[:200],
            },
            "limitations": [
                "String presence alone does not establish that the referenced resource is used at runtime."
            ],
        }
        for rule_id, category, method in matches
    ]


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


def _instruction_fact_error(instruction: Any, operation: str) -> dict[str, Any] | None:
    if not isinstance(instruction, dict):
        return _error("INVALID_RESPONSE", f"{operation}: instruction is not an object")
    required_types = {
        "address": str,
        "instruction": str,
        "mnemonic": str,
        "prefixes": list,
        "decoded": bool,
        "branch": bool,
        "call": bool,
        "branch_kind": str,
        "has_branch_target": bool,
        "operands": list,
    }
    malformed = [field for field, expected in required_types.items()
                 if not isinstance(instruction.get(field), expected)]
    if malformed:
        return _error(
            "INVALID_RESPONSE",
            f"{operation}: structured instruction fields are missing or malformed",
            fields=malformed,
        )
    if _addr_to_int(instruction.get("address")) is None:
        return _error("INVALID_RESPONSE", f"{operation}: instruction address is malformed")
    if any(not isinstance(prefix, str) for prefix in instruction["prefixes"]):
        return _error("INVALID_RESPONSE", f"{operation}: instruction prefixes are malformed")
    if instruction["branch_kind"] not in {"none", "branch", "call"}:
        return _error("INVALID_RESPONSE", f"{operation}: unknown branch_kind")
    if instruction["call"] != (instruction["branch_kind"] == "call"):
        return _error("INVALID_RESPONSE", f"{operation}: call and branch_kind disagree")
    if instruction["branch_kind"] == "branch" and instruction["branch"] is not True:
        return _error("INVALID_RESPONSE", f"{operation}: branch and branch_kind disagree")
    if instruction["branch_kind"] == "none" and instruction["branch"] is True:
        return _error("INVALID_RESPONSE", f"{operation}: branch and branch_kind disagree")
    if instruction["has_branch_target"]:
        if _addr_to_int(instruction.get("branch_target")) is None:
            return _error("INVALID_RESPONSE", f"{operation}: direct branch target is missing")
    elif instruction.get("branch_target") is not None:
        return _error("INVALID_RESPONSE", f"{operation}: branch target is present without availability")
    if any(not isinstance(operand, dict) for operand in instruction["operands"]):
        return _error("INVALID_RESPONSE", f"{operation}: instruction operands are malformed")
    for optional in ("immediate", "memory"):
        if instruction.get(optional) is not None and not isinstance(instruction.get(optional), dict):
            return _error("INVALID_RESPONSE", f"{operation}: {optional} fact is malformed")
    return None


def _instruction_is_return(instruction: dict[str, Any]) -> bool:
    return str(instruction.get("mnemonic") or "").casefold() in {"ret", "retn", "retf"}


def _structured_instruction_target(instruction: dict[str, Any]) -> tuple[
        str | None, str | None, list[str]]:
    if instruction.get("has_branch_target"):
        target = _addr_to_int(instruction.get("branch_target"))
        return (_hex(target), "branch_target", []) if target is not None else (None, None, [])

    limitations: list[str] = []
    for operand in instruction.get("operands", []):
        if not isinstance(operand, dict):
            continue
        if operand.get("type") == "memory":
            read = operand.get("read")
            if isinstance(read, dict) and read.get("scalar_available") is True:
                scalar = _addr_to_int(read.get("scalar_value"))
                if scalar is not None:
                    return _hex(scalar), "operand_memory_scalar", limitations
            if isinstance(read, dict) and isinstance(read.get("limitation"), str):
                limitations.append(read["limitation"])
            else:
                limitations.append("indirect memory target scalar is unavailable")
            continue
        value = _addr_to_int(operand.get("value"))
        if value is not None and value != 0:
            limitations.append("indirect register/operand target is a dynamic debugger snapshot")
            return _hex(value), "operand_value", limitations

    memory = instruction.get("memory")
    read = memory.get("read") if isinstance(memory, dict) else None
    if isinstance(read, dict) and read.get("scalar_available") is True:
        scalar = _addr_to_int(read.get("scalar_value"))
        if scalar is not None:
            return _hex(scalar), "memory_scalar", limitations
    if isinstance(read, dict) and isinstance(read.get("limitation"), str):
        limitations.append(read["limitation"])
    return None, None, list(dict.fromkeys(limitations))


def _structured_instruction_references(instruction: dict[str, Any]) -> list[dict[str, str]]:
    references: list[dict[str, str]] = []
    seen: set[int] = set()

    def add(value: Any, source: str) -> None:
        address = _addr_to_int(value)
        if address is None or address < 0x10000 or address in seen:
            return
        seen.add(address)
        references.append({"address": _hex(address), "source": source})

    immediate = instruction.get("immediate")
    if isinstance(immediate, dict):
        add(immediate.get("value"), "immediate")
    memory = instruction.get("memory")
    if isinstance(memory, dict):
        add(memory.get("effective_address"), "memory_effective_address")
        add(memory.get("displacement_or_address"), "memory_displacement_or_address")
    for index, operand in enumerate(instruction.get("operands", [])):
        if not isinstance(operand, dict):
            continue
        if operand.get("type") == "memory":
            add(operand.get("effective_address"), f"operand[{index}].effective_address")
        else:
            add(operand.get("constant"), f"operand[{index}].constant")
            add(operand.get("value"), f"operand[{index}].value")
    return references


def _structured_memory_observation(instruction: dict[str, Any]) -> dict[str, Any] | None:
    memory = instruction.get("memory")
    if not isinstance(memory, dict):
        memory_operands = [operand for operand in instruction.get("operands", [])
                           if isinstance(operand, dict) and operand.get("type") == "memory"]
        if not memory_operands:
            return None
        memory = memory_operands[0]
    result = {
        "effective_address": memory.get("effective_address"),
        "expression": memory.get("expression") or memory.get("text"),
        "size": memory.get("size"),
        "read": memory.get("read"),
    }
    if str(instruction.get("mnemonic") or "").casefold() == "lea":
        result["instruction_access"] = "address_calculation"
        result["limitation"] = "Bridge memory-read metadata is enrichment; LEA does not dereference memory."
    else:
        result["instruction_access"] = "memory_operand"
    return result


def _slim_instruction_fact(instruction: dict[str, Any]) -> dict[str, Any]:
    decoded = instruction.get("decoded") is True
    target, target_method, target_limitations = (
        _structured_instruction_target(instruction) if decoded else (None, None, [])
    )
    result: dict[str, Any] = {
        "addr": instruction.get("address"),
        "instruction": instruction.get("instruction"),
        "mnemonic": instruction.get("mnemonic"),
        "prefixes": instruction.get("prefixes"),
        "decoded": decoded,
        "fact_confidence": "bridge_structured" if decoded else "unavailable",
        "call": instruction.get("call"),
        "branch": instruction.get("branch"),
        "branch_kind": instruction.get("branch_kind"),
        "operands": instruction.get("operands"),
        "immediate": instruction.get("immediate"),
        "memory": _structured_memory_observation(instruction) if decoded else None,
        "references": _structured_instruction_references(instruction) if decoded else [],
    }
    if target is not None:
        result["target"] = target
        result["target_method"] = target_method
    if target_limitations:
        result["target_limitations"] = target_limitations
    return result


def _resolver_failure(source: str, result: dict[str, Any]) -> dict[str, str]:
    error = result.get("error") if isinstance(result.get("error"), dict) else {}
    return {
        "source": source,
        "code": str(error.get("code") or "UNKNOWN_ERROR"),
        "message": str(error.get("message") or "resolver source failed"),
    }


def _resolve_exact_target_name(bridge: BridgeCall, target: str,
                               cache: dict[str, Any] | None = None) -> tuple[
                                   str | None, str | None, list[dict[str, str]]]:
    cache = cache if cache is not None else {}
    target = _hex(_addr_to_int(target) or 0)
    target_cache = cache.setdefault("targets", {})
    if target in target_cache:
        return target_cache[target]

    failures: list[dict[str, str]] = []
    label_result = get_label(bridge, target)
    label_data = _raw_data(label_result)
    label = label_data.get("label") if isinstance(label_data, dict) else None
    if isinstance(label, str) and label:
        resolved = (label, "get_label", failures)
        target_cache[target] = resolved
        return resolved
    if not label_result.get("ok") and not (isinstance(label_data, dict) and label_data.get("label") == ""):
        failures.append(_resolver_failure(f"get_label:{target}", label_result))

    module_result = get_module_info(bridge, addr=target)
    module_data = _raw_data(module_result)
    if not module_result.get("ok"):
        error = module_result.get("error") if isinstance(module_result.get("error"), dict) else {}
        if str(error.get("code")) != "NOT_FOUND":
            failures.append(_resolver_failure(f"get_module_info:{target}", module_result))
        resolved = (None, None, failures)
        target_cache[target] = resolved
        return resolved
    if not isinstance(module_data, dict) or _addr_to_int(module_data.get("base")) is None:
        failures.append({"source": f"get_module_info:{target}", "code": "INVALID_RESPONSE",
                         "message": "module resolver returned malformed metadata"})
        resolved = (None, None, failures)
        target_cache[target] = resolved
        return resolved

    module_base = _hex(_addr_to_int(module_data["base"]) or 0)
    symbol_cache = cache.setdefault("symbols", {})
    if module_base not in symbol_cache:
        symbols_result = get_symbols(bridge, module_base)
        symbols_data = _raw_data(symbols_result)
        symbols = symbols_data.get("symbols") if isinstance(symbols_data, dict) else None
        if not symbols_result.get("ok") or not isinstance(symbols, list):
            failures.append(_resolver_failure(f"get_symbols:{module_base}", symbols_result))
            symbol_cache[module_base] = None
        else:
            symbol_cache[module_base] = symbols
    symbols = symbol_cache[module_base]
    if isinstance(symbols, list):
        exact = [symbol for symbol in symbols if isinstance(symbol, dict)
                 and _addresses_equal(symbol.get("address"), target) and _pick_name(symbol)]
        if exact:
            exact.sort(key=lambda symbol: (_pick_name(symbol).casefold(), _pick_name(symbol)))
            resolved = (_pick_name(exact[0]), "get_symbols_exact_address", failures)
            target_cache[target] = resolved
            return resolved
    resolved = (None, None, failures)
    target_cache[target] = resolved
    return resolved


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


def _current_call_args_data(bridge: BridgeCall, stack_args: int) -> tuple[
        dict[str, Any] | None, dict[str, Any] | None, list[str], list[str]]:
    failed_sources: list[str] = []
    warnings: list[str] = []
    regs_r = get_registers(bridge)
    if not regs_r.get("ok"):
        return None, _remap_bridge_error(regs_r, "current call arguments registers"), [], []
    regs_d = _raw_data(regs_r)
    if not isinstance(regs_d, dict):
        return None, _error("INVALID_RESPONSE", "current call arguments: register object is missing"), [], []

    ip = regs_d.get("rip") or regs_d.get("eip")
    if _addr_to_int(ip) is None:
        return None, _error("INVALID_RESPONSE", "current call arguments: instruction pointer is missing"), [], []
    instruction: dict[str, Any] | None = None
    target = None
    is_call_site = False
    disasm_r = disassemble(bridge, str(ip), count=1)
    if not disasm_r.get("ok"):
        return None, _remap_bridge_error(disasm_r, "current call arguments disassembly"), [], []
    disasm_d = _raw_data(disasm_r)
    instrs = disasm_d.get("instructions") if isinstance(disasm_d, dict) else None
    if not isinstance(instrs, list) or not instrs:
        return None, _error("INVALID_RESPONSE", "current call arguments: disassembly returned no instruction"), [], []
    ins = instrs[0]
    fact_error = _instruction_fact_error(ins, "current call arguments")
    if fact_error:
        return None, fact_error, [], []
    assert isinstance(ins, dict)
    instruction = _slim_instruction_fact(ins)
    is_call_site = ins["call"] is True
    if is_call_site:
        target_value, target_method, target_limitations = _structured_instruction_target(ins)
        warnings.extend(target_limitations)
        if target_value is not None:
            target = _describe_value(bridge, target_value, decode_string=False)
            target["method"] = target_method
            name, name_source, resolver_failures = _resolve_exact_target_name(bridge, target_value, {})
            if name:
                target["name"] = name
                target["name_source"] = name_source
            if resolver_failures:
                target["resolution_errors"] = resolver_failures
                failed_sources.extend(f"{item['source']}:{item['code']}" for item in resolver_failures)
                warnings.append("Call target name resolution was incomplete; the structured target address is retained.")
        else:
            warnings.append("Indirect call target is unavailable from structured operands; no text fallback was used.")

    args: dict[str, Any] = {}
    for reg_name in ("rcx", "rdx", "r8", "r9"):
        if regs_d.get(reg_name) is not None:
            args[reg_name] = _describe_value(bridge, regs_d.get(reg_name))

    rsp = _addr_to_int(regs_d.get("rsp") or regs_d.get("esp"))
    stack: list[dict[str, Any]] = []
    if stack_args and rsp is None:
        failed_sources.append("get_registers:stack_pointer")
        warnings.append("Stack arguments were requested but RSP/ESP is unavailable.")
    if rsp is not None:
        for idx in range(stack_args):
            offset = 0x20 + idx * 8
            raw, read_error = _read_memory_bytes_checked(
                bridge, rsp + offset, 8, f"current call stack argument {idx + 5}"
            )
            if read_error:
                failed_sources.append(f"read_memory:stack_arg_{idx + 5}:{_hex(rsp + offset)}")
                value = None
            else:
                assert raw is not None
                value = _hex(int.from_bytes(raw, "little"))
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
    return data, None, failed_sources, list(dict.fromkeys(warnings))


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


def _symbol_bounds_for_addr_checked(bridge: BridgeCall, addr: str) -> tuple[
        dict[str, Any] | None, list[dict[str, str]]]:
    target = _addr_to_int(addr)
    module, module_failures = _resolve_module_for_checked(bridge, addr)
    failures = [{"source": source, "code": "SOURCE_FAILED", "message": "module resolver source failed"}
                for source in module_failures]
    if target is None or not module or not module.get("base"):
        return None, failures

    syms_r = get_symbols(bridge, str(module["base"]))
    if not syms_r.get("ok"):
        failures.append(_resolver_failure(f"get_symbols:{module['base']}", syms_r))
        return None, failures
    syms_d = _raw_data(syms_r)
    raw_symbols = syms_d.get("symbols") if isinstance(syms_d, dict) else None
    if not isinstance(raw_symbols, list):
        failures.append({"source": f"get_symbols:{module['base']}", "code": "INVALID_RESPONSE",
                         "message": "symbol resolver returned no symbol list"})
        return None, failures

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
        return None, failures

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
        return None, failures
    start_addr, start_sym = previous
    distance = target - start_addr
    if distance > 0x2000:
        return None, failures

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
    return result, failures


def _symbol_bounds_for_addr(bridge: BridgeCall, addr: str) -> dict[str, Any] | None:
    result, _ = _symbol_bounds_for_addr_checked(bridge, addr)
    return result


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

    instruction = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs and isinstance(instrs[0], dict):
                instruction = instrs[0]
    if isinstance(instruction, dict) and not _instruction_fact_error(instruction, "stop reason") \
            and str(instruction.get("mnemonic") or "").casefold() == "int3":
        return {
            "type": "trap_or_exception",
            "message": "paused at int3/trap instruction",
            "instruction": _slim_instruction_fact(instruction),
        }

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
