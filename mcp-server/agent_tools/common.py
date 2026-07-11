from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import secrets
import time
import unicodedata
import zlib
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
CANONICAL_DECIMAL_RE = re.compile(r"^(?:0|[1-9][0-9]*)$")
TARGET_IDENTITY_FIELDS = ("plugin_id", "target_pid", "target_image", "target_generation")
ANALYSIS_CONTEXT_FIELDS = (
    "plugin_id", "target_pid", "target_image", "target_generation", "event_seq", "state",
    "thread_id", "last_event", "current",
)
DEBUGGER_STATES = frozenset({"paused", "running", "stopped"})
WINDOWS_DEBUG_EVENT_NAMES = {
    1: "exception",
    2: "create_thread",
    3: "create_process",
    4: "exit_thread",
    5: "exit_process",
    6: "load_dll",
    7: "unload_dll",
    8: "output_debug_string",
    9: "rip_event",
}
ZERO_CODE_DEBUG_EVENT_NAMES = frozenset({
    "plugin_loaded", "init_debug", "attach", "debug_event",
    "paused", "resumed", "stepped", "stop_debug",
})
ANALYSIS_CURSOR_SCHEMA = "x64dbg-analysis-cursor-v1"
MAX_ANALYSIS_CURSOR_LENGTH = 16384
MAX_ANALYSIS_CURSOR_PAYLOAD_BYTES = 1024 * 1024
ANALYSIS_CURSOR_COMPRESSION_PREFIX = b"Z1"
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


def _read_target_identity(bridge: BridgeCall) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    result = get_debug_state(bridge)
    data, state_error = _require_debug_state_payload(result, "read target identity")
    if state_error:
        return None, state_error
    assert data is not None
    missing = [field for field in ("plugin_id", "target_pid", "target_generation")
               if not isinstance(data.get(field), str) or not data.get(field)]
    if missing:
        return None, _error(
            "TARGET_IDENTITY_UNAVAILABLE",
            "Debugger target identity is incomplete",
            missing_fields=missing,
        )
    return {field: data[field] for field in TARGET_IDENTITY_FIELDS}, None


def _target_key(identity: dict[str, Any] | None) -> tuple[Any, ...] | None:
    if not isinstance(identity, dict):
        return None
    values = tuple(identity.get(field) for field in TARGET_IDENTITY_FIELDS)
    if (any(not isinstance(identity.get(field), str) or not identity.get(field)
            for field in ("plugin_id", "target_pid", "target_generation"))
            or (identity.get("target_image") is not None
                and (not isinstance(identity.get("target_image"), str)
                     or not identity.get("target_image")))):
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
    required_text = (
        "plugin_id", "target_pid", "target_generation", "event_seq", "state",
    )
    missing = [field for field in required_text
               if not isinstance(data.get(field), str) or not data.get(field)]
    if missing:
        return None, _error(
            "TARGET_IDENTITY_UNAVAILABLE",
            f"{operation}: debugger target/event identity is incomplete",
            missing_fields=missing,
        )
    snapshot = {field: deepcopy(data.get(field)) for field in ANALYSIS_CONTEXT_FIELDS}
    if snapshot["state"] != "paused":
        return None, _error(
            "CONTEXT_CHANGED",
            f"{operation}: debugger is no longer paused",
            observed=snapshot,
        )
    return snapshot, None


def _analysis_context_key(snapshot: dict[str, Any] | None) -> tuple[Any, ...] | None:
    if not isinstance(snapshot, dict):
        return None
    scalar_fields = (
        "plugin_id", "target_pid", "target_image", "target_generation", "event_seq", "state",
    )
    values = tuple(snapshot.get(field) for field in scalar_fields)
    thread_id = snapshot.get("thread_id")
    last_event = snapshot.get("last_event")
    current = snapshot.get("current")
    if (any(not isinstance(snapshot.get(field), str) or not snapshot.get(field)
            for field in scalar_fields if field != "target_image")
            or (snapshot.get("target_image") is not None
                and (not isinstance(snapshot.get("target_image"), str)
                     or not snapshot.get("target_image")))
            or (thread_id is not None and _canonical_decimal_to_int(thread_id, 0xFFFFFFFF) is None)
            or not isinstance(last_event, dict)
            or (current is not None and not isinstance(current, dict))):
        return None
    last_event_key = tuple((field, last_event.get(field)) for field in (
        "name", "debug_event_code", "process_id", "thread_id",
    ))
    current_key = None if current is None else tuple(
        (field, field in current, current.get(field))
        for field in ("ip", "module", "module_path")
    )
    return (*values, thread_id, last_event_key, current_key)


def _ensure_analysis_context(bridge: BridgeCall, before: dict[str, Any],
                             operation: str) -> dict[str, Any] | None:
    after, error = _read_analysis_context(bridge, f"{operation} completion context")
    if error:
        return error
    if _analysis_context_key(before) != _analysis_context_key(after):
        return _error(
            "CONTEXT_CHANGED",
            f"{operation}: paused target identity or debugger event changed while data was collected; retry",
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
    "target_image", "target_generation", "event_seq", "state",
)
_CURSOR_FIELDS = frozenset((*_CURSOR_BINDING_FIELDS, "resume", "last_key"))


def _encode_analysis_cursor(binding: dict[str, Any], resume: dict[str, Any],
                            last_key: list[str]) -> str:
    payload = {**binding, "resume": resume, "last_key": last_key}
    if set(payload) != _CURSOR_FIELDS:
        raise ValueError("analysis cursor payload is incomplete")
    raw = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("ascii")
    if len(raw) > MAX_ANALYSIS_CURSOR_PAYLOAD_BYTES:
        raise ValueError("analysis cursor payload exceeds the resource limit")
    packed = ANALYSIS_CURSOR_COMPRESSION_PREFIX + zlib.compress(raw, level=9)
    encoded = base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii")
    signature = hmac.new(_CURSOR_SECRET, encoded.encode("ascii"), hashlib.sha256).hexdigest()
    cursor = f"{encoded}.{signature}"
    if len(cursor) > MAX_ANALYSIS_CURSOR_LENGTH or _decode_analysis_cursor(cursor) != payload:
        raise ValueError("analysis cursor cannot be represented canonically within the size limit")
    return cursor


def _decode_analysis_cursor(cursor: str) -> dict[str, Any] | None:
    if (not isinstance(cursor, str) or not cursor
            or len(cursor) > MAX_ANALYSIS_CURSOR_LENGTH):
        return None
    try:
        encoded, signature = cursor.split(".", 1)
        if not re.fullmatch(r"[A-Za-z0-9_-]+", encoded) or not re.fullmatch(r"[0-9a-f]{64}", signature):
            return None
        expected = hmac.new(_CURSOR_SECRET, encoded.encode("ascii"), hashlib.sha256).hexdigest()
        if not hmac.compare_digest(signature, expected):
            return None
        padding = "=" * (-len(encoded) % 4)
        packed = base64.urlsafe_b64decode((encoded + padding).encode("ascii"))
        if base64.urlsafe_b64encode(packed).rstrip(b"=").decode("ascii") != encoded:
            return None
        if not packed.startswith(ANALYSIS_CURSOR_COMPRESSION_PREFIX):
            return None
        compressed = packed[len(ANALYSIS_CURSOR_COMPRESSION_PREFIX):]
        decompressor = zlib.decompressobj()
        raw = decompressor.decompress(compressed, MAX_ANALYSIS_CURSOR_PAYLOAD_BYTES + 1)
        if (len(raw) > MAX_ANALYSIS_CURSOR_PAYLOAD_BYTES or decompressor.unconsumed_tail
                or not decompressor.eof or decompressor.unused_data
                or zlib.compress(raw, level=9) != compressed):
            return None
        payload = json.loads(raw.decode("ascii"))
    except (ValueError, TypeError, UnicodeError, json.JSONDecodeError, zlib.error):
        return None
    if not isinstance(payload, dict) or set(payload) != _CURSOR_FIELDS:
        return None
    if any(not isinstance(payload.get(field), str) for field in _CURSOR_BINDING_FIELDS
           if field not in {"scope", "encodings", "target_image"}):
        return None
    if (payload.get("target_image") is not None
            and not isinstance(payload.get("target_image"), str)):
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
        "target_image": context["target_image"],
        "target_generation": context["target_generation"],
        "event_seq": context["event_seq"],
        "state": context["state"],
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


def _object_shape_error(
        value: Any, required: set[str] | frozenset[str], optional: set[str] | frozenset[str],
        operation: str, subject: str,
        ) -> dict[str, Any] | None:
    if not isinstance(value, dict):
        return _error("INVALID_RESPONSE", f"{operation}: {subject} is not an object")
    missing = sorted(set(required) - set(value))
    unknown = sorted(set(value) - set(required) - set(optional))
    if missing or unknown:
        return _error(
            "INVALID_RESPONSE", f"{operation}: {subject} has an invalid producer shape",
            missing_fields=missing, unknown_fields=unknown,
        )
    return None


def _canonical_decimal_to_int(value: Any, maximum: int = MAX_X64_ADDRESS) -> int | None:
    if not isinstance(value, str) or CANONICAL_DECIMAL_RE.fullmatch(value) is None:
        return None
    parsed = int(value, 10)
    return parsed if parsed <= maximum else None


def _debug_context_payload_checked(
        data: Any, operation: str,
        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    required = frozenset({
        "state", "plugin_id", "target_active", "target_pid", "target_image",
        "target_generation", "event_seq", "thread_id", "last_event",
    })
    shape_error = _object_shape_error(data, required, {"current"}, operation, "debug context")
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    state = data["state"]
    plugin_id = data["plugin_id"]
    active = data["target_active"]
    if (not isinstance(state, str) or state not in DEBUGGER_STATES
            or not isinstance(plugin_id, str)
            or re.fullmatch(r"(?:0|[1-9][0-9]*):(?:0|[1-9][0-9]*)", plugin_id) is None
            or not isinstance(active, bool)):
        return None, _error("INVALID_RESPONSE", f"{operation}: debugger identity is malformed")
    plugin_pid_text, plugin_port_text = plugin_id.split(":", 1)
    plugin_pid = _canonical_decimal_to_int(plugin_pid_text, 0xFFFFFFFF)
    plugin_port = _canonical_decimal_to_int(plugin_port_text, 0xFFFF)
    generation = _canonical_decimal_to_int(data["target_generation"])
    event_seq = _canonical_decimal_to_int(data["event_seq"])
    if (plugin_pid is None or plugin_pid <= 0 or plugin_port is None or plugin_port <= 0
            or generation is None or event_seq is None):
        return None, _error("INVALID_RESPONSE", f"{operation}: debugger counters are malformed")

    last_event = data["last_event"]
    event_shape_error = _object_shape_error(
        last_event,
        {"name", "debug_event_code", "process_id", "thread_id"},
        set(), operation, "last_event",
    )
    if event_shape_error:
        return None, event_shape_error
    assert isinstance(last_event, dict)
    event_name = last_event["name"]
    event_code = _canonical_decimal_to_int(last_event["debug_event_code"], 0xFFFFFFFF)
    if (not isinstance(event_name, str) or not event_name
            or event_code is None
            or any(_canonical_decimal_to_int(last_event[field], 0xFFFFFFFF) is None
                   for field in ("process_id", "thread_id"))):
        return None, _error("INVALID_RESPONSE", f"{operation}: last_event is malformed")
    expected_event_name = WINDOWS_DEBUG_EVENT_NAMES.get(event_code)
    if ((event_code == 0 and event_name not in ZERO_CODE_DEBUG_EVENT_NAMES)
            or (expected_event_name is not None and event_name != expected_event_name)
            or (event_code > 9 and event_name != "debug_event")):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: last_event name and debug event code disagree",
            event_name=event_name, debug_event_code=last_event["debug_event_code"],
        )

    should_be_active = state in {"paused", "running"}
    if active is not should_be_active:
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: target_active contradicts debugger state"
        )
    current = data.get("current")
    if should_be_active:
        pid = _canonical_decimal_to_int(data["target_pid"], 0xFFFFFFFF)
        raw_thread_id = data["thread_id"]
        thread_id = (_canonical_decimal_to_int(raw_thread_id, 0xFFFFFFFF)
                     if raw_thread_id is not None else None)
        image = data["target_image"]
        if (pid is None or pid <= 0 or generation <= 0
                or (raw_thread_id is not None and (thread_id is None or thread_id <= 0))
                or (image is not None and (not isinstance(image, str) or not image))):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: active target identity is incomplete or malformed"
            )
    elif (data["target_pid"] is not None or data["target_image"] is not None
          or data["thread_id"] is not None or current is not None):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: stopped debugger retained active target fields"
        )

    if state == "paused" and current is not None:
        current_error = _object_shape_error(
            current, {"ip"}, {"module", "module_path"}, operation, "current location",
        )
        if current_error:
            return None, current_error
        assert isinstance(current, dict)
        if (_canonical_hex_to_int(current["ip"]) is None
                or any(field in current and (
                    not isinstance(current[field], str) or not current[field]
                ) for field in ("module", "module_path"))):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: current debugger location is malformed"
            )
    elif state != "paused" and current is not None:
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: current location is only valid while paused"
        )
    return data, None


def _require_debug_state_payload(result: dict, operation: str) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    return _debug_context_payload_checked(data, operation)


def _require_list_payload(result: dict, key: str,
                          operation: str) -> tuple[list[Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if key not in {"labels", "comments"}:
        return None, _error("INVALID_RESPONSE", f"{operation}: unsupported collection {key}")
    shape_error = _object_shape_error(
        data, {"count", key}, set(), operation, f"{key} envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    values = data[key]
    count = data["count"]
    if (not isinstance(values, list) or isinstance(count, bool)
            or not isinstance(count, int) or count < 0 or count != len(values)):
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: bridge returned no valid {key} collection",
            required_field=key,
        )
    for index, item in enumerate(values):
        item_error = _object_shape_error(
            item, {"module", "rva", "text", "manual"}, set(), operation,
            f"{key} entry {index}",
        )
        if item_error:
            return None, item_error
        assert isinstance(item, dict)
        if (not isinstance(item["module"], str) or not isinstance(item["text"], str)
                or not isinstance(item["manual"], bool)
                or _canonical_hex_to_int(item["rva"]) is None):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: {key} entry {index} is malformed"
            )
    return values, None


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


def _canonical_hex_to_int(value: Any) -> int | None:
    parsed = _addr_to_int(value)
    if parsed is None or not isinstance(value, str) or value != _hex(parsed):
        return None
    return parsed


def _module_list_checked(result: dict[str, Any], operation: str) -> tuple[
        list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(data, {"modules"}, set(), operation, "module envelope")
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    modules = data.get("modules") if isinstance(data, dict) else None
    if not isinstance(modules, list):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no module list")
    validated: list[dict[str, Any]] = []
    seen_bases: set[int] = set()
    for index, module in enumerate(modules):
        shape_error = _object_shape_error(
            module, {"base", "size", "name"}, set(), operation, f"module entry {index}",
        )
        if shape_error:
            return None, shape_error
        assert isinstance(module, dict)
        base = _canonical_hex_to_int(module.get("base"))
        size = _canonical_hex_to_int(module.get("size"))
        name = module.get("name")
        if (base is None or size is None or size <= 0
                or base > MAX_X64_ADDRESS - (size - 1)
                or not isinstance(name, str) or not name):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: module entry {index} is malformed"
            )
        if base in seen_bases:
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: module list contains duplicate bases",
                module_base=_hex(base),
            )
        seen_bases.add(base)
        validated.append(dict(module))
    return validated, None


def _module_info_data_checked(
        result: dict[str, Any], operation: str, *, requested_addr: str | None = None,
        selected: dict[str, Any] | None = None, require_base_equal: bool = False,
        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"base", "size", "name", "path"}, set(), operation, "module metadata",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    base = _canonical_hex_to_int(data.get("base"))
    size = _canonical_hex_to_int(data.get("size"))
    name = data.get("name")
    path = data.get("path")
    if (base is None or size is None or size <= 0
            or base > MAX_X64_ADDRESS - (size - 1)
            or not isinstance(name, str) or not name
            or not isinstance(path, str) or not path):
        return None, _error("INVALID_RESPONSE", f"{operation}: module metadata is malformed")

    requested_value = _canonical_hex_to_int(requested_addr) if requested_addr is not None else None
    if requested_addr is not None and (
            requested_value is None or not (base <= requested_value < base + size)
            or (require_base_equal and requested_value != base)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: module metadata is not bound to the requested address",
            requested_addr=requested_addr, returned_base=data.get("base"), returned_size=data.get("size"),
        )

    if selected is not None:
        selected_base = _canonical_hex_to_int(selected.get("base"))
        selected_size = _canonical_hex_to_int(selected.get("size"))
        selected_name = selected.get("name")
        selected_path = selected.get("path")
        if (selected_base is None or selected_size is None
                or not isinstance(selected_name, str) or not selected_name
                or base != selected_base or size != selected_size
                or name.casefold() != selected_name.casefold()
                or (selected_path is not None and path != selected_path)):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: module metadata contradicts the selected module identity",
                selected={
                    "base": selected.get("base"), "size": selected.get("size"),
                    "name": selected.get("name"), "path": selected.get("path"),
                },
                returned={"base": data.get("base"), "size": data.get("size"),
                          "name": name, "path": path},
            )
    return dict(data), None


def _module_bound_collection_checked(
        result: dict[str, Any], module: dict[str, Any], key: str, operation: str,
        ) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if key not in {"imports", "exports"}:
        return None, _error("INVALID_RESPONSE", f"{operation}: unknown module collection {key}")
    shape_error = _object_shape_error(
        data, {"module", "module_base", "count", key}, set(), operation,
        f"{key} envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    values = data.get(key) if isinstance(data, dict) else None
    base = _canonical_hex_to_int(module.get("base"))
    size = _canonical_hex_to_int(module.get("size"))
    module_name = module.get("name")
    returned_base = _canonical_hex_to_int(data.get("module_base")) if isinstance(data, dict) else None
    returned_name = data.get("module") if isinstance(data, dict) else None
    count = data.get("count") if isinstance(data, dict) else None
    if (base is None or size is None or not isinstance(module_name, str) or not module_name
            or returned_base != base or data.get("module_base") != module.get("base")
            or not isinstance(returned_name, str)
            or returned_name.casefold() != module_name.casefold()
            or isinstance(count, bool) or not isinstance(count, int) or count < 0
            or not isinstance(values, list) or count != len(values)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: response envelope is malformed or unbound",
            requested_module_base=module.get("base"),
        )

    validated: list[dict[str, Any]] = []
    for index, item in enumerate(values):
        if key == "imports":
            shape_error = _object_shape_error(
                item, {"iat_rva", "iat_va", "ordinal", "name", "undecorated_name"},
                set(), operation, f"imports entry {index}",
            )
            if shape_error:
                return None, shape_error
            assert isinstance(item, dict)
            iat_rva = _canonical_hex_to_int(item.get("iat_rva"))
            iat_va = _canonical_hex_to_int(item.get("iat_va"))
            ordinal = _canonical_hex_to_int(item.get("ordinal"))
            malformed = (
                iat_rva is None or iat_va is None or ordinal is None
                or not (base <= iat_va < base + size) or iat_va - base != iat_rva
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("undecorated_name"), str)
            )
        elif key == "exports":
            shape_error = _object_shape_error(
                item,
                {"ordinal", "rva", "va", "forwarded", "forward_name", "name",
                 "undecorated_name"},
                set(), operation, f"exports entry {index}",
            )
            if shape_error:
                return None, shape_error
            assert isinstance(item, dict)
            rva = _canonical_hex_to_int(item.get("rva"))
            va = _canonical_hex_to_int(item.get("va"))
            ordinal = _canonical_hex_to_int(item.get("ordinal"))
            malformed = (
                rva is None or va is None or ordinal is None
                or not (base <= va < base + size) or va - base != rva
                or not isinstance(item.get("forwarded"), bool)
                or not isinstance(item.get("forward_name"), str)
                or not isinstance(item.get("name"), str)
                or not isinstance(item.get("undecorated_name"), str)
            )
        if malformed:
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: {key} entry {index} is malformed or out of module scope"
            )
        validated.append(item)
    return validated, None


def _symbols_response_checked(
        result: dict[str, Any], module: dict[str, Any], operation: str,
        ) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"module_base", "symbols"}, set(), operation, "symbol envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    symbols = data.get("symbols") if isinstance(data, dict) else None
    base = _canonical_hex_to_int(module.get("base"))
    size = _canonical_hex_to_int(module.get("size"))
    returned_base = _canonical_hex_to_int(data.get("module_base")) if isinstance(data, dict) else None
    if (base is None or size is None or size <= 0
            or returned_base != base or data.get("module_base") != module.get("base")
            or not isinstance(symbols, list)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: symbol response is malformed or unbound",
            requested_module_base=module.get("base"),
        )
    validated: list[dict[str, Any]] = []
    for index, symbol in enumerate(symbols):
        shape_error = _object_shape_error(
            symbol, {"address", "type"}, {"undecorated", "decorated"},
            operation, f"symbol entry {index}",
        )
        if shape_error:
            return None, shape_error
        assert isinstance(symbol, dict)
        address = _canonical_hex_to_int(symbol.get("address")) if isinstance(symbol, dict) else None
        if (not isinstance(symbol, dict) or address is None
                or not (base <= address < base + size)
                or symbol.get("type") not in {"import", "export", "symbol"}
                or any(field in symbol and not isinstance(symbol.get(field), str)
                       for field in ("undecorated", "decorated"))):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: symbol entry {index} is malformed or out of module scope"
            )
        validated.append(symbol)
    return validated, None


def _registers_response_checked(
        result: dict[str, Any], operation: str, *, require_ip: bool = False,
        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    x64_fields = frozenset({
        "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
    })
    scalar_fields = x64_fields | {"eflags", "mxcsr"}
    required = set(scalar_fields) | {"segments", "debug_regs", "xmm", "flags"}
    shape_error = _object_shape_error(data, required, set(), operation, "x64 register dump")
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    malformed = [field for field in scalar_fields
                 if _canonical_hex_to_int(data.get(field)) is None]
    nested_shapes = {
        "segments": {"cs", "ds", "es", "fs", "gs", "ss"},
        "debug_regs": {"dr0", "dr1", "dr2", "dr3", "dr6", "dr7"},
    }
    for group, fields in nested_shapes.items():
        nested = data[group]
        nested_error = _object_shape_error(nested, fields, set(), operation, group)
        if nested_error:
            return None, nested_error
        assert isinstance(nested, dict)
        if any(_canonical_hex_to_int(nested[field]) is None for field in fields):
            malformed.append(group)
    xmm = data["xmm"]
    xmm_fields = {f"xmm{index}" for index in range(16)}
    xmm_error = _object_shape_error(xmm, xmm_fields, set(), operation, "xmm register group")
    if xmm_error:
        return None, xmm_error
    assert isinstance(xmm, dict)
    if any(not isinstance(xmm[field], str)
           or re.fullmatch(r"0x[0-9A-F]{32}", xmm[field]) is None for field in xmm_fields):
        malformed.append("xmm")
    flags = data["flags"]
    flag_fields = {"cf", "pf", "af", "zf", "sf", "tf", "if_", "df", "of"}
    flags_error = _object_shape_error(flags, flag_fields, set(), operation, "flags")
    if flags_error:
        return None, flags_error
    assert isinstance(flags, dict)
    if any(not isinstance(flags[field], bool) for field in flag_fields):
        malformed.append("flags")
    eflags = _canonical_hex_to_int(data["eflags"])
    flag_bits = {"cf": 1, "pf": 4, "af": 16, "zf": 64, "sf": 128,
                 "tf": 256, "if_": 512, "df": 1024, "of": 2048}
    if eflags is not None and any(flags[name] is not bool(eflags & bit)
                                   for name, bit in flag_bits.items()):
        malformed.append("flags/eflags")
    if require_ip and _canonical_hex_to_int(data["rip"]) is None:
        malformed.append("rip")
    if malformed:
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: register fields are missing or malformed",
            fields=list(dict.fromkeys(malformed)),
        )
    return data, None


def _current_registers_response_checked(
        result: dict[str, Any], context: dict[str, Any], operation: str,
        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    data, error = _registers_response_checked(result, operation, require_ip=True)
    if error:
        return None, error
    assert data is not None
    current = context.get("current") if isinstance(context, dict) else None
    if not isinstance(current, dict):
        return None, _error(
            "CURRENT_LOCATION_UNAVAILABLE",
            f"{operation}: paused context has no current location",
        )
    context_ip = _canonical_hex_to_int(current.get("ip"))
    register_ip = _canonical_hex_to_int(data.get("rip"))
    if context_ip is None:
        return None, _error(
            "CURRENT_LOCATION_UNAVAILABLE",
            f"{operation}: paused context has no valid current IP",
        )
    if register_ip != context_ip:
        return None, _error(
            "CONTEXT_CHANGED",
            f"{operation}: register RIP does not match the paused current location; retry",
            context_ip=_hex(context_ip), register_ip=data.get("rip"),
        )
    return data, None


def _memory_map_pages_checked(result: dict[str, Any], operation: str) -> tuple[
        list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(data, {"pages"}, set(), operation, "memory-map envelope")
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    pages = data.get("pages") if isinstance(data, dict) else None
    if not isinstance(pages, list):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no page list")
    for index, page in enumerate(pages):
        shape_error = _object_shape_error(
            page, {"base", "size", "state", "protect", "type", "info"}, set(),
            operation, f"memory-map page {index}",
        )
        if shape_error:
            return None, shape_error
        assert isinstance(page, dict)
        base = _canonical_hex_to_int(page.get("base"))
        size = _canonical_hex_to_int(page.get("size"))
        if (base is None or size is None or size <= 0
                or base > MAX_X64_ADDRESS - (size - 1)
                or _canonical_hex_to_int(page.get("state")) is None
                or _canonical_hex_to_int(page.get("protect")) is None
                or _canonical_hex_to_int(page.get("type")) is None
                or not isinstance(page.get("info"), str)):
            return None, _error("INVALID_RESPONSE", f"{operation}: page {index} is malformed")
    return pages, None


def _threads_response_checked(
        result: dict[str, Any], operation: str, *, context: dict[str, Any] | None = None,
        ) -> tuple[
        dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"threads", "current_thread"}, set(), operation, "thread envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    threads = data.get("threads") if isinstance(data, dict) else None
    current_index = _canonical_hex_to_int(data.get("current_thread"))
    if (not isinstance(threads, list) or current_index is None
            or (not threads and current_index != 0)
            or (threads and current_index >= len(threads))):
        return None, _error("INVALID_RESPONSE", f"{operation}: thread response is malformed")
    address_fields = (
        "number", "thread_id", "handle", "start_addr", "local_base", "cip",
        "suspend_count", "priority", "wait_reason",
    )
    for index, thread in enumerate(threads):
        shape_error = _object_shape_error(
            thread, set(address_fields) | {"name"}, set(), operation, f"thread entry {index}",
        )
        if shape_error:
            return None, shape_error
        assert isinstance(thread, dict)
        if (not isinstance(thread.get("name"), str)
                or any(_canonical_hex_to_int(thread.get(field)) is None
                       for field in address_fields)):
            return None, _error("INVALID_RESPONSE", f"{operation}: thread entry {index} is malformed")
    if context is not None and threads:
        context_thread_id = context.get("thread_id") if isinstance(context, dict) else None
        expected_thread_id = (_canonical_decimal_to_int(context_thread_id, 0xFFFFFFFF)
                              if context_thread_id is not None else None)
        if expected_thread_id is None:
            return None, _error(
                "CURRENT_THREAD_UNAVAILABLE",
                f"{operation}: paused context has no current thread ID",
            )
        selected_thread_id = _canonical_hex_to_int(threads[current_index]["thread_id"])
        if selected_thread_id != expected_thread_id:
            return None, _error(
                "CONTEXT_CHANGED",
                f"{operation}: selected thread does not match the paused current thread; retry",
                current_thread=data["current_thread"],
                context_thread_id=context_thread_id,
                selected_thread_id=threads[current_index]["thread_id"],
            )
    return data, None


def _breakpoints_response_checked(result: dict[str, Any], operation: str) -> tuple[
        list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    items = _raw_data(result)
    if not isinstance(items, list):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no breakpoint list")
    address_fields = ("address", "slot", "type_ex", "hw_size", "hit_count")
    bool_fields = ("enabled", "active", "singleshoot", "fast_resume", "silent")
    text_fields = (
        "name", "module", "break_condition", "log_text", "log_condition",
        "command_text", "command_condition",
    )
    required_fields = set(address_fields) | set(bool_fields) | set(text_fields) | {"type"}
    for index, item in enumerate(items):
        shape_error = _object_shape_error(
            item, required_fields, set(), operation, f"breakpoint entry {index}",
        )
        if shape_error:
            return None, shape_error
        assert isinstance(item, dict)
        if (any(_canonical_hex_to_int(item.get(field)) is None for field in address_fields)
                or any(not isinstance(item.get(field), bool) for field in bool_fields)
                or any(not isinstance(item.get(field), str) for field in text_fields)
                or item.get("type") not in {
                    "normal", "hardware", "memory", "dll", "exception", "unknown",
                }):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: breakpoint entry {index} is malformed"
            )
    return items, None


def _addresses_equal(left: Any, right: Any) -> bool:
    left_value = _addr_to_int(left)
    right_value = _addr_to_int(right)
    return left_value is not None and left_value == right_value


MAX_MEMORY_CHUNK = 64 * 1024
MAX_FAILED_SOURCES = 128
MAX_SCAN_PATTERN_BYTES = 256
MAX_SCAN_QUERY_CHARS = 256
MAX_SCAN_MAP_ENTRIES = 4096
MAX_SCAN_PLAN_RANGES = 4096
MAX_SCAN_READS_PER_CALL = 64
MAX_SCAN_BYTES_PER_CALL = 4 * 1024 * 1024
MAX_SCAN_SCOPE_BYTES = 1024 * 1024 * 1024
MAX_SCAN_PENDING_BYTE_MATCHES = 256
MAX_SCAN_STRING_READ_WINDOW = 3072
MAX_SCAN_PENDING_STRING_RECORDS = 16
MAX_SCAN_READY_STRING_RECORDS = 8
MAX_SCAN_OPEN_OVERLAP_GROUPS = 2
SDK_MEMORY_WIDTHS = frozenset({0, 1, 2, 4, 8, 16, 32, 64})
SDK_VALUE_SIZES = frozenset({1, 2, 4, 8, 16, 32, 64})
AMBIGUOUS_STRING_LIMITATION = (
    "Overlapping bytes have multiple valid string decodings; no semantic preference was applied."
)
MEM_COMMIT = 0x1000
PAGE_NOACCESS = 0x01
PAGE_GUARD = 0x100
READABLE_PAGE_PROTECTIONS = frozenset({0x02, 0x04, 0x08, 0x20, 0x40, 0x80})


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
    raw, error = _read_memory_bytes_checked(bridge, addr, size, "read memory bytes")
    return None if error else raw


def _read_memory_bytes_checked(bridge: BridgeCall, addr: str | int, size: int,
                               operation: str) -> tuple[bytes | None, dict[str, Any] | None]:
    if size <= 0 or size > MAX_MEMORY_CHUNK:
        return None, _error("INVALID_PARAM", f"{operation}: size must be between 1 and {MAX_MEMORY_CHUNK}")
    addr_value = _addr_to_int(addr)
    if addr_value is None:
        return None, _error("INVALID_ADDRESS", f"{operation}: requested address is malformed")
    addr_text = _hex(addr_value)
    result = read_memory(bridge, addr_text, size=size)
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"addr", "size", "data"}, set(), operation, "memory-read envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    returned_addr = _canonical_hex_to_int(data.get("addr")) if isinstance(data, dict) else None
    returned_size = _canonical_hex_to_int(data.get("size")) if isinstance(data, dict) else None
    if (returned_addr != addr_value or returned_size != size
            or data.get("addr") != addr_text or data.get("size") != _hex(size)):
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: memory response address/size does not match the request",
            requested_addr=addr_text,
            requested_size=_hex(size),
            returned_addr=data.get("addr") if isinstance(data, dict) else None,
            returned_size=data.get("size") if isinstance(data, dict) else None,
        )
    raw_text = data.get("data") if isinstance(data, dict) else None
    raw = _hex_to_bytes(raw_text) if isinstance(raw_text, str) else None
    if raw is None or len(raw) != size:
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: bridge returned {len(raw) if raw is not None else 0} of {size} requested byte(s)",
        )
    return raw, None


def _is_readable_page(page: dict) -> bool:
    state = _addr_to_int(page.get("state"))
    protect = _addr_to_int(page.get("protect"))
    return bool(
        state == MEM_COMMIT
        and protect is not None
        and not (protect & PAGE_GUARD)
        and (protect & 0xFF) in READABLE_PAGE_PROTECTIONS
    )


def _readable_ranges_checked(
        bridge: BridgeCall,
        requested: list[tuple[int, int, str]] | None = None,
        ) -> tuple[list[tuple[int, int, str]], dict[str, Any], dict[str, Any] | None]:
    mm = get_memory_map(bridge)
    pages, pages_error = _memory_map_pages_checked(mm, "enumerate readable memory ranges")
    if pages_error:
        return [], {}, pages_error
    assert pages is not None
    if len(pages) > MAX_SCAN_MAP_ENTRIES:
        return [], {}, _error(
            "RESOURCE_LIMIT",
            f"memory map exceeds the {MAX_SCAN_MAP_ENTRIES}-entry scan-plan limit",
            entries=len(pages),
        )
    ranges: list[tuple[int, int, str]] = []
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            return [], {}, _error("INVALID_RESPONSE", "memory map contains a non-object page", page_index=index)
        base = _canonical_hex_to_int(page.get("base"))
        size = _canonical_hex_to_int(page.get("size"))
        assert base is not None and size is not None
        if not _is_readable_page(page):
            continue
        ranges.append((base, size, str(page.get("info") or "")))
    ranges.sort(key=lambda item: (item[0], item[1], item[2]))

    readable: list[tuple[int, int, str]] = []
    for base, size, label in ranges:
        end = base + size
        if readable:
            previous_base, previous_size, previous_label = readable[-1]
            previous_end = previous_base + previous_size
            if base <= previous_end:
                merged_label = previous_label if previous_label == label else ""
                readable[-1] = (previous_base, max(previous_end, end) - previous_base, merged_label)
                continue
        readable.append((base, size, label))

    if requested is None:
        plan = readable
        requested_bytes = sum(size for _, size, _ in readable)
        excluded_bytes = 0
    else:
        if len(requested) > MAX_SCAN_PLAN_RANGES:
            return [], {}, _error("RESOURCE_LIMIT", "requested scan range count exceeds the plan limit")
        requested_bytes = 0
        intersections: list[tuple[int, int, str]] = []
        for request_base, request_size, request_label in requested:
            if request_size <= 0 or request_base > MAX_X64_ADDRESS - (request_size - 1):
                return [], {}, _error("INVALID_PARAM", "requested scan range is invalid")
            if request_size > MAX_SCAN_SCOPE_BYTES:
                return [], {}, _error(
                    "RESOURCE_LIMIT",
                    "requested scan range exceeds the 1 GiB scope limit",
                    requested_bytes=str(request_size),
                )
            requested_bytes += request_size
            if requested_bytes > MAX_SCAN_SCOPE_BYTES:
                return [], {}, _error(
                    "RESOURCE_LIMIT",
                    "requested scan scope exceeds the 1 GiB limit",
                    requested_bytes=str(requested_bytes),
                )
            request_end = request_base + request_size
            for readable_base, readable_size, readable_label in readable:
                readable_end = readable_base + readable_size
                start = max(request_base, readable_base)
                end = min(request_end, readable_end)
                if start < end:
                    label = request_label or readable_label
                    intersections.append((start, end - start, label))
        intersections.sort(key=lambda item: (item[0], item[1]))
        plan = []
        for base, size, label in intersections:
            end = base + size
            if plan and base <= plan[-1][0] + plan[-1][1]:
                previous_base, previous_size, previous_label = plan[-1]
                plan[-1] = (
                    previous_base,
                    max(previous_base + previous_size, end) - previous_base,
                    previous_label if previous_label == label else "",
                )
            else:
                plan.append((base, size, label))
        excluded_bytes = requested_bytes - sum(size for _, size, _ in plan)

    if requested_bytes > MAX_SCAN_SCOPE_BYTES:
        return [], {}, _error(
            "RESOURCE_LIMIT",
            "readable scan scope exceeds the 1 GiB limit",
            requested_bytes=str(requested_bytes),
        )

    if len(plan) > MAX_SCAN_PLAN_RANGES:
        return [], {}, _error(
            "RESOURCE_LIMIT",
            f"normalized scan plan exceeds {MAX_SCAN_PLAN_RANGES} ranges",
            ranges=len(plan),
        )
    metadata = {
        "map_entries": len(pages),
        "ranges": len(plan),
        "requested_bytes": str(requested_bytes),
        "readable_bytes": str(sum(size for _, size, _ in plan)),
        "excluded_bytes": str(excluded_bytes),
    }
    return plan, metadata, None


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


def _scan_coverage(ranges: list[tuple[int, int, str]], plan_metadata: dict[str, Any]) -> dict[str, Any]:
    total_bytes = sum(size for _, size, _ in ranges)
    return {
        **plan_metadata,
        "ranges_planned": len(ranges),
        "ranges_completed": 0,
        "chunks_planned": sum((size + MAX_MEMORY_CHUNK - 1) // MAX_MEMORY_CHUNK for _, size, _ in ranges),
        "chunks_read": 0,
        "bytes_planned": str(total_bytes),
        "bytes_read": "0",
        "failed_chunks": 0,
        "failed_intervals": [],
        "budget": {"max_reads": MAX_SCAN_READS_PER_CALL, "max_bytes": str(MAX_SCAN_BYTES_PER_CALL)},
        "complete": False,
    }


def _scan_failure(source: str, address: int, size: int,
                  error_result: dict[str, Any]) -> tuple[str, dict[str, str]]:
    error = error_result.get("error") if isinstance(error_result.get("error"), dict) else {}
    code = str(error.get("code") or "UNKNOWN_ERROR")
    message = str(error.get("message") or "memory read failed")
    return f"{source}:{_hex(address)}:{code}", {
        "source": source,
        "address": _hex(address),
        "size": _hex(size),
        "code": code,
        "message": message,
    }


def _plan_position(ranges: list[tuple[int, int, str]], address: int) -> tuple[int, int] | None:
    for index, (base, size, _) in enumerate(ranges):
        if base <= address < base + size:
            return index, address
        if address < base:
            return index, base
    return None


def _empty_resume_coverage() -> dict[str, str]:
    return {"ranges_completed": "0", "chunks_completed": "0", "bytes_scanned": "0"}


def _resume_coverage(value: Any) -> dict[str, str] | None:
    if not isinstance(value, dict) or set(value) != {"ranges_completed", "chunks_completed", "bytes_scanned"}:
        return None
    if any(not isinstance(item, str) or not item.isdigit() for item in value.values()):
        return None
    return dict(value)


def _byte_stream_resume(plan_index: int, next_address: int, needle: bytes,
                        coverage: dict[str, str], carry_address: int, carry: bytes,
                        pending: list[int] | None = None) -> dict[str, Any]:
    return {
        "strategy": "stream_v2",
        "plan_index": str(plan_index),
        "next_address": _hex(next_address),
        "pending": [_hex(address) for address in (pending or [])],
        "coverage": dict(coverage),
        "stream": {
            "kind": "bytes",
            "candidate_address": _hex(carry_address),
            "carry_address": _hex(carry_address),
            "carry_hex": _bytes_to_hex(carry),
            "overlap": str(max(0, len(needle) - 1)),
        },
    }


def _validate_byte_resume(resume: Any, ranges: list[tuple[int, int, str]], needle: bytes) -> tuple[
        tuple[int, int, int, bytes, list[int], dict[str, str]] | None, dict[str, Any] | None]:
    expected_keys = {"strategy", "plan_index", "next_address", "pending", "coverage", "stream"}
    if not isinstance(resume, dict) or set(resume) != expected_keys or resume.get("strategy") != "stream_v2":
        return None, _error("INVALID_CURSOR", "Byte cursor resume envelope is malformed")
    plan_index_text = resume.get("plan_index")
    try:
        plan_index = int(plan_index_text, 10)
    except (TypeError, ValueError):
        return None, _error("INVALID_CURSOR", "Byte cursor plan index is malformed")
    next_address = _addr_to_int(resume.get("next_address"))
    coverage = _resume_coverage(resume.get("coverage"))
    stream = resume.get("stream")
    total_bytes = sum(size for _, size, _ in ranges)
    if (not isinstance(plan_index_text, str) or str(plan_index) != plan_index_text
            or plan_index < 0 or plan_index > len(ranges) or next_address is None or coverage is None
            or not isinstance(stream, dict)
            or set(stream) != {"kind", "candidate_address", "carry_address", "carry_hex", "overlap"}
            or stream.get("kind") != "bytes" or stream.get("overlap") != str(max(0, len(needle) - 1))):
        return None, _error("INVALID_CURSOR", "Byte cursor resume state is malformed")
    if (int(coverage["ranges_completed"]) > len(ranges)
            or int(coverage["bytes_scanned"]) > total_bytes
            or int(coverage["chunks_completed"]) > int(coverage["bytes_scanned"])):
        return None, _error("INVALID_CURSOR", "Byte cursor cumulative coverage is invalid")
    if plan_index == len(ranges):
        expected_address = ranges[-1][0] + ranges[-1][1]
        if next_address != expected_address:
            return None, _error("INVALID_CURSOR", "Terminal byte cursor address is invalid")
        expected_bytes = total_bytes
    else:
        base, size, _ = ranges[plan_index]
        if not (base <= next_address < base + size):
            return None, _error("INVALID_CURSOR", "Byte cursor address is outside its plan range")
        expected_bytes = sum(item_size for _, item_size, _ in ranges[:plan_index]) + (next_address - base)
    if (int(coverage["ranges_completed"]) != plan_index
            or int(coverage["bytes_scanned"]) != expected_bytes):
        return None, _error("INVALID_CURSOR", "Byte cursor coverage does not match its plan position")
    candidate = _addr_to_int(stream.get("candidate_address"))
    carry_address = _addr_to_int(stream.get("carry_address"))
    carry = _hex_to_bytes(stream.get("carry_hex")) if stream.get("carry_hex") else b""
    if (candidate is None or carry_address is None or carry is None or len(carry) > max(0, len(needle) - 1)
            or carry_address + len(carry) != next_address or candidate != carry_address):
        return None, _error("INVALID_CURSOR", "Byte cursor carry invariant is invalid")
    if plan_index == len(ranges) and carry:
        return None, _error("INVALID_CURSOR", "Terminal byte cursor has carry bytes")
    pending_raw = resume.get("pending")
    if (not isinstance(pending_raw, list) or len(pending_raw) > MAX_SCAN_PENDING_BYTE_MATCHES
            or any(not isinstance(item, str) for item in pending_raw)):
        return None, _error("INVALID_CURSOR", "Byte cursor pending matches are malformed")
    pending = [_addr_to_int(item) for item in pending_raw]
    if (any(address is None for address in pending)
            or pending != sorted(set(address for address in pending if address is not None))):
        return None, _error("INVALID_CURSOR", "Byte cursor pending matches are not unique and ordered")
    parsed_pending = [int(address) for address in pending if address is not None]
    for address in parsed_pending:
        if address + len(needle) > next_address or not any(
                base <= address and address + len(needle) <= base + size for base, size, _ in ranges):
            return None, _error("INVALID_CURSOR", "Byte cursor pending match is outside processed coverage")
    return (plan_index, next_address, candidate, carry, parsed_pending, coverage), None


def _byte_match_record(ranges: list[tuple[int, int, str]], address: int) -> dict[str, Any]:
    label = next((label for base, size, label in ranges if base <= address < base + size), "")
    return {"addr": _hex(address), "module": label}


def _scan_bytes_ranges(bridge: BridgeCall, ranges: list[tuple[int, int, str]], needle: bytes,
                       limit: int, plan_metadata: dict[str, Any], resume: dict[str, Any] | None = None) -> tuple[
                           list[dict[str, Any]], list[str], list[dict[str, str]],
                           dict[str, Any], dict[str, Any]
                       ] | dict[str, Any]:
    if not needle or len(needle) > MAX_SCAN_PATTERN_BYTES:
        return _error("RESOURCE_LIMIT", f"byte search pattern must be 1-{MAX_SCAN_PATTERN_BYTES} bytes")
    if limit <= 0:
        return _error("INVALID_PARAM", "byte scan result limit must be positive")
    if not ranges:
        return _error("NO_READABLE_RANGES", "Scan scope contains no readable ranges")
    if resume:
        restored, resume_error = _validate_byte_resume(resume, ranges, needle)
        if resume_error:
            return resume_error
        assert restored is not None
        start_index, cursor, candidate_floor, carry, pending, cumulative = restored
        carry_address = cursor - len(carry)
    else:
        start_index = 0
        cursor = ranges[0][0]
        candidate_floor = cursor
        carry = b""
        carry_address = cursor
        pending = []
        cumulative = _empty_resume_coverage()

    matches = [_byte_match_record(ranges, address) for address in pending]
    seen: set[int] = set(pending)
    failed_sources: list[str] = []
    failure_details: list[dict[str, str]] = []
    coverage = _scan_coverage(ranges, plan_metadata)
    reads = 0
    bytes_read = 0
    ranges_completed = 0
    outcome: dict[str, Any] = {"reason": "complete", "resume": None}

    def progress(completed: int) -> dict[str, str]:
        return {
            "ranges_completed": str(int(cumulative["ranges_completed"]) + completed),
            "chunks_completed": str(int(cumulative["chunks_completed"]) + reads),
            "bytes_scanned": str(int(cumulative["bytes_scanned"]) + bytes_read),
        }

    def result_resume(index: int, address: int, completed: int,
                      resume_carry_address: int, resume_carry: bytes) -> dict[str, Any]:
        return _byte_stream_resume(
            index, address, needle, progress(completed), resume_carry_address, resume_carry,
        )

    if len(matches) >= limit:
        outcome = {
            "reason": "result_limit",
            "resume": result_resume(start_index, cursor, 0, carry_address, carry),
        }

    for index in range(start_index, len(ranges)):
        if outcome["reason"] != "complete":
            break
        base, size, label = ranges[index]
        end = base + size
        if index != start_index:
            cursor = base
            candidate_floor = base
            carry = b""
            carry_address = base
        while cursor < end:
            remaining_budget = MAX_SCAN_BYTES_PER_CALL - bytes_read
            if reads >= MAX_SCAN_READS_PER_CALL or remaining_budget <= 0:
                outcome = {
                    "reason": "budget",
                    "resume": result_resume(index, cursor, ranges_completed, carry_address, carry),
                }
                break
            result_capacity = MAX_SCAN_PENDING_BYTE_MATCHES - len(matches)
            if result_capacity <= 0:
                outcome = {
                    "reason": "result_limit",
                    "resume": result_resume(index, cursor, ranges_completed, carry_address, carry),
                }
                break
            bytes_for_candidates = result_capacity + max(0, len(needle) - 1 - len(carry))
            chunk_size = min(MAX_MEMORY_CHUNK, end - cursor, remaining_budget, bytes_for_candidates)
            chunk, chunk_error = _read_memory_bytes_checked(
                bridge, cursor, chunk_size, f"search bytes at {_hex(cursor)}"
            )
            reads += 1
            if chunk_error:
                source, detail = _scan_failure("read_memory", cursor, chunk_size, chunk_error)
                failed_sources.append(source)
                failure_details.append(detail)
                coverage["failed_chunks"] = 1
                coverage["failed_intervals"] = failure_details
                outcome = {"reason": "read_failure", "resume": None}
                break
            assert chunk is not None
            bytes_read += len(chunk)
            scan = carry + chunk
            scan_base = carry_address
            position = scan.find(needle)
            while position >= 0:
                address = scan_base + position
                if candidate_floor <= address < end and address not in seen:
                    seen.add(address)
                    matches.append({"addr": _hex(address), "module": label})
                position = scan.find(needle, position + 1)
            cursor += chunk_size
            overlap = min(max(0, len(needle) - 1), len(scan))
            carry = scan[-overlap:] if overlap else b""
            carry_address = cursor - len(carry)
            candidate_floor = carry_address
            if len(matches) >= limit:
                if cursor == end:
                    next_index = index + 1
                    next_address = ranges[next_index][0] if next_index < len(ranges) else end
                    next_carry_address = next_address
                    next_carry = b""
                    completed = ranges_completed + 1
                else:
                    next_index = index
                    next_address = cursor
                    next_carry_address = carry_address
                    next_carry = carry
                    completed = ranges_completed
                outcome = {
                    "reason": "result_limit",
                    "resume": result_resume(
                        next_index, next_address, completed, next_carry_address, next_carry,
                    ),
                }
                break
        if outcome["reason"] != "complete":
            break
        ranges_completed += 1
        carry = b""
    coverage.update({
        "ranges_completed": min(len(ranges), int(cumulative["ranges_completed"]) + ranges_completed),
        "chunks_read": reads,
        "bytes_read": str(bytes_read),
        "complete": outcome["reason"] == "complete" and not failed_sources,
    })
    if failed_sources and not matches:
        failure_code = failure_details[0].get("code", "READ_FAILED") if failure_details else "READ_FAILED"
        return _error(
            failure_code, "Required byte scan coverage failed before any result was collected",
            failed_sources=failed_sources, failed_intervals=failure_details, retry_required=True,
        )
    return matches, failed_sources, failure_details, coverage, outcome


class _StreamingStringExtractor:
    PREVIEW_LIMIT = 256

    def __init__(self, min_length: int, emit: Callable[[dict[str, Any]], None],
                 normalized_query: str = "", state: dict[str, Any] | None = None):
        self.min_length = min_length
        self.emit = emit
        self.query = normalized_query
        self.ascii_run: dict[str, Any] | None = None
        self.previous: tuple[int, int] | None = None
        self.utf16_lanes: list[dict[str, Any]] = [
            {"run": None, "pending_high": None},
            {"run": None, "pending_high": None},
        ]
        self.ready: list[dict[str, Any]] = []
        self.open_groups: list[dict[str, int]] = []
        self.next_order = 0
        self.frontier = 0
        self.stop_requested = False
        if state is not None:
            self._restore(state)

    def _new_run(self, start: int) -> dict[str, Any]:
        return {"start": start, "length": 0, "byte_length": 0, "preview": [],
                "normalized_tail": "", "matched": not self.query}

    def _append(self, run: dict[str, Any], char: str, byte_length: int) -> None:
        run["length"] += 1
        run["byte_length"] += byte_length
        if len(run["preview"]) < self.PREVIEW_LIMIT:
            run["preview"].append(char)
        if self.query and not run["matched"]:
            combined = run["normalized_tail"] + _normalize_search_text(char)
            if self.query in combined:
                run["matched"] = True
            keep = max(0, len(self.query) - 1)
            run["normalized_tail"] = combined[-keep:] if keep else ""

    @staticmethod
    def _spans_overlap(left_start: int, left_end: int,
                       right_start: int, right_end: int) -> bool:
        return max(left_start, right_start) < min(left_end, right_end)

    def _active_valid_spans(self, exclude_stream: str | None = None) -> list[tuple[str, int, int]]:
        spans: list[tuple[str, int, int]] = []
        if (self.ascii_run is not None and self.ascii_run["length"] >= self.min_length
                and exclude_stream != "ascii"):
            start = self.ascii_run["start"]
            spans.append(("ascii", start, start + self.ascii_run["byte_length"]))
        for alignment, lane in enumerate(self.utf16_lanes):
            stream = f"utf16:{alignment}"
            if stream == exclude_stream:
                continue
            run = lane["run"]
            if run is not None and run["length"] >= self.min_length:
                spans.append((stream, run["start"], run["start"] + run["byte_length"]))
        return spans

    def _active_pending_spans(self) -> list[tuple[str, int, int]]:
        spans: list[tuple[str, int, int]] = []
        if self.ascii_run is not None and self.ascii_run["length"] < self.min_length:
            start = self.ascii_run["start"]
            spans.append(("ascii", start, start + self.ascii_run["byte_length"]))
        for alignment, lane in enumerate(self.utf16_lanes):
            stream = f"utf16:{alignment}"
            run = lane["run"]
            pending_high = lane["pending_high"]
            if run is not None and run["length"] < self.min_length:
                end = run["start"] + run["byte_length"]
                if pending_high is not None:
                    end = max(end, pending_high[0] + 2)
                spans.append((stream, run["start"], end))
            elif run is None and pending_high is not None:
                spans.append((stream, pending_high[0], pending_high[0] + 2))
            elif pending_high is not None:
                spans.append((stream, pending_high[0], pending_high[0] + 2))
        return spans

    def _active_spans(self) -> list[tuple[str, int, int]]:
        return [*self._active_valid_spans(), *self._active_pending_spans()]

    @staticmethod
    def _group_id(start: int) -> str:
        return f"string-overlap:{_hex(start)}"

    @staticmethod
    def _record_stream(item: dict[str, Any]) -> str:
        return "ascii" if item.get("encoding") == "ascii" else f"utf16:{item.get('alignment')}"

    def _mark_ambiguous(self, item: dict[str, Any], group_start: int) -> None:
        item["ambiguous"] = True
        item["overlap_group"] = self._group_id(group_start)
        item["limitation"] = AMBIGUOUS_STRING_LIMITATION

    def _annotate_overlap(self, item: dict[str, Any], stream: str) -> None:
        start = item["_span_start"]
        end = item["_span_end"]
        starts = [start]
        ends = [end]
        overlaps = False
        overlapping_active: list[tuple[int, int]] = []

        for _, active_start, active_end in self._active_valid_spans(stream):
            if self._spans_overlap(start, end, active_start, active_end):
                overlaps = True
                starts.append(active_start)
                ends.append(active_end)
                overlapping_active.append((active_start, active_end))
        for ready in self.ready:
            if (self._record_stream(ready) != stream
                    and self._spans_overlap(start, end, ready["_span_start"], ready["_span_end"])):
                overlaps = True
                starts.append(ready["_span_start"])
                ends.append(ready["_span_end"])
                if isinstance(ready.get("overlap_group"), str):
                    group_start = _addr_to_int(ready["overlap_group"].split(":", 1)[-1])
                    if group_start is not None:
                        starts.append(group_start)
        matching_groups = []
        for group in self.open_groups:
            if (self._spans_overlap(start, end, group["start"], group["end"])
                    or any(self._spans_overlap(active_start, active_end,
                                               group["start"], group["end"])
                           for active_start, active_end in overlapping_active)):
                matching_groups.append(group)
        if matching_groups:
            overlaps = True
            starts.extend(group["start"] for group in matching_groups)
            ends.extend(group["end"] for group in matching_groups)
        if not overlaps:
            return

        group_start = min(starts)
        group_end = max(ends)
        while True:
            connected = [
                group for group in self.open_groups
                if group not in matching_groups
                and self._spans_overlap(group_start, group_end, group["start"], group["end"])
            ]
            if not connected:
                break
            matching_groups.extend(connected)
            group_start = min(group_start, *(group["start"] for group in connected))
            group_end = max(group_end, *(group["end"] for group in connected))

        self._mark_ambiguous(item, group_start)
        matching_group_ids = {self._group_id(group["start"]) for group in matching_groups}
        for ready in self.ready:
            if (ready.get("overlap_group") in matching_group_ids
                    or self._spans_overlap(group_start, group_end,
                                           ready["_span_start"], ready["_span_end"])):
                self._mark_ambiguous(ready, group_start)
        self.open_groups = [group for group in self.open_groups if group not in matching_groups]
        self.open_groups.append({"start": group_start, "end": group_end})
        self.open_groups.sort(key=lambda group: (group["start"], group["end"]))

    def _prune_open_groups(self) -> None:
        active = self._active_spans()
        ready_group_ids = {item.get("overlap_group") for item in self.ready}
        retained = []
        for group in self.open_groups:
            group_id = self._group_id(group["start"])
            if group_id in ready_group_ids or any(
                    self._spans_overlap(group["start"], group["end"], start, end)
                    for _, start, end in active):
                retained.append(group)
        self.open_groups = retained

    def _queue(self, run: dict[str, Any] | None, encoding: str, terminated: bool,
               boundary_end: int, alignment: int | None = None) -> None:
        if not run or run["length"] < self.min_length:
            return
        byte_length = run["byte_length"] if encoding == "utf-16-le" else run["length"]
        item = {
            "addr": _hex(run["start"]), "text": "".join(run["preview"]),
            "length": run["length"], "encoding": encoding,
            "byte_length": byte_length,
            "text_truncated": run["length"] > len(run["preview"]), "terminated": terminated,
            "alignment": str(alignment) if alignment is not None else "byte",
            "ambiguous": False, "overlap_group": None, "limitation": None,
            "_span_start": run["start"], "_span_end": run["start"] + byte_length,
            "_matched": run["matched"],
        }
        stream = "ascii" if alignment is None else f"utf16:{alignment}"
        self._annotate_overlap(item, stream)
        exact_key = (item["_span_start"], item["_span_end"], item["text"], item["encoding"])
        if any((ready["_span_start"], ready["_span_end"], ready["text"], ready["encoding"])
               == exact_key for ready in self.ready):
            return
        item["finalization_order"] = str(self.next_order)
        self.next_order += 1
        self.ready.append(item)

    def _refresh_ready(self) -> None:
        for item in self.ready:
            self._annotate_overlap(item, self._record_stream(item))

    def _ready_blocked(self, item: dict[str, Any]) -> bool:
        stream = self._record_stream(item)
        return any(
            pending_stream != stream
            and self._spans_overlap(
                start, end, item["_span_start"], item["_span_end"],
            )
            for pending_stream, start, end in self._active_pending_spans()
        )

    def drain_ready(self) -> None:
        self._refresh_ready()
        while self.ready and not self.stop_requested:
            if self._ready_blocked(self.ready[0]):
                break
            item = self.ready.pop(0)
            if item["_matched"]:
                self.emit({key: value for key, value in item.items() if not key.startswith("_")})
        self._prune_open_groups()

    def _consume_unit(self, alignment: int, address: int, low: int, high: int) -> None:
        lane = self.utf16_lanes[alignment]
        unit = low | (high << 8)
        if lane["pending_high"] is not None:
            high_address, high_unit = lane["pending_high"]
            if 0xDC00 <= unit <= 0xDFFF:
                codepoint = 0x10000 + ((high_unit - 0xD800) << 10) + (unit - 0xDC00)
                char = chr(codepoint)
                if lane["run"] is None:
                    lane["run"] = self._new_run(high_address)
                self._append(lane["run"], char, 4)
                lane["pending_high"] = None
                return
            self._queue(lane["run"], "utf-16-le", False, address, alignment)
            lane["run"] = None
            lane["pending_high"] = None
        if 0xD800 <= unit <= 0xDBFF:
            lane["pending_high"] = (address, unit)
            return
        if 0xDC00 <= unit <= 0xDFFF or unit == 0:
            self._queue(lane["run"], "utf-16-le", unit == 0, address + 2, alignment)
            lane["run"] = None
            return
        char = chr(unit)
        category = unicodedata.category(char)
        if not char.isprintable() or category.startswith("C"):
            self._queue(lane["run"], "utf-16-le", False, address, alignment)
            lane["run"] = None
            return
        if lane["run"] is None:
            lane["run"] = self._new_run(address)
        self._append(lane["run"], char, 2)

    def feed(self, base: int, raw: bytes) -> int:
        consumed = 0
        for offset, byte in enumerate(raw):
            address = base + offset
            consumed = offset + 1
            if 0x20 <= byte < 0x7F or byte in (0x09, 0x0A, 0x0D):
                if self.ascii_run is None:
                    self.ascii_run = self._new_run(address)
                self._append(self.ascii_run, chr(byte), 1)
            else:
                self._queue(self.ascii_run, "ascii", byte == 0, address + 1)
                self.ascii_run = None

            if self.previous is not None and self.previous[0] + 1 == address:
                previous_address, low = self.previous
                self._consume_unit(previous_address % 2, previous_address, low, byte)
            self.previous = (address, byte)
            self.frontier = address + 1
            self.drain_ready()
            if self.stop_requested:
                break
        return consumed

    @staticmethod
    def _serialize_run(run: dict[str, Any] | None) -> dict[str, Any] | None:
        if run is None:
            return None
        return {**run, "start": _hex(run["start"]), "preview": "".join(run["preview"])}

    def serialize(self) -> dict[str, Any]:
        return {
            "kind": "strings_incremental_v2",
            "frontier": _hex(self.frontier),
            "next_order": str(self.next_order),
            "ascii": self._serialize_run(self.ascii_run),
            "previous": ([_hex(self.previous[0]), str(self.previous[1])]
                         if self.previous else None),
            "utf16": [
                {
                    "alignment": str(alignment),
                    "run": self._serialize_run(lane["run"]),
                    "pending_high": ([_hex(lane["pending_high"][0]),
                                      str(lane["pending_high"][1])]
                                     if lane["pending_high"] else None),
                }
                for alignment, lane in enumerate(self.utf16_lanes)
            ],
            "ready": [
                {**item,
                 "_span_start": _hex(item["_span_start"]),
                 "_span_end": _hex(item["_span_end"])}
                for item in self.ready
            ],
            "groups": [{"start": _hex(group["start"]), "end": _hex(group["end"])}
                       for group in self.open_groups],
        }

    def _restore_run(self, value: Any) -> dict[str, Any] | None:
        if value is None:
            return None
        required = {"start", "length", "byte_length", "preview", "normalized_tail", "matched"}
        if not isinstance(value, dict) or set(value) != required:
            raise ValueError("run shape")
        start = _addr_to_int(value["start"])
        numeric = [value[key] for key in ("length", "byte_length")]
        if (start is None or any(isinstance(item, bool) or not isinstance(item, int) or item < 0 for item in numeric)
                or value["length"] <= 0 or value["byte_length"] <= 0
                or not isinstance(value["preview"], str) or len(value["preview"]) > self.PREVIEW_LIMIT
                or len(value["preview"]) > value["length"]
                or not isinstance(value["normalized_tail"], str)
                or len(value["normalized_tail"]) > max(0, len(self.query) - 1)
                or not isinstance(value["matched"], bool)
                or (not self.query and value["matched"] is not True)):
            raise ValueError("run invariant")
        return {**value, "start": start, "preview": list(value["preview"])}

    def _restore(self, state: dict[str, Any]) -> None:
        expected = {
            "kind", "frontier", "next_order", "ascii", "previous", "utf16", "ready", "groups",
        }
        if (not isinstance(state, dict) or set(state) != expected
                or state.get("kind") != "strings_incremental_v2"):
            raise ValueError("string state shape")
        frontier = _addr_to_int(state.get("frontier"))
        next_order_text = state.get("next_order")
        if (frontier is None or not isinstance(next_order_text, str)
                or not next_order_text.isdigit() or str(int(next_order_text)) != next_order_text):
            raise ValueError("frontier")
        self.frontier = frontier
        self.next_order = int(next_order_text)
        self.ascii_run = self._restore_run(state["ascii"])
        if self.ascii_run is not None and self.ascii_run["byte_length"] != self.ascii_run["length"]:
            raise ValueError("ascii run invariant")
        previous = state["previous"]
        if previous is not None:
            if (not isinstance(previous, list) or len(previous) != 2
                    or _addr_to_int(previous[0]) is None or not isinstance(previous[1], str)
                    or not previous[1].isdigit() or not 0 <= int(previous[1]) <= 255):
                raise ValueError("previous byte")
            self.previous = (_addr_to_int(previous[0]) or 0, int(previous[1]))
        lanes = state["utf16"]
        if not isinstance(lanes, list) or len(lanes) != 2:
            raise ValueError("utf16 lanes")
        for alignment, lane_state in enumerate(lanes):
            if (not isinstance(lane_state, dict)
                    or set(lane_state) != {"alignment", "run", "pending_high"}
                    or lane_state["alignment"] != str(alignment)):
                raise ValueError("utf16 lane shape")
            run = self._restore_run(lane_state["run"])
            if run is not None:
                if (run["start"] % 2 != alignment or run["byte_length"] % 2
                        or run["byte_length"] < run["length"] * 2
                        or run["byte_length"] > run["length"] * 4):
                    raise ValueError("utf16 run invariant")
            pending_high = lane_state["pending_high"]
            restored_high = None
            if pending_high is not None:
                if (not isinstance(pending_high, list) or len(pending_high) != 2
                        or _addr_to_int(pending_high[0]) is None
                        or not isinstance(pending_high[1], str) or not pending_high[1].isdigit()):
                    raise ValueError("pending high")
                high_address = _addr_to_int(pending_high[0]) or 0
                high_unit = int(pending_high[1])
                if high_address % 2 != alignment or not 0xD800 <= high_unit <= 0xDBFF:
                    raise ValueError("pending high invariant")
                if run is not None and high_address != run["start"] + run["byte_length"]:
                    raise ValueError("pending high continuity")
                restored_high = (high_address, high_unit)
            self.utf16_lanes[alignment] = {"run": run, "pending_high": restored_high}

        groups = state["groups"]
        if (not isinstance(groups, list) or len(groups) > MAX_SCAN_OPEN_OVERLAP_GROUPS
                or any(not isinstance(group, dict) or set(group) != {"start", "end"}
                       for group in groups)):
            raise ValueError("overlap groups")
        restored_groups: list[dict[str, int]] = []
        for group in groups:
            start = _addr_to_int(group["start"])
            end = _addr_to_int(group["end"])
            if (start is None or end is None or start >= end
                    or group["start"] != _hex(start) or group["end"] != _hex(end)):
                raise ValueError("overlap group invariant")
            restored_groups.append({"start": start, "end": end})
        if restored_groups != sorted(restored_groups, key=lambda group: (group["start"], group["end"])):
            raise ValueError("overlap group order")
        if any(left["end"] > right["start"]
               for left, right in zip(restored_groups, restored_groups[1:])):
            raise ValueError("overlap groups must not intersect")
        self.open_groups = restored_groups

        ready = state["ready"]
        if not isinstance(ready, list) or len(ready) > MAX_SCAN_READY_STRING_RECORDS:
            raise ValueError("ready record list")
        ready_keys = {
            "addr", "text", "length", "encoding", "byte_length", "text_truncated", "terminated",
            "alignment", "ambiguous", "overlap_group", "limitation", "finalization_order",
            "_span_start", "_span_end", "_matched",
        }
        restored_ready: list[dict[str, Any]] = []
        orders: list[int] = []
        group_ids = {self._group_id(group["start"]) for group in self.open_groups}
        for record in ready:
            if (not isinstance(record, dict) or not ready_keys <= set(record)
                    or set(record) - ready_keys - {"module"}):
                raise ValueError("ready record shape")
            restored = dict(record)
            restored["_span_start"] = _addr_to_int(record["_span_start"])
            restored["_span_end"] = _addr_to_int(record["_span_end"])
            order_text = restored["finalization_order"]
            if (restored["_span_start"] is None or restored["_span_end"] is None
                    or restored["addr"] != _hex(restored["_span_start"])
                    or record["_span_start"] != _hex(restored["_span_start"])
                    or record["_span_end"] != _hex(restored["_span_end"])
                    or restored["_span_start"] >= restored["_span_end"]
                    or restored["_span_end"] - restored["_span_start"] != restored["byte_length"]
                    or restored["encoding"] not in {"ascii", "utf-16-le"}
                    or restored["alignment"] not in {"byte", "0", "1"}
                    or (restored["encoding"] == "ascii") != (restored["alignment"] == "byte")
                    or not isinstance(restored["text"], str)
                    or len(restored["text"]) > self.PREVIEW_LIMIT
                    or not isinstance(restored["length"], int) or restored["length"] < self.min_length
                    or not isinstance(restored["byte_length"], int) or restored["byte_length"] <= 0
                    or not isinstance(restored["text_truncated"], bool)
                    or restored["text_truncated"] != (restored["length"] > len(restored["text"]))
                    or not isinstance(restored["terminated"], bool)
                    or not isinstance(restored["ambiguous"], bool)
                    or ("module" in restored and not isinstance(restored["module"], str))
                    or not isinstance(restored["_matched"], bool)
                    or (not self.query and restored["_matched"] is not True)
                    or not isinstance(order_text, str) or not order_text.isdigit()
                    or str(int(order_text)) != order_text or int(order_text) >= self.next_order):
                raise ValueError("ready record invariant")
            if (restored["encoding"] == "ascii" and restored["byte_length"] != restored["length"]):
                raise ValueError("ready ASCII length invariant")
            if restored["encoding"] == "utf-16-le" and (
                    int(restored["alignment"]) != restored["_span_start"] % 2
                    or restored["byte_length"] % 2
                    or restored["byte_length"] < restored["length"] * 2
                    or restored["byte_length"] > restored["length"] * 4):
                raise ValueError("ready UTF-16 length invariant")
            if restored["ambiguous"]:
                if (restored["overlap_group"] not in group_ids
                        or restored["limitation"] != AMBIGUOUS_STRING_LIMITATION):
                    raise ValueError("ambiguous ready record invariant")
            elif restored["overlap_group"] is not None or restored["limitation"] is not None:
                raise ValueError("unambiguous ready record invariant")
            orders.append(int(order_text))
            restored_ready.append(restored)
        if orders != sorted(set(orders)):
            raise ValueError("ready record order")
        self.ready = restored_ready

    def finish_component(self) -> None:
        self._queue(self.ascii_run, "ascii", False, self.frontier)
        self.ascii_run = None
        for alignment, lane in enumerate(self.utf16_lanes):
            self._queue(lane["run"], "utf-16-le", False, self.frontier, alignment)
            lane["run"] = None
            lane["pending_high"] = None
        self.previous = None
        self.drain_ready()

    def discard(self) -> None:
        self.ascii_run = None
        self.previous = None
        self.utf16_lanes = [{"run": None, "pending_high": None},
                            {"run": None, "pending_high": None}]
        self.drain_ready()
        self.ready = []
        self.open_groups = []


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


def _string_record_valid(item: Any, ranges: list[tuple[int, int, str]],
                         min_length: int) -> bool:
    required = {
        "addr", "text", "length", "encoding", "byte_length", "text_truncated", "terminated",
        "alignment", "ambiguous", "overlap_group", "limitation", "finalization_order",
    }
    if not isinstance(item, dict) or not required <= set(item) or set(item) - required - {"module"}:
        return False
    address = _addr_to_int(item.get("addr"))
    text = item.get("text")
    length = item.get("length")
    byte_length = item.get("byte_length")
    encoding = item.get("encoding")
    alignment = item.get("alignment")
    order = item.get("finalization_order")
    if (address is None or not isinstance(text, str) or len(text) > _StreamingStringExtractor.PREVIEW_LIMIT
            or isinstance(length, bool) or not isinstance(length, int) or length < min_length
            or isinstance(byte_length, bool) or not isinstance(byte_length, int) or byte_length <= 0
            or encoding not in {"ascii", "utf-16-le"}
            or alignment not in {"byte", "0", "1"}
            or (encoding == "ascii") != (alignment == "byte")
            or not isinstance(item.get("text_truncated"), bool)
            or not isinstance(item.get("terminated"), bool)
            or not isinstance(item.get("ambiguous"), bool)
            or not isinstance(order, str) or not order.isdigit() or str(int(order)) != order
            or ("module" in item and not isinstance(item.get("module"), str))):
        return False
    if item["ambiguous"]:
        group = item.get("overlap_group")
        group_start = _addr_to_int(group.split(":", 1)[-1]) if isinstance(group, str) else None
        if (not isinstance(group, str)
                or not re.fullmatch(r"string-overlap:0x[0-9A-F]+", group)
                or group_start is None or group != _StreamingStringExtractor._group_id(group_start)
                or item.get("limitation") != AMBIGUOUS_STRING_LIMITATION):
            return False
    elif item.get("overlap_group") is not None or item.get("limitation") is not None:
        return False
    if item["text_truncated"] != (length > len(text)) or len(text) > length:
        return False
    if encoding == "ascii" and byte_length != length:
        return False
    if encoding == "utf-16-le" and (
            int(alignment) != address % 2 or byte_length % 2
            or byte_length < length * 2 or byte_length > length * 4):
        return False
    return any(base <= address and address + byte_length <= base + size for base, size, _ in ranges)


def _string_stream_resume(plan_index: int, next_address: int, pending: list[dict[str, Any]],
                          coverage: dict[str, str], extractor: _StreamingStringExtractor,
                          read_ahead: bytes = b"") -> dict[str, Any]:
    return {
        "strategy": "stream_v2",
        "plan_index": str(plan_index),
        "next_address": _hex(next_address),
        "pending": deepcopy(pending),
        "coverage": dict(coverage),
        "stream": extractor.serialize(),
        "read_ahead_b64": base64.b64encode(read_ahead).decode("ascii"),
    }


def _validate_string_resume(
        resume: Any, ranges: list[tuple[int, int, str]], min_length: int,
        normalized_query: str, pending_limit: int,
        ) -> tuple[
            tuple[int, int, list[dict[str, Any]], dict[str, str], dict[str, Any], bytes] | None,
            dict[str, Any] | None,
        ]:
    expected_keys = {
        "strategy", "plan_index", "next_address", "pending", "coverage", "stream",
        "read_ahead_b64",
    }
    if (not isinstance(resume, dict) or set(resume) != expected_keys
            or resume.get("strategy") != "stream_v2"):
        return None, _error("INVALID_CURSOR", "String cursor resume envelope is malformed")
    plan_index_text = resume.get("plan_index")
    if not isinstance(plan_index_text, str) or not plan_index_text.isdigit():
        return None, _error("INVALID_CURSOR", "String cursor plan index is malformed")
    plan_index = int(plan_index_text, 10)
    if str(plan_index) != plan_index_text or plan_index < 0 or plan_index > len(ranges):
        return None, _error("INVALID_CURSOR", "String cursor plan index is out of range")
    next_address = _addr_to_int(resume.get("next_address"))
    coverage = _resume_coverage(resume.get("coverage"))
    pending = resume.get("pending")
    if (next_address is None or coverage is None or not isinstance(pending, list)
            or len(pending) > min(MAX_SCAN_PENDING_STRING_RECORDS, pending_limit)
            or any(not _string_record_valid(item, ranges, min_length) for item in pending)):
        return None, _error("INVALID_CURSOR", "String cursor resume metadata is malformed")
    read_ahead_text = resume.get("read_ahead_b64")
    try:
        read_ahead = base64.b64decode(read_ahead_text, validate=True) \
            if isinstance(read_ahead_text, str) else None
    except (ValueError, TypeError):
        read_ahead = None
    if (read_ahead is None or len(read_ahead) > MAX_SCAN_STRING_READ_WINDOW
            or base64.b64encode(read_ahead).decode("ascii") != read_ahead_text):
        return None, _error("INVALID_CURSOR", "String cursor read-ahead buffer is malformed")
    total_bytes = sum(size for _, size, _ in ranges)
    if (int(coverage["ranges_completed"]) > len(ranges)
            or int(coverage["bytes_scanned"]) > total_bytes
            or int(coverage["chunks_completed"]) > int(coverage["bytes_scanned"])):
        return None, _error("INVALID_CURSOR", "String cursor cumulative coverage is invalid")
    pending_keys = [_string_key(item) for item in pending]
    if len(set(pending_keys)) != len(pending_keys):
        return None, _error("INVALID_CURSOR", "String cursor contains duplicate pending records")

    if plan_index == len(ranges):
        expected_address = ranges[-1][0] + ranges[-1][1]
        if next_address != expected_address:
            return None, _error("INVALID_CURSOR", "Terminal string cursor address is invalid")
        if read_ahead:
            return None, _error("INVALID_CURSOR", "Terminal string cursor has unread read-ahead")
        expected_bytes = total_bytes
    else:
        base, size, _ = ranges[plan_index]
        if not (base <= next_address <= base + size):
            return None, _error("INVALID_CURSOR", "String cursor address is outside its plan range")
        if next_address + len(read_ahead) > base + size:
            return None, _error("INVALID_CURSOR", "String cursor read-ahead exceeds its plan range")
        expected_bytes = sum(item_size for _, item_size, _ in ranges[:plan_index]) + (next_address - base)
        if any((_addr_to_int(item.get("addr")) or 0) + int(item["byte_length"]) > next_address
               for item in pending):
            return None, _error("INVALID_CURSOR", "Pending string record is ahead of extractor state")
    if (int(coverage["ranges_completed"]) != plan_index
            or int(coverage["bytes_scanned"]) != expected_bytes):
        return None, _error("INVALID_CURSOR", "String cursor coverage does not match its plan position")

    try:
        probe = _StreamingStringExtractor(min_length, lambda _item: None, normalized_query,
                                          resume.get("stream"))
    except (TypeError, ValueError):
        return None, _error("INVALID_CURSOR", "String cursor extractor state is malformed")
    state = probe.serialize()
    if probe.frontier != next_address:
        return None, _error("INVALID_CURSOR", "String cursor frontier does not match its plan position")
    if plan_index == len(ranges):
        lanes_active = any(
            lane["run"] is not None or lane["pending_high"] is not None
            for lane in probe.utf16_lanes
        )
        if probe.ascii_run is not None or probe.previous is not None or lanes_active:
            return None, _error("INVALID_CURSOR", "Terminal string cursor has unfinished extractor state")
        if any(not any(base <= item["_span_start"] < item["_span_end"] <= base + size
                       for base, size, _ in ranges)
               for item in probe.ready):
            return None, _error("INVALID_CURSOR", "Terminal ready string record is out of range")
        return (plan_index, next_address, deepcopy(pending), coverage, state, read_ahead), None

    ascii_run = probe.ascii_run
    active_base, _, _ = ranges[plan_index]
    if probe.previous is not None:
        if probe.previous[0] + 1 != next_address or probe.previous[0] < active_base:
            return None, _error("INVALID_CURSOR", "String cursor previous byte is not contiguous")
    elif next_address != active_base:
        return None, _error("INVALID_CURSOR", "String cursor is missing its previous byte")
    if ascii_run is not None:
        if (ascii_run["start"] < active_base
                or ascii_run["start"] + ascii_run["byte_length"] != next_address):
            return None, _error("INVALID_CURSOR", "String cursor ASCII run is not contiguous")
    for alignment, lane in enumerate(probe.utf16_lanes):
        last_start = next_address - 2
        if last_start % 2 != alignment:
            last_start -= 1
        lane_end = last_start + 2 if last_start >= active_base else None
        pending_high = lane["pending_high"]
        run = lane["run"]
        if pending_high is not None:
            if lane_end is None or pending_high[0] + 2 != lane_end:
                return None, _error("INVALID_CURSOR", "String cursor pending surrogate is not contiguous")
            expected_run_end = pending_high[0]
        else:
            expected_run_end = lane_end
        if run is not None and (
                run["start"] < active_base or expected_run_end is None
                or run["start"] + run["byte_length"] != expected_run_end):
            return None, _error("INVALID_CURSOR", "String cursor UTF-16 run is not contiguous")
    if any(item["_span_start"] < active_base or item["_span_end"] > next_address
           for item in probe.ready):
        return None, _error("INVALID_CURSOR", "String cursor ready record is out of range")
    if any(group["start"] < active_base or group["end"] > next_address
           for group in probe.open_groups):
        return None, _error("INVALID_CURSOR", "String cursor overlap group is out of range")
    return (plan_index, next_address, deepcopy(pending), coverage, state, read_ahead), None


def _scan_string_ranges(
        bridge: BridgeCall, ranges: list[tuple[int, int, str]], min_length: int,
        limit: int, plan_metadata: dict[str, Any], normalized_query: str = "",
        resume: dict[str, Any] | None = None,
        ) -> tuple[
            list[dict[str, Any]], list[str], list[dict[str, str]],
            dict[str, Any], dict[str, Any],
        ] | dict[str, Any]:
    if not ranges:
        return _error("NO_READABLE_RANGES", "Scan scope contains no readable ranges")
    if len(normalized_query) > MAX_SCAN_QUERY_CHARS:
        return _error(
            "RESOURCE_LIMIT",
            f"normalized string query exceeds {MAX_SCAN_QUERY_CHARS} characters",
        )
    if limit <= 0:
        return _error("INVALID_PARAM", "string scan result limit must be positive")

    if resume:
        restored, resume_error = _validate_string_resume(
            resume, ranges, min_length, normalized_query, limit,
        )
        if resume_error:
            return resume_error
        assert restored is not None
        start_index, cursor, pending, cumulative, extractor_state, read_ahead = restored
    else:
        start_index = 0
        cursor = ranges[0][0]
        pending = []
        cumulative = _empty_resume_coverage()
        extractor_state = None
        read_ahead = b""

    records = deepcopy(pending)
    seen = {_string_key(item) for item in records}
    failed_sources: list[str] = []
    failure_details: list[dict[str, str]] = []
    coverage = _scan_coverage(ranges, plan_metadata)
    reads = 0
    bytes_read = 0
    bytes_consumed = 0
    ranges_completed = 0
    current_label = ranges[start_index][2] if start_index < len(ranges) else ""
    extractor: _StreamingStringExtractor

    def collect(item: dict[str, Any]) -> None:
        key = _string_key(item)
        if key is None or key in seen:
            return
        if current_label and "module" not in item:
            item["module"] = current_label
        seen.add(key)
        records.append(item)
        if len(records) >= limit:
            extractor.stop_requested = True

    def preserve_ready_label() -> None:
        if current_label:
            for item in extractor.ready:
                item.setdefault("module", current_label)

    try:
        extractor = _StreamingStringExtractor(
            min_length, collect, normalized_query, extractor_state,
        )
        if extractor_state is None:
            extractor.frontier = cursor
    except (TypeError, ValueError):
        return _error("INVALID_CURSOR", "String cursor extractor state is malformed")

    outcome: dict[str, Any] = {"reason": "complete", "resume": None}
    if len(records) >= limit:
        outcome = {
            "reason": "result_limit",
            "resume": _string_stream_resume(
                start_index, cursor, [], cumulative, extractor, read_ahead,
            ),
        }
    elif extractor.ready:
        extractor.drain_ready()
        if extractor.stop_requested:
            extractor.stop_requested = False
            outcome = {
                "reason": "result_limit",
                "resume": _string_stream_resume(
                    start_index, cursor, [], cumulative, extractor, read_ahead,
                ),
            }

    for index in range(start_index, len(ranges)):
        if outcome["reason"] != "complete":
            break
        base, size, current_label = ranges[index]
        end = base + size
        if index != start_index:
            next_order = extractor.next_order
            cursor = base
            extractor = _StreamingStringExtractor(min_length, collect, normalized_query)
            extractor.frontier = cursor
            extractor.next_order = next_order
            read_ahead = b""
        while cursor < end:
            if read_ahead:
                chunk = read_ahead
                read_ahead = b""
            else:
                remaining_budget = MAX_SCAN_BYTES_PER_CALL - bytes_read
                if reads >= MAX_SCAN_READS_PER_CALL or remaining_budget <= 0:
                    progress = {
                        "ranges_completed": str(int(cumulative["ranges_completed"]) + ranges_completed),
                        "chunks_completed": str(int(cumulative["chunks_completed"]) + reads),
                        "bytes_scanned": str(int(cumulative["bytes_scanned"]) + bytes_consumed),
                    }
                    outcome = {
                        "reason": "budget",
                        "resume": _string_stream_resume(index, cursor, [], progress, extractor),
                    }
                    break
                chunk_size = min(
                    MAX_MEMORY_CHUNK, end - cursor, remaining_budget, MAX_SCAN_STRING_READ_WINDOW,
                    MAX_MEMORY_CHUNK - (cursor % MAX_MEMORY_CHUNK),
                )
                chunk, chunk_error = _read_memory_bytes_checked(
                    bridge, cursor, chunk_size, f"scan strings at {_hex(cursor)}"
                )
                reads += 1
                if chunk_error:
                    source, detail = _scan_failure("read_memory", cursor, chunk_size, chunk_error)
                    failed_sources.append(source)
                    failure_details.append(detail)
                    extractor.discard()
                    outcome = {"reason": "read_failure", "resume": None}
                    break
                assert chunk is not None
                bytes_read += len(chunk)
            consumed = extractor.feed(cursor, chunk)
            cursor += consumed
            bytes_consumed += consumed
            read_ahead = chunk[consumed:]
            if extractor.stop_requested:
                extractor.stop_requested = False
                preserve_ready_label()
                progress = {
                    "ranges_completed": str(int(cumulative["ranges_completed"]) + ranges_completed),
                    "chunks_completed": str(int(cumulative["chunks_completed"]) + reads),
                    "bytes_scanned": str(int(cumulative["bytes_scanned"]) + bytes_consumed),
                }
                outcome = {
                    "reason": "result_limit",
                    "resume": _string_stream_resume(
                        index, cursor, [], progress, extractor, read_ahead,
                    ),
                }
                break
        if outcome["reason"] != "complete":
            break

        extractor.finish_component()
        ranges_completed += 1
        next_index = index + 1
        next_address = ranges[next_index][0] if next_index < len(ranges) else end
        if len(records) >= limit:
            preserve_ready_label()
            progress = {
                "ranges_completed": str(int(cumulative["ranges_completed"]) + ranges_completed),
                "chunks_completed": str(int(cumulative["chunks_completed"]) + reads),
                "bytes_scanned": str(int(cumulative["bytes_scanned"]) + bytes_consumed),
            }
            outcome = {
                "reason": "result_limit",
                "resume": _string_stream_resume(next_index, next_address, [], progress, extractor),
            }
            break

    total_ranges_completed = min(
        len(ranges), int(cumulative["ranges_completed"]) + ranges_completed,
    )
    coverage.update({
        "ranges_completed": total_ranges_completed,
        "chunks_read": reads,
        "bytes_read": str(bytes_read),
        "failed_chunks": len(failure_details),
        "failed_intervals": failure_details,
        "complete": outcome["reason"] == "complete" and not failed_sources,
    })
    if failed_sources and not records:
        failure_code = failure_details[0].get("code", "READ_FAILED") if failure_details else "READ_FAILED"
        return _error(
            failure_code,
            "Required string scan coverage failed before any result was collected",
            failed_sources=failed_sources,
            failed_intervals=failure_details,
            retry_required=True,
        )
    return records, failed_sources, failure_details, coverage, outcome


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
    regs_d, regs_error = _registers_response_checked(regs_r, "read registers")
    return regs_d if regs_error is None and regs_d is not None else {}


def _ip_from_regs(regs: dict[str, Any]) -> str | None:
    ip = regs.get("rip") or regs.get("eip")
    parsed = _canonical_hex_to_int(ip)
    return _hex(parsed) if parsed is not None else None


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
            regs_data, regs_error = _registers_response_checked(
                regs_result, "read post-command registers", require_ip=True,
            )
            if regs_error:
                return {
                    "state": last_state, "regs": {}, "ip": None, "saw_running": saw_running,
                    "polls": polls, "timed_out": False, "did_not_advance": False,
                    "failed_sources": ["get_registers:post_step"],
                    "source_errors": [regs_error.get("error")],
                }
            assert regs_data is not None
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


def _resolve_module_for_evidence_checked(bridge: BridgeCall, addr: str) -> tuple[
        dict[str, Any] | None, list[dict[str, str]]]:
    source = f"get_modules:{addr}"
    modules_result = get_modules(bridge)
    modules, modules_error = _module_list_checked(modules_result, source)
    if modules_error:
        return None, [_resolver_failure(source, modules_error)]
    address = _canonical_hex_to_int(addr)
    if modules is None or address is None:
        return None, [{
            "source": source,
            "code": "INVALID_RESPONSE",
            "message": "module resolver returned no valid module list",
        }]
    candidates = [module for module in modules
                  if (_canonical_hex_to_int(module.get("base")) or 0) <= address
                  < (_canonical_hex_to_int(module.get("base")) or 0)
                  + (_canonical_hex_to_int(module.get("size")) or 0)]
    if len(candidates) > 1:
        return None, [_invalid_resolver_failure(
            source, "module resolver returned overlapping identities for the address",
        )]
    if candidates:
        selected = dict(candidates[0])
        base = _canonical_hex_to_int(selected.get("base"))
        assert base is not None
        selected["rva"] = _hex(address - base)
        info_source = f"get_module_info:{_hex(base)}"
        info_data, info_error = _module_info_data_checked(
            get_module_info(bridge, addr=_hex(base)), info_source,
            requested_addr=_hex(base), selected=selected, require_base_equal=True,
        )
        if info_error:
            return selected, [_resolver_failure(info_source, info_error)]
        assert info_data is not None
        selected["path"] = info_data["path"]
        return selected, []
    return None, []


def _resolve_module_for_checked(bridge: BridgeCall, addr: str) -> tuple[dict | None, list[str]]:
    module, failures = _resolve_module_for_evidence_checked(bridge, addr)
    return module, [f"{failure['source']}:{failure['code']}" for failure in failures]


def _resolve_page_for(bridge: BridgeCall, addr: str) -> dict | None:
    page, _ = _resolve_page_for_checked(bridge, addr)
    return page


def _resolve_page_for_evidence_checked(bridge: BridgeCall, addr: str) -> tuple[
        dict[str, Any] | None, list[dict[str, str]]]:
    source = f"get_memory_map:{addr}"
    memory_map = get_memory_map(bridge)
    pages, pages_error = _memory_map_pages_checked(memory_map, source)
    if pages_error:
        return None, [_resolver_failure(source, pages_error)]
    address = _canonical_hex_to_int(addr)
    if pages is None or address is None:
        return None, [{
            "source": source,
            "code": "INVALID_RESPONSE",
            "message": "page resolver returned no valid page list",
        }]
    for index, page in enumerate(pages):
        if not isinstance(page, dict):
            return None, [{
                "source": source,
                "code": "INVALID_RESPONSE",
                "message": f"page resolver entry {index} is not an object",
            }]
        base = _canonical_hex_to_int(page.get("base"))
        size = _canonical_hex_to_int(page.get("size"))
        protect = _canonical_hex_to_int(page.get("protect"))
        state = _canonical_hex_to_int(page.get("state"))
        assert base is not None and size is not None and protect is not None and state is not None
        if base <= address < base + size:
            return {
                "base": _hex(base),
                "size": _hex(size),
                "state": _hex(state),
                "protect": _hex(protect),
                "type": str(page.get("type")),
                "info": str(page.get("info") or ""),
            }, []
    return None, []


def _resolve_page_for_checked(bridge: BridgeCall, addr: str) -> tuple[dict | None, list[str]]:
    mm = get_memory_map(bridge)
    pages, pages_error = _memory_map_pages_checked(mm, f"resolve memory page for {addr}")
    addr_int = _canonical_hex_to_int(addr)
    if pages_error:
        code = pages_error.get("error", {}).get("code") if isinstance(pages_error.get("error"), dict) else None
        return None, [f"get_memory_map:{code or 'invalid_response'}"]
    if pages is None or addr_int is None:
        return None, ["get_memory_map:invalid_response"]
    for page in pages:
        base = _canonical_hex_to_int(page.get("base"))
        size = _canonical_hex_to_int(page.get("size"))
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


def _resolve_module_arg_checked(bridge: BridgeCall, module_arg: str = "",
                                require_base_match: bool = False,
                                current_context: dict[str, Any] | None = None) -> tuple[
                                    dict[str, Any] | None, str | None, dict[str, Any] | None]:
    if not module_arg:
        registers = get_registers(bridge)
        register_data, register_error = _current_registers_response_checked(
            registers, current_context or {}, "resolve current module registers",
        )
        if register_error:
            return None, None, register_error
        assert register_data is not None
        ip = str(register_data.get("rip") or register_data.get("eip"))
        info, error = _module_info_data_checked(
            get_module_info(bridge, addr=ip), "resolve current module metadata",
            requested_addr=ip,
        )
        return info, "current_ip", error

    value = str(module_arg)
    if value.lower().startswith("0x"):
        try:
            requested_base = _parse_address(value, "module")
        except AgentToolError as exc:
            return None, None, _error(exc.code, exc.message, **exc.details)
        info, error = _module_info_data_checked(
            get_module_info(bridge, addr=requested_base), "resolve module base metadata",
            requested_addr=requested_base, require_base_equal=require_base_match,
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
    modules, modules_error = _module_list_checked(modules_result, "resolve module name")
    if modules_error:
        return None, None, modules_error
    assert modules is not None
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
    selected = dict(matches[0])
    base = str(selected["base"])
    info, error = _module_info_data_checked(
        get_module_info(bridge, addr=base), "resolve module name metadata",
        requested_addr=base, selected=selected, require_base_equal=True,
    )
    if error:
        return None, None, error
    assert info is not None
    selected["path"] = info["path"]
    return selected, "module_name", None


def _module_pages_checked(bridge: BridgeCall, module: dict[str, Any], limit: int) -> tuple[
        list[dict[str, Any]], int, int, dict[str, Any] | None]:
    base = _canonical_hex_to_int(module.get("base"))
    size = _canonical_hex_to_int(module.get("size"))
    if base is None or size is None:
        return [], 0, 0, _error("INVALID_RESPONSE", "module page scan requires valid module base and size")

    mm_r = get_memory_map(bridge)
    raw_pages, pages_error = _memory_map_pages_checked(mm_r, "enumerate module memory pages")
    if pages_error:
        return [], 0, 0, pages_error
    assert raw_pages is not None

    pages: list[dict[str, Any]] = []
    exec_count = 0
    rwx_count = 0
    for index, page in enumerate(raw_pages):
        if not isinstance(page, dict):
            return [], 0, 0, _error("INVALID_RESPONSE", "module memory map contains non-object page", page_index=index)
        page_base = _canonical_hex_to_int(page.get("base"))
        page_size = _canonical_hex_to_int(page.get("size"))
        assert page_base is not None and page_size is not None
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


KNOWN_API_QUALIFIERS = frozenset({
    "kernel32", "kernelbase", "ntdll", "user32", "advapi32", "ws2_32", "winhttp",
    "wininet", "bcrypt", "crypt32", "shell32", "ole32", "oleaut32", "sechost",
})


def _normalize_api_name(name: Any) -> str:
    text = str(name or "").strip()
    if not text:
        return ""
    if "!" in text:
        text = text.rsplit("!", 1)[-1]
    elif "." in text:
        qualifier, candidate = text.rsplit(".", 1)
        normalized_qualifier = qualifier.casefold()
        if normalized_qualifier.endswith(".dll"):
            normalized_qualifier = normalized_qualifier[:-4]
        if normalized_qualifier in KNOWN_API_QUALIFIERS:
            text = candidate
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
    if item.get("ambiguous") is True:
        return []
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
                "address": item.get("string_address") or item.get("addr"),
                "string_address": item.get("string_address") or item.get("addr"),
                "instruction_address": item.get("instruction_address"),
                "encoding": item.get("encoding"),
                "text": text[:200],
            },
            "limitations": [
                "String presence alone does not establish that the referenced resource is used at runtime."
            ],
        }
        for rule_id, category, method in matches
    ]


def _pick_name(item: dict[str, Any], producer: str) -> str:
    if producer in {"import", "export"}:
        return str(item.get("undecorated_name") or item.get("name") or "")
    if producer == "symbol":
        return str(item.get("undecorated") or item.get("decorated") or "")
    return ""


def _limited_named_items(
        items: list[Any], limit: int, addr_key: str, producer: str,
        ) -> list[dict[str, Any]]:
    result: list[dict[str, Any]] = []
    for item in items:
        if not isinstance(item, dict):
            continue
        name = _pick_name(item, producer)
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


def _memory_read_fact_error(read: Any, operation: str) -> dict[str, Any] | None:
    shape_error = _object_shape_error(
        read, {"method", "width", "available", "scalar_available"},
        {"limitation", "bytes", "scalar_value", "byte_order"}, operation,
        "memory read fact",
    )
    if shape_error:
        return shape_error
    assert isinstance(read, dict)
    required = {"method": str, "width": str, "available": bool, "scalar_available": bool}
    malformed = [field for field, expected in required.items()
                 if not isinstance(read.get(field), expected)]
    width = _canonical_hex_to_int(read.get("width"))
    if malformed or width not in SDK_MEMORY_WIDTHS or read.get("method") != "DbgMemRead":
        return _error("INVALID_RESPONSE", f"{operation}: memory read fact is malformed",
                      fields=malformed)
    available = read["available"]
    scalar_available = read["scalar_available"]
    raw = None
    if available:
        if "limitation" in read:
            return _error("INVALID_RESPONSE", f"{operation}: available memory read has a limitation")
        raw = _hex_to_bytes(read.get("bytes")) if isinstance(read.get("bytes"), str) else None
        if (width <= 0 or raw is None or len(raw) != width
                or read.get("bytes") != _bytes_to_hex(raw)):
            return _error("INVALID_RESPONSE", f"{operation}: available memory bytes do not match width")
    else:
        if "bytes" in read:
            return _error("INVALID_RESPONSE", f"{operation}: unavailable memory bytes must be omitted")
        if not isinstance(read.get("limitation"), str) or not read.get("limitation"):
            return _error("INVALID_RESPONSE", f"{operation}: unavailable memory read lacks a limitation")
    expected_scalar_available = available and 0 < width <= 8
    if scalar_available is not expected_scalar_available:
        return _error(
            "INVALID_RESPONSE",
            f"{operation}: scalar availability contradicts byte availability and width",
        )
    if scalar_available:
        scalar = _canonical_hex_to_int(read.get("scalar_value"))
        if scalar is None or read.get("byte_order") != "little":
            return _error("INVALID_RESPONSE", f"{operation}: available scalar fields are malformed")
        assert raw is not None
        if scalar != int.from_bytes(raw, "little"):
            return _error(
                "INVALID_RESPONSE",
                f"{operation}: scalar value does not match little-endian memory bytes",
            )
    elif "scalar_value" in read or "byte_order" in read:
        return _error("INVALID_RESPONSE", f"{operation}: unavailable scalar fields must be omitted")
    return None


def _disasm_address_details_error(
        details: Any, expected: str, operation: str,
        ) -> dict[str, Any] | None:
    required = {"address", "address_text", "display"}
    optional = {
        "module", "module_base", "rva", "symbol", "symbol_name", "symbol_addr",
        "symbol_displacement", "symbol_ordinal", "decorated", "undecorated", "label",
        "comment",
    }
    shape_error = _object_shape_error(
        details, required, optional, operation, "disassembly address details",
    )
    if shape_error:
        return shape_error
    assert isinstance(details, dict)
    address = _canonical_hex_to_int(expected)
    if (address is None or details["address"] != expected
            or details["address_text"] != f"{address:016X}"
            or not isinstance(details["display"], str)):
        return _error(
            "INVALID_RESPONSE", f"{operation}: disassembly address details are malformed or unbound"
        )

    module_fields = {"module", "module_base", "rva"}
    present_module_fields = module_fields & set(details)
    if present_module_fields and present_module_fields != module_fields:
        return _error("INVALID_RESPONSE", f"{operation}: module address details are incomplete")
    if present_module_fields:
        base = _canonical_hex_to_int(details["module_base"])
        rva = _canonical_hex_to_int(details["rva"])
        if (not isinstance(details["module"], str) or base is None or rva is None
                or base > address or address - base != rva):
            return _error("INVALID_RESPONSE", f"{operation}: module address details are inconsistent")

    symbol_fact_fields = {
        "symbol_name", "symbol_addr", "symbol_displacement", "symbol_ordinal",
        "decorated", "undecorated",
    }
    has_symbol_fact = "symbol_name" in details
    has_label_fact = "label" in details
    if has_symbol_fact:
        required_symbol_fields = {"symbol", "symbol_name", "symbol_addr",
                                  "symbol_displacement", "symbol_ordinal"}
        if (has_label_fact or not required_symbol_fields.issubset(details)
                or not isinstance(details["symbol"], str) or not details["symbol"]
                or not isinstance(details["symbol_name"], str) or not details["symbol_name"]
                or not ({"decorated", "undecorated"} & set(details))
                or any(not isinstance(details[field], str) or not details[field]
                       for field in ("decorated", "undecorated") if field in details)
                or isinstance(details["symbol_ordinal"], bool)
                or not isinstance(details["symbol_ordinal"], int)
                or details["symbol_ordinal"] < 0):
            return _error("INVALID_RESPONSE", f"{operation}: symbol address details are malformed")
        symbol_addr = _canonical_hex_to_int(details["symbol_addr"])
        displacement = _canonical_hex_to_int(details["symbol_displacement"])
        if (symbol_addr is None or displacement is None or symbol_addr > address
                or address - symbol_addr != displacement):
            return _error("INVALID_RESPONSE", f"{operation}: symbol address details are inconsistent")
    elif has_label_fact:
        if ("symbol" not in details or not isinstance(details["symbol"], str)
                or not details["symbol"] or not isinstance(details["label"], str)
                or not details["label"] or symbol_fact_fields & set(details)):
            return _error("INVALID_RESPONSE", f"{operation}: label address details are malformed")
    elif "symbol" in details or symbol_fact_fields & set(details):
        return _error("INVALID_RESPONSE", f"{operation}: incomplete symbol address details")

    if "comment" in details and (
            not isinstance(details["comment"], str) or not details["comment"]):
        return _error("INVALID_RESPONSE", f"{operation}: address comment is malformed")
    return None


def _instruction_fact_error(instruction: Any, operation: str) -> dict[str, Any] | None:
    required_fields = {
        "address", "address_text", "display", "symbol_details", "instruction", "mnemonic",
        "mnemonic_source", "prefixes", "instruction_type", "decoded", "size", "branch",
        "call", "branch_kind", "has_branch_target", "operands", "line",
    }
    optional_fields = {
        "symbol", "branch_target", "branch_dest", "immediate", "memory", "bytes_ok",
        "bytes", "bytes_text",
    }
    shape_error = _object_shape_error(
        instruction, required_fields, optional_fields, operation, "instruction",
    )
    if shape_error:
        return shape_error
    assert isinstance(instruction, dict)
    required_types = {
        "address": str,
        "instruction": str,
        "mnemonic": str,
        "prefixes": list,
        "instruction_type": str,
        "decoded": bool,
        "size": str,
        "branch": bool,
        "call": bool,
        "branch_kind": str,
        "has_branch_target": bool,
        "operands": list,
        "address_text": str,
        "display": str,
        "mnemonic_source": str,
        "line": str,
    }
    malformed = [field for field, expected in required_types.items()
                 if not isinstance(instruction.get(field), expected)]
    if malformed:
        return _error(
            "INVALID_RESPONSE",
            f"{operation}: structured instruction fields are missing or malformed",
            fields=malformed,
        )
    size = _canonical_hex_to_int(instruction.get("size"))
    address = _canonical_hex_to_int(instruction.get("address"))
    if (address is None or size is None
            or (instruction["decoded"] is True and size <= 0)):
        return _error("INVALID_RESPONSE", f"{operation}: instruction address/size is malformed")
    if (instruction["address_text"] != f"{address:016X}"
            or instruction["mnemonic_source"] != "instruction_text_after_prefixes"
            or instruction["instruction_type"] not in {"normal", "branch", "stack"}):
        return _error("INVALID_RESPONSE", f"{operation}: instruction decoder metadata is inconsistent")
    if (details_error := _disasm_address_details_error(
            instruction["symbol_details"], instruction["address"], operation)):
        return details_error
    details = instruction["symbol_details"]
    assert isinstance(details, dict)
    if (instruction["display"] != details["display"]
            or (("symbol" in instruction) != ("symbol" in details))
            or ("symbol" in instruction and (
                not isinstance(instruction["symbol"], str)
                or instruction["symbol"] != details["symbol"]
            ))):
        return _error("INVALID_RESPONSE", f"{operation}: instruction symbol metadata is inconsistent")
    bytes_ok = instruction.get("bytes_ok")
    expects_byte_status = 0 < size <= 32
    if expects_byte_status is not isinstance(bytes_ok, bool):
        return _error("INVALID_RESPONSE", f"{operation}: instruction byte availability has an invalid shape")
    if bytes_ok is True:
        raw_instruction = _hex_to_bytes(instruction.get("bytes")) \
            if isinstance(instruction.get("bytes"), str) else None
        expected_text = " ".join(f"{byte:02X}" for byte in raw_instruction) \
            if raw_instruction is not None else None
        if (size <= 0 or raw_instruction is None or len(raw_instruction) != size
                or instruction.get("bytes") != _bytes_to_hex(raw_instruction)
                or instruction.get("bytes_text") != expected_text):
            return _error("INVALID_RESPONSE", f"{operation}: instruction bytes do not match size")
    elif "bytes" in instruction or "bytes_text" in instruction:
        return _error("INVALID_RESPONSE", f"{operation}: unavailable instruction bytes must be omitted")
    if (len(instruction["prefixes"]) > 8
            or any(not isinstance(prefix, str) or not prefix
                   or prefix != prefix.lower() for prefix in instruction["prefixes"])):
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
        if not (instruction["call"] or instruction["branch"]):
            return _error("INVALID_RESPONSE", f"{operation}: non-control instruction has a branch target")
        branch_target = _addr_to_int(instruction.get("branch_target"))
        branch_dest = _addr_to_int(instruction.get("branch_dest"))
        if (branch_target is None or branch_dest is None
                or instruction.get("branch_target") != _hex(branch_target)
                or instruction.get("branch_dest") != _hex(branch_dest)):
            return _error("INVALID_RESPONSE", f"{operation}: direct branch target fields are missing or noncanonical")
        if branch_target != branch_dest:
            return _error("INVALID_RESPONSE", f"{operation}: branch target fields disagree")
    elif instruction.get("branch_target") is not None or instruction.get("branch_dest") is not None:
        return _error("INVALID_RESPONSE", f"{operation}: branch target fields are present without availability")
    memory_operand_count = 0
    for index, operand in enumerate(instruction["operands"]):
        if index >= 3:
            return _error("INVALID_RESPONSE", f"{operation}: bridge returned too many operands")
        operand_type = operand.get("type") if isinstance(operand, dict) else None
        required_operand_fields = {"index", "type", "text", "segment", "constant"}
        if operand_type == "memory":
            required_operand_fields |= {"effective_address", "read"}
        elif operand_type == "normal":
            required_operand_fields.add("value")
        operand_error = _object_shape_error(
            operand, required_operand_fields, set(), operation, f"operand {index}",
        )
        if operand_error:
            return operand_error
        assert isinstance(operand, dict)
        if (isinstance(operand.get("index"), bool) or operand.get("index") != index
                or operand.get("type") not in {"normal", "memory"}
                or not isinstance(operand.get("text"), str)
                or operand.get("segment") not in {"default", "es", "ds", "fs", "gs", "ss", "cs"}
                or _canonical_hex_to_int(operand.get("constant")) is None):
            return _error("INVALID_RESPONSE", f"{operation}: operand {index} is malformed")
        if operand["type"] == "memory":
            if _canonical_hex_to_int(operand.get("effective_address")) is None:
                return _error("INVALID_RESPONSE", f"{operation}: memory operand {index} lacks effective address")
            if (read_error := _memory_read_fact_error(operand.get("read"),
                                                      f"{operation} operand {index}")):
                return read_error
            if memory_operand_count > 0:
                additional_read = operand["read"]
                forbidden = {"bytes", "scalar_value", "byte_order"} & set(additional_read)
                if (_canonical_hex_to_int(additional_read.get("width")) != 0
                        or additional_read.get("width") != "0x0"
                        or additional_read.get("available") is not False
                        or additional_read.get("scalar_available") is not False
                        or forbidden):
                    return _error(
                        "INVALID_RESPONSE",
                        f"{operation}: additional memory operand {index} has unsupported read evidence",
                    )
            memory_operand_count += 1
        elif _canonical_hex_to_int(operand.get("value")) is None:
            return _error("INVALID_RESPONSE", f"{operation}: normal operand {index} lacks snapshot value")

    immediate = instruction.get("immediate")
    if immediate is not None:
        immediate_error = _object_shape_error(
            immediate, {"value", "size"}, set(), operation, "immediate fact",
        )
        if immediate_error:
            return immediate_error
        assert isinstance(immediate, dict)
        immediate_size = _canonical_hex_to_int(immediate.get("size")) \
            if isinstance(immediate, dict) else None
        if (_canonical_hex_to_int(immediate.get("value")) is None
                or immediate_size not in SDK_VALUE_SIZES):
            return _error("INVALID_RESPONSE", f"{operation}: immediate fact is malformed")
    memory = instruction.get("memory")
    if memory is not None:
        memory_error = _object_shape_error(
            memory,
            {"expression", "displacement_or_address", "size",
             "has_displacement_metadata", "read"},
            {"effective_address"}, operation, "memory fact",
        )
        if memory_error:
            return memory_error
        assert isinstance(memory, dict)
        if (not isinstance(memory.get("expression"), str)
                or _canonical_hex_to_int(memory.get("displacement_or_address")) is None
                or _canonical_hex_to_int(memory.get("size")) not in SDK_MEMORY_WIDTHS
                or not isinstance(memory.get("has_displacement_metadata"), bool)):
            return _error("INVALID_RESPONSE", f"{operation}: memory fact is malformed")
        if memory.get("effective_address") is not None \
                and _canonical_hex_to_int(memory.get("effective_address")) is None:
            return _error("INVALID_RESPONSE", f"{operation}: memory effective address is malformed")
        if (read_error := _memory_read_fact_error(memory.get("read"), f"{operation} memory")):
            return read_error

    memory_operands = [operand for operand in instruction["operands"]
                       if isinstance(operand, dict) and operand.get("type") == "memory"]
    primary_memory = memory_operands[0] if memory_operands else None
    if primary_memory is not None and memory is None:
        return _error(
            "INVALID_RESPONSE",
            f"{operation}: primary memory operand requires a top-level memory fact",
        )
    if primary_memory is not None and isinstance(memory, dict):
        primary_address = _addr_to_int(primary_memory.get("effective_address"))
        top_address = _addr_to_int(memory.get("effective_address"))
        if (primary_address is None or top_address is None
                or primary_memory.get("effective_address") != _hex(primary_address)
                or memory.get("effective_address") != _hex(top_address)
                or primary_address != top_address):
            return _error(
                "INVALID_RESPONSE",
                f"{operation}: primary and top-level memory effective addresses disagree",
            )
        primary_read = primary_memory.get("read")
        top_read = memory.get("read")
        if primary_read != top_read:
            return _error(
                "INVALID_RESPONSE",
                f"{operation}: primary and top-level memory read facts disagree",
            )
        memory_size = _addr_to_int(memory.get("size"))
        primary_width = _addr_to_int(primary_read.get("width")) \
            if isinstance(primary_read, dict) else None
        top_width = _addr_to_int(top_read.get("width")) if isinstance(top_read, dict) else None
        if (memory_size is None or memory.get("size") != _hex(memory_size)
                or memory_size != primary_width or memory_size != top_width
                or memory.get("size") != primary_read.get("width")):
            return _error(
                "INVALID_RESPONSE",
                f"{operation}: primary memory size and read widths disagree",
            )
    elif isinstance(memory, dict):
        top_read = memory.get("read")
        memory_size = _addr_to_int(memory.get("size"))
        top_width = _addr_to_int(top_read.get("width")) if isinstance(top_read, dict) else None
        forbidden = ({"bytes", "scalar_value", "byte_order"} & set(top_read)
                     if isinstance(top_read, dict) else set())
        if (memory.get("has_displacement_metadata") is not True
                or "effective_address" in memory
                or memory_size is None or memory.get("size") != _hex(memory_size)
                or top_width != memory_size or top_read.get("width") != memory.get("size")
                or top_read.get("available") is not False
                or top_read.get("scalar_available") is not False
                or forbidden):
            return _error(
                "INVALID_RESPONSE",
                f"{operation}: top-level-only memory fact has an unsupported producer shape",
            )
    return None


def _function_info_response_checked(
        result: dict[str, Any], requested_addr: str, operation: str,
        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    data = result.get("data")
    if not isinstance(data, dict):
        if result.get("ok") is not True:
            return None, _remap_bridge_error(result, operation)
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no function object")
    inner_ok = data.get("ok")
    if not isinstance(inner_ok, bool):
        return None, _error("INVALID_RESPONSE", f"{operation}: function availability is malformed")
    if inner_ok is False:
        shape_error = _object_shape_error(
            data, {"ok"}, set(), operation, "unavailable function object",
        )
        if shape_error:
            return None, shape_error
        if result.get("ok") is True:
            return None, None
        error = result.get("error") if isinstance(result.get("error"), dict) else {}
        if str(error.get("code") or "") == "COMMAND_FAILED":
            return None, None
        return None, _remap_bridge_error(result, operation)
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)

    shape_error = _object_shape_error(
        data, {"ok", "start", "end", "size"}, set(), operation, "function object",
    )
    if shape_error:
        return None, shape_error

    requested = _canonical_hex_to_int(requested_addr)
    start = _canonical_hex_to_int(data.get("start"))
    end = _canonical_hex_to_int(data.get("end"))
    size = _canonical_hex_to_int(data.get("size"))
    if (requested is None or start is None or end is None or size is None
            or start > end or size != end - start or not (start <= requested <= end)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: function bounds are malformed or unbound",
            requested_addr=requested_addr, start=data.get("start"), end=data.get("end"),
            size=data.get("size"),
        )
    return dict(data), None


def _disassembly_response_checked(
        result: dict[str, Any], requested_start: str, requested_count: int, operation: str,
        *, requested_end: str | None = None, requested_inclusive_end: str | None = None,
        require_nonempty: bool = True,
        ) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"address", "count", "instructions"}, {"text"}, operation,
        "disassembly envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    instructions = data["instructions"]
    start = _canonical_hex_to_int(requested_start)
    returned_start = _canonical_hex_to_int(data.get("address")) if isinstance(data, dict) else None
    returned_count = _canonical_hex_to_int(data.get("count")) if isinstance(data, dict) else None
    if (start is None or requested_count < 1 or requested_count > 256
            or returned_start != start or data.get("address") != requested_start
            or returned_count != requested_count or data.get("count") != _hex(requested_count)
            or ("text" in data and not isinstance(data["text"], str))
            or not isinstance(instructions, list) or len(instructions) > requested_count
            or (require_nonempty and not instructions)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: disassembly envelope is malformed or unbound",
            requested_start=requested_start, requested_count=_hex(requested_count),
            returned_start=data.get("address") if isinstance(data, dict) else None,
            returned_count=data.get("count") if isinstance(data, dict) else None,
        )
    effective_end = None
    if requested_end is not None:
        parsed_end = _canonical_hex_to_int(requested_end)
        if parsed_end is None or parsed_end <= start:
            return None, _error("INVALID_RESPONSE", f"{operation}: requested end is not a valid exclusive bound")
        effective_end = parsed_end
    inclusive_end = None
    if requested_inclusive_end is not None:
        inclusive_end = _canonical_hex_to_int(requested_inclusive_end)
        if inclusive_end is None or inclusive_end < start:
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: requested inclusive end is not a valid bound"
            )

    previous_address = None
    previous_size = None
    for index, instruction in enumerate(instructions):
        fact_error = _instruction_fact_error(instruction, f"{operation} instruction {index}")
        if fact_error:
            return None, fact_error
        assert isinstance(instruction, dict)
        address = _canonical_hex_to_int(instruction.get("address"))
        size = _canonical_hex_to_int(instruction.get("size"))
        assert address is not None and size is not None
        expected = start if index == 0 else previous_address + previous_size
        byte_range_overflows = size > 0 and address > MAX_X64_ADDRESS - (size - 1)
        next_address_overflows = index + 1 < len(instructions) and (
            size <= 0 or address > MAX_X64_ADDRESS - size
        )
        if (address != expected or (effective_end is not None and address >= effective_end)
                or (inclusive_end is not None and address > inclusive_end)
                or byte_range_overflows or next_address_overflows):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: instruction sequence is unbound or noncontiguous",
                instruction_index=index, expected_address=_hex(expected),
                returned_address=instruction.get("address"),
            )
        if index + 1 < len(instructions) and size <= 0:
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: zero-sized instruction is not terminal",
                instruction_index=index,
            )
        previous_address = address
        previous_size = size
    return instructions, None


def _xrefs_response_checked(
        result: dict[str, Any], requested_addr: str, operation: str,
        ) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"addr", "count", "xrefs"}, set(), operation, "xref envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    xrefs = data["xrefs"]
    requested = _canonical_hex_to_int(requested_addr)
    returned = _canonical_hex_to_int(data.get("addr")) if isinstance(data, dict) else None
    count = _canonical_hex_to_int(data.get("count")) if isinstance(data, dict) else None
    if (requested is None or returned != requested or data.get("addr") != requested_addr
            or not isinstance(xrefs, list) or count != len(xrefs)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: xref response is malformed or unbound",
            requested_addr=requested_addr,
        )
    for index, xref in enumerate(xrefs):
        item_error = _object_shape_error(
            xref, {"addr", "type"}, set(), operation, f"xref entry {index}",
        )
        if item_error:
            return None, item_error
        assert isinstance(xref, dict)
        if (_canonical_hex_to_int(xref.get("addr")) is None
                or xref.get("type") not in {"unknown", "data", "jump", "call"}):
            return None, _error("INVALID_RESPONSE", f"{operation}: xref entry {index} is malformed")
    return xrefs, None


def _record_empty_xref_uncertainty(
        requested_addr: str, failed_sources: list[str], warnings: list[str],
        ) -> None:
    failed_sources.append(f"get_xrefs:{requested_addr}:EMPTY_UNVERIFIED")
    warnings.append(
        "x64dbg returned an empty xref set, but the SDK cannot distinguish no records "
        "from an xref query failure; do not conclude that the address has no references."
    )


def _stack_address_details_error(details: Any, expected: str, operation: str) -> dict[str, Any] | None:
    shape_error = _object_shape_error(
        details, {"address", "display"},
        {"module", "module_base", "rva", "label", "comment"}, operation,
        "stack address details",
    )
    if shape_error:
        return shape_error
    assert isinstance(details, dict)
    address = _canonical_hex_to_int(expected)
    if (address is None or details.get("address") != expected
            or not isinstance(details.get("display"), str)
            or (address == 0 and details.get("display") != "")
            or any(field in details and (
                not isinstance(details.get(field), str) or not details.get(field)
            ) for field in ("label", "comment"))):
        return _error("INVALID_RESPONSE", f"{operation}: stack address details are malformed or unbound")
    module_fields = {"module", "module_base", "rva"}
    present_module_fields = module_fields & set(details)
    if present_module_fields and present_module_fields != module_fields:
        return _error("INVALID_RESPONSE", f"{operation}: stack module details are incomplete")
    if present_module_fields:
        base = _canonical_hex_to_int(details.get("module_base"))
        rva = _canonical_hex_to_int(details.get("rva"))
        if (not isinstance(details.get("module"), str) or base is None or rva is None
                or base > address or address - base != rva):
            return _error("INVALID_RESPONSE", f"{operation}: stack module details are inconsistent")
    return None


def _call_stack_response_checked(
        result: dict[str, Any], requested_stack_words: int, operation: str,
        ) -> tuple[dict[str, Any] | None, dict[str, Any] | None]:
    if not isinstance(result, dict):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned a non-object response")
    if result.get("ok") is not True:
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    shape_error = _object_shape_error(
        data, {"total", "stack_words", "callstack"}, set(), operation,
        "call-stack envelope",
    )
    if shape_error:
        return None, shape_error
    assert isinstance(data, dict)
    frames = data["callstack"]
    total = data["total"]
    stack_words = _canonical_hex_to_int(data["stack_words"])
    expected_words = min(max(requested_stack_words, 0), 16)
    if (not isinstance(frames, list) or isinstance(total, bool) or not isinstance(total, int)
            or total < 0 or total != len(frames) or stack_words != expected_words
            or data.get("stack_words") != _hex(expected_words)):
        return None, _error(
            "INVALID_RESPONSE", f"{operation}: call-stack envelope is malformed or unbound"
        )
    for index, frame in enumerate(frames):
        frame_error = _object_shape_error(
            frame,
            {"addr", "from", "to", "index", "current", "stack_addr", "return_to",
             "from_details", "to_details", "stack_words"},
            {"comment", "next_stack_addr", "frame_size"}, operation, f"frame {index}",
        )
        if frame_error:
            return None, frame_error
        assert isinstance(frame, dict)
        addr = _canonical_hex_to_int(frame.get("addr"))
        from_addr = _canonical_hex_to_int(frame.get("from"))
        to_addr = _canonical_hex_to_int(frame.get("to"))
        words = frame.get("stack_words")
        if (addr is None or from_addr is None or to_addr is None
                or frame.get("stack_addr") != frame.get("addr")
                or frame.get("return_to") != frame.get("to")
                or isinstance(frame.get("index"), bool) or frame.get("index") != index
                or frame.get("current") is not (index == 0)
                or not isinstance(words, list) or len(words) != expected_words
                or ("comment" in frame and (
                    not isinstance(frame.get("comment"), str) or not frame.get("comment")
                ))):
            return None, _error("INVALID_RESPONSE", f"{operation}: frame {index} is malformed")
        if (detail_error := _stack_address_details_error(
                frame.get("from_details"), str(frame.get("from")), f"{operation} frame {index} from")):
            return None, detail_error
        if (detail_error := _stack_address_details_error(
                frame.get("to_details"), str(frame.get("to")), f"{operation} frame {index} to")):
            return None, detail_error
        next_frame_addr = (_canonical_hex_to_int(frames[index + 1].get("addr"))
                           if index + 1 < len(frames)
                           and isinstance(frames[index + 1], dict) else None)
        should_have_size = next_frame_addr is not None and next_frame_addr > addr
        has_size = "next_stack_addr" in frame or "frame_size" in frame
        if has_size is not should_have_size or (
                has_size and not {"next_stack_addr", "frame_size"}.issubset(frame)):
            return None, _error(
                "INVALID_RESPONSE", f"{operation}: frame {index} size metadata has an invalid shape"
            )
        if has_size:
            next_addr = _canonical_hex_to_int(frame.get("next_stack_addr"))
            frame_size = _canonical_hex_to_int(frame.get("frame_size"))
            if (next_addr is None or frame_size is None or next_addr <= addr
                    or next_addr != next_frame_addr or next_addr - addr != frame_size):
                return None, _error(
                    "INVALID_RESPONSE", f"{operation}: frame {index} size metadata is inconsistent"
                )
        for word_index, word in enumerate(words):
            expected_addr = addr + word_index * 8
            word_required = {"addr", "value", "ok"}
            word_optional = {"details"}
            word_error = _object_shape_error(
                word, word_required, word_optional, operation,
                f"frame {index} stack word {word_index}",
            )
            if word_error:
                return None, word_error
            assert isinstance(word, dict)
            if (expected_addr > MAX_X64_ADDRESS
                    or word.get("addr") != _hex(expected_addr)
                    or _canonical_hex_to_int(word.get("value")) is None
                    or not isinstance(word.get("ok"), bool)):
                return None, _error(
                    "INVALID_RESPONSE", f"{operation}: frame {index} stack word {word_index} is malformed"
                )
            if word["ok"] is True:
                if "details" not in word:
                    return None, _error(
                        "INVALID_RESPONSE",
                        f"{operation}: successful frame {index} stack word {word_index} lacks details",
                    )
                if (detail_error := _stack_address_details_error(
                        word.get("details"), str(word.get("value")),
                        f"{operation} frame {index} stack word {word_index}")):
                    return None, detail_error
            elif "details" in word:
                return None, _error(
                    "INVALID_RESPONSE",
                    f"{operation}: failed frame {index} stack word {word_index} contains details",
                )
    return data, None


def _instruction_is_return(instruction: dict[str, Any]) -> bool:
    return instruction.get("decoded") is True \
        and str(instruction.get("mnemonic") or "").casefold() in {"ret", "retn", "retf"}


def _structured_instruction_target(instruction: dict[str, Any]) -> tuple[
        str | None, str | None, list[str]]:
    if instruction.get("decoded") is not True \
            or not (instruction.get("call") is True or instruction.get("branch") is True):
        return None, None, []
    if instruction.get("has_branch_target"):
        target = _addr_to_int(instruction.get("branch_target"))
        return (_hex(target), "branch_target", []) if target is not None else (None, None, [])

    operands = instruction.get("operands", [])
    operand = operands[0] if operands and isinstance(operands[0], dict) else None
    if operand is None:
        return None, None, []
    if operand.get("type") == "memory":
        read = operand.get("read")
        if isinstance(read, dict) and read.get("scalar_available") is True:
            scalar = _addr_to_int(read.get("scalar_value"))
            if scalar is not None:
                return _hex(scalar), "operand_memory_scalar", []
        limitation = read.get("limitation") if isinstance(read, dict) else None
        return None, None, [
            limitation if isinstance(limitation, str)
            else "indirect memory target scalar is unavailable"
        ]
    value = _addr_to_int(operand.get("value"))
    if value is None or value == 0:
        return None, None, []
    return (
        _hex(value),
        "operand_value",
        ["indirect register/operand target is a dynamic debugger snapshot"],
    )


def _structured_instruction_references(instruction: dict[str, Any]) -> list[dict[str, str]]:
    if instruction.get("decoded") is not True:
        return []
    if str(instruction.get("mnemonic") or "").casefold() == "lea":
        return []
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
        "effective_address_class": "dynamic_snapshot",
        "expression": memory.get("expression") or memory.get("text"),
        "size": memory.get("size"),
        "reference_eligible": False,
        "reference_limitation": (
            "The bridge does not identify static versus register-derived addressing; "
            "the effective address is a runtime snapshot and was not promoted to a static reference."
        ),
    }
    if str(instruction.get("mnemonic") or "").casefold() == "lea":
        result["instruction_access"] = "address_calculation"
        result["limitation"] = "LEA does not dereference memory; bridge read enrichment was ignored."
    else:
        result["instruction_access"] = "memory_operand"
        result["read"] = memory.get("read")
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
        "call": instruction.get("call") if decoded else None,
        "branch": instruction.get("branch") if decoded else None,
        "branch_kind": instruction.get("branch_kind") if decoded else "unavailable",
        "operands": instruction.get("operands") if decoded else [],
        "immediate": instruction.get("immediate") if decoded else None,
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


def _invalid_resolver_failure(source: str, message: str) -> dict[str, str]:
    return {"source": source, "code": "INVALID_RESPONSE", "message": message}


def _exact_label_checked(result: dict[str, Any], target: str) -> tuple[
        str | None, dict[str, str] | None]:
    return _exact_metadata_text_checked(result, target, "label", "get_label")


def _exact_comment_checked(result: dict[str, Any], target: str) -> tuple[
        str | None, dict[str, str] | None]:
    return _exact_metadata_text_checked(result, target, "comment", "get_comment")


def _exact_metadata_text_checked(
        result: dict[str, Any], target: str, field: str, command: str,
        ) -> tuple[str | None, dict[str, str] | None]:
    source = f"{command}:{target}"
    data = result.get("data") if isinstance(result, dict) else None
    if isinstance(data, dict):
        shape_error = _object_shape_error(
            data, {"addr", field, "ok"}, set(), command, f"{field} lookup",
        )
        if shape_error:
            return None, _invalid_resolver_failure(
                source, f"{field} resolver returned an invalid producer shape",
            )
        address = _canonical_hex_to_int(data.get("addr"))
        value = data.get(field)
        inner_ok = data.get("ok")
        if (address != _canonical_hex_to_int(target) or data.get("addr") != target
                or not isinstance(value, str) or not isinstance(inner_ok, bool)
                or inner_ok != bool(value)):
            return None, _invalid_resolver_failure(
                source, f"{field} resolver returned malformed or unbound data",
            )
        if inner_ok is False:
            if result.get("ok") is True:
                return None, None
            error = result.get("error") if isinstance(result.get("error"), dict) else {}
            if (str(error.get("code")) == "COMMAND_FAILED"
                    and str(error.get("message")) == "Bridge command failed"):
                return None, None
            return None, _resolver_failure(source, result)
        if result.get("ok") is not True:
            return None, _resolver_failure(source, result)
        return value, None
    if result.get("ok") is not True:
        return None, _resolver_failure(source, result)
    return None, _invalid_resolver_failure(source, f"{field} resolver returned no data object")


def _exact_module_checked(result: dict[str, Any], target: str) -> tuple[
        dict[str, Any] | None, dict[str, str] | None]:
    source = f"get_module_info:{target}"
    if result.get("ok") is not True:
        error = result.get("error") if isinstance(result.get("error"), dict) else {}
        if str(error.get("code")) == "NOT_FOUND":
            return None, None
        return None, _resolver_failure(source, result)
    data, data_error = _module_info_data_checked(result, source, requested_addr=target)
    if data_error:
        return None, _invalid_resolver_failure(
            source, "module resolver returned malformed or unbound metadata",
        )
    return data, None


def _exact_symbols_checked(result: dict[str, Any], module: dict[str, Any]) -> tuple[
        list[dict[str, Any]] | None, dict[str, str] | None]:
    module_base = str(module.get("base"))
    source = f"get_symbols:{module_base}"
    symbols, symbols_error = _symbols_response_checked(result, module, source)
    if symbols_error:
        if result.get("ok") is not True:
            return None, _resolver_failure(source, result)
        return None, _invalid_resolver_failure(
            source, "symbol resolver returned malformed or unbound metadata",
        )
    return symbols, None


def _resolve_exact_target_name(bridge: BridgeCall, target: str,
                               cache: dict[str, Any] | None = None) -> tuple[
                                   str | None, str | None, list[dict[str, str]]]:
    cache = cache if cache is not None else {}
    target_value = _canonical_hex_to_int(target)
    if target_value is None:
        return None, None, [_invalid_resolver_failure(
            f"exact_target:{target}", "exact target is not a canonical bridge address",
        )]
    target = _hex(target_value)
    target_cache = cache.setdefault("targets", {})
    if target in target_cache:
        return target_cache[target]

    failures: list[dict[str, str]] = []
    label_result = get_label(bridge, target)
    label, label_failure = _exact_label_checked(label_result, target)
    if label_failure:
        failures.append(label_failure)
    if label and not failures:
        resolved = (label, "get_label", failures)
        target_cache[target] = resolved
        return resolved

    module_result = get_module_info(bridge, addr=target)
    module_data, module_failure = _exact_module_checked(module_result, target)
    if module_failure:
        failures.append(module_failure)
    if module_data is None:
        resolved = (None, None, failures)
        target_cache[target] = resolved
        return resolved

    module_base = str(module_data["base"])
    symbol_cache = cache.setdefault("symbols", {})
    if module_base not in symbol_cache:
        symbols_result = get_symbols(bridge, module_base)
        symbols, symbol_failure = _exact_symbols_checked(symbols_result, module_data)
        symbol_cache[module_base] = {
            "symbols": symbols,
            "failures": [symbol_failure] if symbol_failure else [],
        }
    cached_symbols = symbol_cache[module_base]
    failures.extend(cached_symbols["failures"])
    symbols = cached_symbols["symbols"]
    if isinstance(symbols, list):
        exact = [symbol for symbol in symbols if isinstance(symbol, dict)
                 and symbol.get("address") == target and _pick_name(symbol, "symbol")]
        if exact and not failures:
            exact.sort(key=lambda symbol: (
                _pick_name(symbol, "symbol").casefold(), _pick_name(symbol, "symbol")
            ))
            resolved = (_pick_name(exact[0], "symbol"), "get_symbols_exact_address", failures)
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


def _describe_value_checked(bridge: BridgeCall, value: Any,
                            decode_string: bool = True) -> tuple[
                                dict[str, Any], list[dict[str, str]]]:
    addr = _addr_to_int(value)
    if addr is None:
        return {"value": str(value)}, []

    text = _hex(addr)
    result: dict[str, Any] = {"value": text}
    failures: list[dict[str, str]] = []
    module, module_failures = _resolve_module_for_evidence_checked(bridge, text)
    failures.extend(module_failures)
    module_display = _build_module_display(module)
    if module_display:
        result["module"] = module_display

    page, page_failures = _resolve_page_for_evidence_checked(bridge, text)
    failures.extend(page_failures)
    executable_page = False
    if page:
        executable_page = _is_executable_page(page)
        result["page"] = {
            "base": page.get("base"),
            "protect": _protect_text(page.get("protect")),
            "info": page.get("info") or "",
        }

    if decode_string and page and _is_readable_page(page) and not executable_page:
        page_base = _addr_to_int(page.get("base")) if page else None
        page_size = _addr_to_int(page.get("size")) if page else None
        available = (page_base + page_size - addr) if page_base is not None and page_size is not None else 512
        read_size = min(512, MAX_MEMORY_CHUNK, max(0, available))
        if read_size:
            raw, read_error = _read_memory_bytes_checked(
                bridge, addr, read_size, f"describe value string probe at {text}",
            )
            if read_error:
                failures.append(_resolver_failure(f"read_memory:string_probe:{text}", read_error))
        else:
            raw = None
    else:
        raw = None
    if raw:
        decoded = _decode_string_from_bytes(raw, strict=True)
        if decoded:
            encoding, text_value = decoded
            result["string"] = text_value[:300]
            result["encoding"] = encoding
    return result, failures


def _describe_value(bridge: BridgeCall, value: Any, decode_string: bool = True) -> dict[str, Any]:
    result, _ = _describe_value_checked(bridge, value, decode_string)
    return result


def _current_call_args_data(
        bridge: BridgeCall, stack_args: int, context: dict[str, Any],
        ) -> tuple[
        dict[str, Any] | None, dict[str, Any] | None, list[str], list[str]]:
    failed_sources: list[str] = []
    warnings: list[str] = []

    def record_optional_failures(failures: list[dict[str, str]]) -> None:
        for failure in failures:
            failed_sources.append(f"{failure['source']}:{failure['code']}")
            warnings.append(
                f"Optional source failed: {failure['source']} ({failure['code']}): {failure['message']}"
            )

    regs_r = get_registers(bridge)
    regs_d, regs_error = _current_registers_response_checked(
        regs_r, context, "current call arguments registers",
    )
    if regs_error:
        return None, regs_error, [], []
    assert regs_d is not None

    ip = str(regs_d.get("rip") or regs_d.get("eip"))
    instruction: dict[str, Any] | None = None
    target = None
    is_call_site = False
    disasm_r = disassemble(bridge, str(ip), count=1)
    instrs, disasm_error = _disassembly_response_checked(
        disasm_r, ip, 1, "current call arguments disassembly",
    )
    if disasm_error:
        return None, disasm_error, [], []
    assert instrs is not None
    ins = instrs[0]
    assert isinstance(ins, dict)
    instruction = _slim_instruction_fact(ins)
    is_call_site = ins["decoded"] is True and ins["call"] is True
    if is_call_site:
        target_value, target_method, target_limitations = _structured_instruction_target(ins)
        warnings.extend(target_limitations)
        if target_value is not None:
            target, value_failures = _describe_value_checked(
                bridge, target_value, decode_string=False,
            )
            record_optional_failures(value_failures)
            target["method"] = target_method
            name, name_source, resolver_failures = _resolve_exact_target_name(bridge, target_value, {})
            if name:
                target["name"] = name
                target["name_source"] = name_source
            if resolver_failures:
                target["resolution_errors"] = resolver_failures
                record_optional_failures(resolver_failures)
                warnings.append("Call target name resolution was incomplete; the structured target address is retained.")
        else:
            warnings.append("Indirect call target is unavailable from structured operands; no text fallback was used.")

    args: dict[str, Any] = {}
    for reg_name in ("rcx", "rdx", "r8", "r9"):
        if regs_d.get(reg_name) is not None:
            described, value_failures = _describe_value_checked(bridge, regs_d.get(reg_name))
            args[reg_name] = described
            record_optional_failures(value_failures)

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
                failure = _resolver_failure(
                    f"read_memory:stack_arg_{idx + 5}:{_hex(rsp + offset)}", read_error,
                )
                record_optional_failures([failure])
                value = None
            else:
                assert raw is not None
                value = _hex(int.from_bytes(raw, "little"))
            described_value = None
            if value:
                described_value, value_failures = _describe_value_checked(bridge, value)
                record_optional_failures(value_failures)
            stack.append({
                "index": idx + 5,
                "addr": _hex(rsp + offset),
                "value": described_value,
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


def _xref_summary(bridge: BridgeCall, raw_xrefs: list[Any], limit: int) -> tuple[
        list[dict[str, Any]], list[dict[str, str]]]:
    result: list[dict[str, Any]] = []
    failures: list[dict[str, str]] = []
    for index, xref in enumerate(raw_xrefs):
        if (not isinstance(xref, dict) or _addr_to_int(xref.get("addr")) is None
                or not isinstance(xref.get("type", "unknown"), str)):
            failures.append({
                "source": f"get_xrefs:item:{index}",
                "code": "INVALID_RESPONSE",
                "message": "xref entry is malformed",
            })
            continue
        x_addr = _hex(_addr_to_int(xref["addr"]) or 0)
        entry = {"addr": x_addr, "type": xref.get("type", "unknown")}
        mod, module_failures = _resolve_module_for_evidence_checked(bridge, x_addr)
        failures.extend(module_failures)
        module_display = _build_module_display(mod)
        if module_display:
            entry["module"] = module_display
        result.append(entry)
        if len(result) >= limit:
            break
    return result, failures


def _symbol_bounds_for_addr_checked(bridge: BridgeCall, addr: str) -> tuple[
        dict[str, Any] | None, list[dict[str, str]]]:
    target = _canonical_hex_to_int(addr)
    module, module_failures = _resolve_module_for_checked(bridge, addr)
    failures = [{"source": source, "code": "SOURCE_FAILED", "message": "module resolver source failed"}
                for source in module_failures]
    if target is None or not module or not module.get("base"):
        return None, failures

    syms_r = get_symbols(bridge, str(module["base"]))
    source = f"get_symbols:{module['base']}"
    raw_symbols, symbols_error = _symbols_response_checked(syms_r, module, source)
    if symbols_error:
        failures.append(_resolver_failure(source, symbols_error))
        return None, failures
    assert raw_symbols is not None

    symbols: list[tuple[int, dict[str, Any]]] = []
    for sym in raw_symbols:
        if not isinstance(sym, dict):
            continue
        sym_addr = _canonical_hex_to_int(sym.get("address"))
        name = _pick_name(sym, "symbol")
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
        "symbol": _pick_name(start_sym, "symbol"),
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
        raw, read_error = _read_memory_bytes_checked(
            bridge, addr, 8, f"{phase} watched memory at {addr}",
        )
        if read_error is None and raw is not None:
            snap[addr] = _bytes_to_hex(raw)
        else:
            snap[addr] = None
            code = read_error.get("error", {}).get("code") \
                if isinstance(read_error, dict) and isinstance(read_error.get("error"), dict) else "UNKNOWN_ERROR"
            failed_sources.append(f"read_memory:{phase}:{addr}:{code}")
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
    bp_data, bp_error = _breakpoints_response_checked(bp_r, "read stop-reason breakpoints")
    if bp_error:
        code = bp_error.get("error", {}).get("code") \
            if isinstance(bp_error.get("error"), dict) else "INVALID_RESPONSE"
        return None, [f"get_breakpoints:stop_reason:{code}"]
    assert bp_data is not None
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
    bp_data, bp_error = _breakpoints_response_checked(bp_r, "list breakpoints")
    return bp_data if bp_error is None and bp_data is not None else []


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
        instrs, disasm_error = _disassembly_response_checked(
            disasm_r, ip, 1, "stop reason disassembly",
        )
        if disasm_error is None and instrs:
            instruction = instrs[0]
    if isinstance(instruction, dict) and instruction.get("decoded") is True \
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
    bp_data, bp_error = _breakpoints_response_checked(bp_r, "find breakpoint")
    if bp_error or bp_data is None:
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
