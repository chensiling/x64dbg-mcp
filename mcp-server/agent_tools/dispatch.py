from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

from bridge_commands import BridgeCall
from jsonschema import Draft202012Validator

from .analysis import _analyze_function, _current_call_args, _module_summary
from .common import (
    AgentToolError,
    MAX_SCAN_PATTERN_BYTES,
    MAX_SCAN_QUERY_CHARS,
    _error,
    _finalize_tool_result,
    _hex_to_bytes,
    _parse_address,
    _parse_quantity,
    _require_debug_state_payload,
)
from .definitions import AGENT_TOOL_DEFINITIONS
from .discover import _search, _strings, _symbols
from .examine import _examine, _info, _stack, _xrefs
from .modify import _breakpoint, _patch, _set, _undo
from .movement import _go_to, _run, _step_into, _step_out, _step_over
from .query import _comments, _evaluate, _labels
from .state import _pause, _state, _status


_DEFINITIONS_BY_NAME = {definition["name"]: definition for definition in AGENT_TOOL_DEFINITIONS}
_INPUT_VALIDATORS = {
    name: Draft202012Validator(definition["inputSchema"])
    for name, definition in _DEFINITIONS_BY_NAME.items()
}

_QUANTITY_LIMITS: dict[tuple[str, str], tuple[int, int]] = {
    ("pause", "timeout_ms"): (0, 60000),
    ("state", "disasm_count"): (1, 64),
    ("state", "stack_frames"): (1, 32),
    ("run", "timeout_ms"): (0, 600000),
    ("examine", "size"): (1, 4096),
    ("stack", "count"): (1, 128),
    ("module_summary", "count"): (1, 100),
    ("analyze_function", "count"): (1, 200),
    ("current_call_args", "stack_args"): (0, 16),
    ("patch", "nop_count"): (1, 64),
    ("search", "count"): (1, 100),
    ("strings", "size"): (0, 1024 * 1024 * 1024),
    ("strings", "min_length"): (1, 256),
    ("strings", "count"): (1, 500),
}


def _normalize_arguments(name: str, arguments: dict[str, Any] | None) -> tuple[dict[str, Any], dict[str, Any]]:
    if arguments is None:
        requested: dict[str, Any] = {}
    elif isinstance(arguments, dict):
        requested = deepcopy(arguments)
    else:
        raise AgentToolError("INVALID_PARAM", "tool arguments must be a JSON object")

    definition = _DEFINITIONS_BY_NAME.get(name)
    if definition is None:
        return requested, deepcopy(requested)

    schema = definition["inputSchema"]
    properties = schema.get("properties", {})
    unknown = sorted(set(requested) - set(properties))
    if unknown:
        raise AgentToolError(
            "INVALID_PARAM",
            f"Unknown parameter(s) for {name}: {', '.join(unknown)}",
            unknown_parameters=unknown,
        )
    for required in schema.get("required", []):
        if required not in requested:
            raise AgentToolError("MISSING_PARAM", f"{name} requires {required}", parameter=required)

    effective = deepcopy(requested)
    for key, value in requested.items():
        prop = properties.get(key)
        if not isinstance(prop, dict):
            continue
        expected_type = prop.get("type")
        if key == "addr":
            effective[key] = _parse_address(value, "addr")
        elif expected_type == "string" and not isinstance(value, str):
            raise AgentToolError("INVALID_PARAM", f"{key} must be a string", parameter=key, value=value)
        if expected_type == "boolean":
            if not isinstance(value, bool):
                raise AgentToolError("INVALID_PARAM", f"{key} must be a JSON boolean",
                                     parameter=key, value=value)
            effective[key] = value
        elif expected_type == "array":
            if not isinstance(value, list):
                raise AgentToolError("INVALID_PARAM", f"{key} must be an array", parameter=key, value=value)
            item_schema = prop.get("items", {})
            if key != "watch_addrs" and item_schema.get("type") == "string" and any(
                not isinstance(item, str) for item in value
            ):
                raise AgentToolError("INVALID_PARAM", f"{key} must contain only strings", parameter=key, value=value)

        allowed = prop.get("enum")
        if isinstance(allowed, list) and value not in allowed:
            raise AgentToolError(
                "INVALID_PARAM",
                f"{key} must be one of: {', '.join(str(item) for item in allowed)}",
                parameter=key,
                value=value,
            )

    if "watch_addrs" in effective:
        effective["watch_addrs"] = [
            _parse_address(value, f"watch_addrs[{index}]")
            for index, value in enumerate(effective["watch_addrs"])
        ]

    for (tool_name, parameter), (minimum, maximum) in _QUANTITY_LIMITS.items():
        if tool_name == name and parameter in effective:
            parsed = _parse_quantity(effective[parameter], parameter, minimum, maximum)
            effective[parameter] = str(parsed)

    return requested, effective


def _validate_public_arguments(name: str, arguments: dict[str, Any] | None) -> None:
    if arguments is None:
        candidate: Any = {}
    else:
        candidate = arguments
    if not isinstance(candidate, dict):
        raise AgentToolError("INVALID_PARAM", "tool arguments must be a JSON object")

    validator = _INPUT_VALIDATORS[name]
    errors = sorted(
        validator.iter_errors(candidate),
        key=lambda item: (tuple(str(part) for part in item.absolute_path), item.message),
    )
    if not errors:
        return

    def descendants(error: Any):
        yield error
        for child in error.context:
            yield from descendants(child)

    address_error = next((
        error for error in errors
        if error.absolute_path
        and str(error.absolute_path[0]) in {"addr", "watch_addrs"}
    ), None)
    resource_error = None
    if name == "search" and isinstance(candidate.get("pattern"), str):
        pattern = candidate["pattern"]
        if candidate.get("find") == "string" and len(pattern) > MAX_SCAN_QUERY_CHARS:
            resource_error = next((error for error in errors if list(error.absolute_path) == ["pattern"]), None)
        elif candidate.get("find") == "bytes":
            decoded = _hex_to_bytes(pattern)
            if decoded is not None and len(decoded) > MAX_SCAN_PATTERN_BYTES:
                resource_error = next((error for error in errors if list(error.absolute_path) == ["pattern"]), None)

    required_error = next((
        nested
        for error in errors
        for nested in descendants(error)
        if nested.validator == "required"
    ), None)
    first = address_error or resource_error or required_error or errors[0]
    path = ".".join(str(part) for part in first.absolute_path)
    details: dict[str, Any] = {
        "validation_error": first.message,
        "schema_path": "/".join(str(part) for part in first.absolute_schema_path),
    }
    if path:
        details["parameter"] = path
    if address_error is not None:
        code = "INVALID_ADDRESS"
    elif resource_error is not None:
        code = "RESOURCE_LIMIT"
    elif required_error is not None:
        code = "MISSING_PARAM"
    else:
        code = "INVALID_PARAM"
    raise AgentToolError(
        code,
        f"Invalid arguments for {name}: {first.message}",
        **details,
    )


def _capturing_bridge(bridge_call: BridgeCall, context: dict[str, Any]) -> BridgeCall:
    def call(command: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        result = bridge_call(command, params)
        if isinstance(result, dict) and command == "get_debug_state":
            data, context_error = _require_debug_state_payload(result, "capture debugger context")
            if context_error is None and data is not None:
                candidate = dict(data)
                state = candidate.pop("state")
                candidate["state_after"] = state
                candidate.setdefault("state_before", state)
                initial_state = context.get("state_before", candidate.get("state_before"))
                context.update(candidate)
                if initial_state is not None:
                    context["state_before"] = initial_state
        return result

    return call


def make_agent_error(name: str, arguments: dict[str, Any] | None,
                     code: str, message: str, **details: Any) -> dict[str, Any]:
    requested = deepcopy(arguments) if isinstance(arguments, dict) else {}
    return _finalize_tool_result(name, requested, requested, _error(code, message, **details))


def execute_agent_tool(name: str, arguments: dict[str, Any] | None,
                       bridge_call: BridgeCall) -> dict[str, Any]:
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
        return make_agent_error(name, arguments, "UNKNOWN_TOOL", f"Unknown tool: {name}")

    try:
        _validate_public_arguments(name, arguments)
        requested, effective = _normalize_arguments(name, arguments)
        context: dict[str, Any] = {}
        tracked_bridge = _capturing_bridge(bridge_call, context)
        result = handler(effective, tracked_bridge)
        if not context:
            context_result = tracked_bridge("get_debug_state", None)
            _, context_error = _require_debug_state_payload(
                context_result, "collect final debugger context",
            )
            if context_error:
                result = context_error
        return _finalize_tool_result(name, requested, effective, result, context)
    except AgentToolError as exc:
        requested = deepcopy(arguments) if isinstance(arguments, dict) else {}
        result = _error(exc.code, exc.message, **exc.details)
        return _finalize_tool_result(name, requested, requested, result)
