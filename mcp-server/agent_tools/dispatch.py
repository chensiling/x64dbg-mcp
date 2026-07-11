from __future__ import annotations

from copy import deepcopy
from typing import Any, Callable

from bridge_commands import BridgeCall

from .analysis import _analyze_function, _current_call_args, _module_summary
from .common import (
    AgentToolError,
    _error,
    _finalize_tool_result,
    _parse_address,
    _parse_quantity,
)
from .definitions import AGENT_TOOL_DEFINITIONS
from .discover import _search, _strings, _symbols
from .examine import _examine, _info, _stack, _xrefs
from .modify import _breakpoint, _patch, _set, _undo
from .movement import _go_to, _run, _step_into, _step_out, _step_over
from .query import _comments, _evaluate, _labels
from .state import _pause, _state, _status


_DEFINITIONS_BY_NAME = {definition["name"]: definition for definition in AGENT_TOOL_DEFINITIONS}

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


def _capturing_bridge(bridge_call: BridgeCall, context: dict[str, Any]) -> BridgeCall:
    def call(command: str, params: dict[str, Any] | None = None) -> dict[str, Any]:
        result = bridge_call(command, params)
        if isinstance(result, dict):
            candidate = result.get("context")
            data = result.get("data")
            if not isinstance(candidate, dict) and isinstance(data, dict):
                candidate = data.get("context")
            if command == "get_debug_state" and isinstance(data, dict):
                candidate = dict(data)
                state = candidate.pop("state", None)
                if state is not None:
                    candidate["state_after"] = state
                    candidate.setdefault("state_before", state)
            if isinstance(candidate, dict):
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
        requested, effective = _normalize_arguments(name, arguments)
        context: dict[str, Any] = {}
        tracked_bridge = _capturing_bridge(bridge_call, context)
        result = handler(effective, tracked_bridge)
        if not context:
            context_result = tracked_bridge("get_debug_state", None)
            if not context_result.get("ok"):
                result["limitations"] = {
                    "warnings": ["Target context could not be collected."],
                    "failed_sources": ["get_debug_state"],
                    "partial": True,
                    "truncated": False,
                    "has_more": False,
                    "cursor": None,
                }
        return _finalize_tool_result(name, requested, effective, result, context)
    except AgentToolError as exc:
        requested = deepcopy(arguments) if isinstance(arguments, dict) else {}
        result = _error(exc.code, exc.message, **exc.details)
        return _finalize_tool_result(name, requested, requested, result)
