from __future__ import annotations

from typing import Any, Callable

from bridge_commands import BridgeCall

from .analysis import _analyze_function, _current_call_args, _module_summary
from .common import _error
from .discover import _search, _strings, _symbols
from .examine import _examine, _info, _stack, _xrefs
from .modify import _breakpoint, _patch, _set, _undo
from .movement import _go_to, _run, _step_into, _step_out, _step_over
from .query import _comments, _evaluate, _labels
from .state import _pause, _state, _status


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
