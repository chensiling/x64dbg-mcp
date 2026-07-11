from __future__ import annotations

from .common import *

def _evaluate(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    expression = _str_arg(args, "expression")
    if not expression:
        return _error("MISSING_PARAM", "evaluate requires expression")
    r = evaluate(bridge, expression)
    if not r.get("ok"):
        bridge_error = r.get("error") if isinstance(r.get("error"), dict) else {}
        code = str(bridge_error.get("code") or "INVALID_EXPRESSION")
        if code in {"COMMAND_FAILED", "BRIDGE_ERROR", "UNKNOWN_ERROR"}:
            code = "INVALID_EXPRESSION"
        message = str(bridge_error.get("message") or f"Invalid x64dbg expression: {expression}")
        return _error(code, message, expression=expression, bridge_error=bridge_error)
    d = _raw_data(r)
    if not isinstance(d, dict) or d.get("success") is not True:
        return _error("INVALID_EXPRESSION", f"Invalid x64dbg expression: {expression}", expression=expression)
    value_int = _addr_to_int(d.get("value"))
    if value_int is None:
        return _error("INVALID_RESPONSE", "evaluate returned a non-canonical value", expression=expression,
                      observed=d.get("value"))
    value = _hex(value_int)
    return _ok(f"{expression} = {value}", expression=expression, value=value, decimal=str(value_int))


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
