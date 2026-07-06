from __future__ import annotations

from .common import *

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
