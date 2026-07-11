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
        return _expression_failure(r, expression, f"evaluate '{expression}'")
    d = _raw_data(r)
    if isinstance(d, dict) and d.get("success") is False:
        return _expression_failure(r, expression, f"evaluate '{expression}'")
    if not isinstance(d, dict) or d.get("success") is not True:
        return _error("INVALID_RESPONSE", "evaluate returned no success marker", expression=expression)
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
    labels_list, collection_error = _require_list_payload(r, "labels", "labels")
    if collection_error:
        return collection_error
    assert labels_list is not None
    return _ok(f"{len(labels_list)} label(s)", labels=labels_list)


def _comments(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    r = enum_comments(bridge)
    comments_list, collection_error = _require_list_payload(r, "comments", "comments")
    if collection_error:
        return collection_error
    assert comments_list is not None
    return _ok(f"{len(comments_list)} comment(s)", comments=comments_list)
