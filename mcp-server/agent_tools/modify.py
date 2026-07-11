from __future__ import annotations

from .common import *


def _canonical_value(value: Any) -> str | None:
    parsed = _addr_to_int(value)
    return _hex(parsed) if parsed is not None else None


def _verification(requested: Any, observed: Any, matched: bool, method: str,
                  **details: Any) -> dict[str, Any]:
    return {
        "requested": requested,
        "observed": observed,
        "method": method,
        "matched": matched,
        **details,
    }


def _read_register_value(bridge: BridgeCall, name: str) -> tuple[str | None, dict[str, Any] | None]:
    if name in ("eip", "rip"):
        result = get_registers(bridge)
        data = _raw_data(result)
        raw_value = data.get("rip") or data.get("eip") if isinstance(data, dict) else None
    else:
        result = get_registers(bridge, name=name)
        data = _raw_data(result)
        raw_value = data.get("value") if isinstance(data, dict) else None
    if not result.get("ok"):
        return None, _remap_bridge_error(result, f"read register {name}")
    value = _canonical_value(raw_value)
    if value is None:
        return None, _error("INVALID_RESPONSE", f"read register {name}: bridge returned no canonical value",
                            observed=raw_value)
    return value, None


def _evaluate_expression_value(bridge: BridgeCall, expression: str) -> tuple[str | None, dict[str, Any] | None]:
    result = evaluate(bridge, expression)
    data = _raw_data(result)
    if not result.get("ok"):
        return None, _expression_failure(result, expression, f"evaluate '{expression}'")
    if isinstance(data, dict) and data.get("success") is False:
        return None, _expression_failure(result, expression, f"evaluate '{expression}'")
    if not isinstance(data, dict) or data.get("success") is not True:
        return None, _error("INVALID_RESPONSE", "evaluate returned no success marker", expression=expression)
    value = _canonical_value(data.get("value"))
    if value is None:
        return None, _error("INVALID_RESPONSE", "evaluate returned a non-canonical value",
                            expression=expression, observed=data.get("value"))
    return value, None


def _set(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    name = _str_arg(args, "name")
    value = _str_arg(args, "value")
    if not name or not value:
        return _error("MISSING_PARAM", "set requires name and value")
    if (err := _require_paused(bridge)):
        return err

    reg_name = name.lower()
    expected, error = _evaluate_expression_value(bridge, value)
    if error:
        return error
    before, error = _read_register_value(bridge, reg_name)
    if error:
        return error

    command = set_register(bridge, reg_name, value)
    observed, read_error = _read_register_value(bridge, reg_name)
    command_ok = command.get("ok") is True
    matched = command_ok and read_error is None and _addresses_equal(observed, expected)
    verification = _verification(
        {"name": reg_name, "expression": value, "value": expected},
        observed,
        matched,
        "get_registers",
        before=before,
        command_ok=command_ok,
    )
    if matched:
        summary = f"Set {name}: {before} -> {observed}"
        return _ok(summary, name=reg_name, old=before, new=observed, verification=verification)

    rollback: dict[str, Any] = {"attempted": False, "matched": True, "observed": observed}
    changed = observed is None or not _addresses_equal(observed, before)
    if changed:
        rollback["attempted"] = True
        rollback_command = set_register(bridge, reg_name, before or "")
        rollback_observed, rollback_error = _read_register_value(bridge, reg_name)
        rollback.update({
            "command_ok": rollback_command.get("ok") is True,
            "observed": rollback_observed,
            "matched": rollback_error is None and _addresses_equal(rollback_observed, before),
        })
    verification["rollback"] = rollback
    partial = changed and not rollback["matched"]
    code = "MUTATION_FAILED" if not command_ok else "VERIFICATION_FAILED"
    message = f"set {reg_name} failed independent readback verification"
    if read_error:
        message += ": register readback failed"
    return _mutation_error(
        code,
        message,
        verification,
        partial=partial,
        warnings=["Register state may have changed despite the failed command."] if partial else [],
        name=reg_name,
        before=before,
        expected=expected,
        observed=observed,
        bridge_error=command.get("error"),
        readback_error=read_error.get("error") if read_error else None,
    )


def _read_patch_bytes(bridge: BridgeCall, addr: str, size: int,
                      operation: str) -> tuple[bytes | None, dict[str, Any] | None]:
    result = read_memory(bridge, addr, size=size)
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    raw = _hex_to_bytes(str(data.get("data", ""))) if isinstance(data, dict) else None
    if raw is None or len(raw) != size:
        return None, _error(
            "INVALID_RESPONSE",
            f"{operation}: expected {size} byte(s) from readback",
            observed_size=len(raw) if raw is not None else None,
        )
    return raw, None


def _memory_rollback(bridge: BridgeCall, addr: str, original: bytes) -> dict[str, Any]:
    command = write_memory(bridge, addr, _bytes_to_hex(original))
    observed, read_error = _read_patch_bytes(bridge, addr, len(original), "rollback readback")
    matched = read_error is None and observed == original
    return {
        "attempted": True,
        "command_ok": command.get("ok") is True,
        "observed": _bytes_to_hex(observed) if observed is not None else None,
        "matched": matched,
        "error": command.get("error") if not command.get("ok") else (
            read_error.get("error") if read_error else None
        ),
    }


def _apply_patch(bridge: BridgeCall, addr: str, patch_bytes: bytes,
                 *, summary: str, result_data: dict[str, Any],
                 target: dict[str, str]) -> dict[str, Any]:
    before, error = _read_patch_bytes(bridge, addr, len(patch_bytes), "snapshot original bytes")
    if error:
        return error
    assert before is not None

    command = write_memory(bridge, addr, _bytes_to_hex(patch_bytes))
    observed, read_error = _read_patch_bytes(bridge, addr, len(patch_bytes), "patch readback")
    command_ok = command.get("ok") is True
    matched = command_ok and read_error is None and observed == patch_bytes
    verification = _verification(
        {"addr": addr, "bytes": _bytes_to_hex(patch_bytes)},
        _bytes_to_hex(observed) if observed is not None else None,
        matched,
        "read_memory",
        before=_bytes_to_hex(before),
        command_ok=command_ok,
    )
    if matched:
        _save_undo(addr, _bytes_to_hex(before), target)
        return _ok(
            summary,
            addr=addr,
            old_bytes=_bytes_to_hex(before),
            new_bytes=_bytes_to_hex(observed),
            remaining_undos=len(_undo_history),
            verification=verification,
            **result_data,
        )

    changed = observed is None or observed != before
    rollback = (
        _memory_rollback(bridge, addr, before)
        if changed
        else {"attempted": False, "matched": True, "observed": _bytes_to_hex(before)}
    )
    verification["rollback"] = rollback
    partial = changed and not rollback.get("matched", False)
    if partial:
        _save_undo(addr, _bytes_to_hex(before), target)
    code = "WRITE_FAILED" if not command_ok else "VERIFICATION_FAILED"
    return _mutation_error(
        code,
        f"Patch at {addr} failed independent readback verification",
        verification,
        partial=partial,
        warnings=["Patch may be partially applied; a recovery undo entry was retained."] if partial else [],
        addr=addr,
        old_bytes=_bytes_to_hex(before),
        expected_bytes=_bytes_to_hex(patch_bytes),
        observed_bytes=_bytes_to_hex(observed) if observed is not None else None,
        remaining_undos=len(_undo_history),
        bridge_error=command.get("error"),
        readback_error=read_error.get("error") if read_error else None,
        **result_data,
    )


def _patch(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    addr = _str_arg(args, "addr")
    instruction = _str_arg(args, "instruction")
    raw_bytes = _str_arg(args, "bytes")
    has_nop_count = "nop_count" in args
    if not addr:
        return _error("MISSING_PARAM", "patch requires addr")

    supplied = int(bool(instruction)) + int(bool(raw_bytes)) + int(has_nop_count)
    if supplied == 0:
        return _error("MISSING_PARAM", "patch requires exactly one of instruction, bytes, or nop_count")
    if supplied != 1:
        return _error("INVALID_PARAM", "patch accepts exactly one of instruction, bytes, or nop_count")
    if (err := _require_paused(bridge)):
        return err
    target, target_error = _read_target_identity(bridge)
    if target_error:
        return target_error
    assert target is not None

    if has_nop_count:
        count = _int_arg(args, "nop_count", 1, 1, 64)
        return _apply_patch(
            bridge,
            addr,
            b"\x90" * count,
            summary=f"Patched {addr}: wrote {count} NOP(s)",
            result_data={"nop_count": count},
            target=target,
        )

    if instruction:
        assembled = assemble(bridge, addr, instruction, write=False)
        assembled_data = _raw_data(assembled)
        if not assembled.get("ok"):
            return _remap_bridge_error(assembled, f"assemble '{instruction}'")
        if not isinstance(assembled_data, dict) or assembled_data.get("ok") is False:
            return _error(
                "ASSEMBLE_FAILED",
                f"Cannot assemble '{instruction}'",
                addr=addr,
                assembler=assembled_data,
            )
        patch_bytes = _hex_to_bytes(str(assembled_data.get("bytes", "")))
        if not patch_bytes:
            return _error("ASSEMBLE_FAILED", f"Cannot assemble '{instruction}': no bytes returned", addr=addr)
        return _apply_patch(
            bridge,
            addr,
            patch_bytes,
            summary=f"Patched {addr}: {instruction}",
            result_data={"instruction": instruction, "assembler_ok": True},
            target=target,
        )

    patch_bytes = _hex_to_bytes(raw_bytes)
    if not patch_bytes:
        return _error("INVALID_PARAM", "bytes must be non-empty even-length hexadecimal data")
    return _apply_patch(
        bridge,
        addr,
        patch_bytes,
        summary=f"Patched {addr}: wrote bytes",
        result_data={},
        target=target,
    )


def _undo(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    addr = _str_arg(args, "addr") or None
    if (err := _require_paused(bridge)):
        return err
    target, target_error = _read_target_identity(bridge)
    if target_error:
        return target_error
    assert target is not None
    found = _peek_undo(addr, target)
    if not found:
        stale = _peek_undo(addr)
        if stale:
            return _error(
                "UNDO_TARGET_MISMATCH",
                "Undo entry belongs to a different debugger target and was retained",
                current_target=target,
                stored_target=stale[1].get("target"),
                addr=addr,
                remaining_undos=len(_undo_history),
            )
        return _error("NOTHING_TO_UNDO", "No patches to undo" + (f" at {addr}" if addr else ""))
    index, entry = found
    restore_addr = str(entry["addr"])
    restore_bytes = _hex_to_bytes(str(entry["bytes"]))
    if restore_bytes is None:
        return _error("INVALID_UNDO_ENTRY", "Stored undo bytes are not valid hex", restored_addr=restore_addr)

    before, read_error = _read_patch_bytes(bridge, restore_addr, len(restore_bytes), "undo snapshot")
    if read_error:
        return read_error
    assert before is not None
    command = write_memory(bridge, restore_addr, _bytes_to_hex(restore_bytes))
    observed, verify_error = _read_patch_bytes(bridge, restore_addr, len(restore_bytes), "undo readback")
    command_ok = command.get("ok") is True
    matched = command_ok and verify_error is None and observed == restore_bytes
    verification = _verification(
        {"addr": restore_addr, "bytes": _bytes_to_hex(restore_bytes)},
        _bytes_to_hex(observed) if observed is not None else None,
        matched,
        "read_memory",
        before=_bytes_to_hex(before),
        command_ok=command_ok,
    )
    if matched:
        if not _remove_undo(index, entry):
            return _mutation_error(
                "UNDO_HISTORY_CHANGED",
                "Memory was restored but the undo history changed concurrently",
                verification,
                partial=True,
                restored_addr=restore_addr,
            )
        remaining = len(_undo_history)
        return _ok(
            f"Undo: restored {restore_addr} ({remaining} undos remaining)",
            restored_addr=restore_addr,
            restored_bytes=_bytes_to_hex(restore_bytes),
            restored_size=len(restore_bytes),
            remaining_undos=remaining,
            verification=verification,
        )

    changed = observed is None or observed != before
    rollback = (
        _memory_rollback(bridge, restore_addr, before)
        if changed
        else {"attempted": False, "matched": True, "observed": _bytes_to_hex(before)}
    )
    verification["rollback"] = rollback
    partial = changed and not rollback.get("matched", False)
    return _mutation_error(
        "UNDO_FAILED" if not command_ok else "VERIFICATION_FAILED",
        f"Undo at {restore_addr} failed independent readback verification; history was retained",
        verification,
        partial=partial,
        warnings=["Memory may be partially restored; the undo entry remains available."] if partial else [],
        restored_addr=restore_addr,
        expected_bytes=_bytes_to_hex(restore_bytes),
        observed_bytes=_bytes_to_hex(observed) if observed is not None else None,
        remaining_undos=len(_undo_history),
        bridge_error=command.get("error"),
        readback_error=verify_error.get("error") if verify_error else None,
    )


def _get_breakpoints_checked(bridge: BridgeCall, operation: str) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    result = get_breakpoints(bridge)
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if not isinstance(data, list):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no breakpoint list")
    return [item for item in data if isinstance(item, dict)], None


def _find_breakpoint_in(items: list[dict[str, Any]], addr: str,
                        bp_type: str | None = None) -> dict[str, Any] | None:
    for item in items:
        if _addresses_equal(item.get("address"), addr) and (bp_type is None or item.get("type") == bp_type):
            return item
    return None


_BREAKPOINT_FIELDS = (
    "enabled", "active", "singleshoot", "name", "module", "slot", "type", "type_ex",
    "hw_size", "hit_count", "fast_resume", "silent", "break_condition", "log_text",
    "log_condition", "command_text", "command_condition",
)
_HW_TYPE_BY_TYPE_EX = {"0x0": "access", "0x1": "write", "0x2": "execute"}
_HW_SIZE_BY_VALUE = {"0x0": "byte", "0x1": "word", "0x2": "dword", "0x3": "qword"}
_UNSUPPORTED_RESTORE_DEFAULTS = {
    "singleshoot": False,
    "name": "",
    "hit_count": "0x0",
    "fast_resume": False,
    "silent": False,
    "log_text": "",
    "log_condition": "",
    "command_text": "",
    "command_condition": "",
}


def _canonical_breakpoint_scalar(value: Any) -> Any:
    canonical = _canonical_value(value)
    return canonical if canonical is not None else value


def _breakpoint_view(item: dict[str, Any] | None) -> dict[str, Any] | None:
    if not item:
        return None
    address = _canonical_value(item.get("address")) or item.get("address")
    view: dict[str, Any] = {"addr": address}
    for field in _BREAKPOINT_FIELDS:
        if field in item:
            value = item[field]
            if field in {"slot", "type_ex", "hw_size", "hit_count"}:
                value = _canonical_breakpoint_scalar(value)
            view[field] = value
    condition = item.get("break_condition", item.get("condition", ""))
    view["condition"] = condition
    if view.get("type") == "hardware":
        raw_type = str(view.get("type_ex") or "").lower()
        raw_size = str(view.get("hw_size") or "").lower()
        view["hw_type"] = item.get("hw_type") or _HW_TYPE_BY_TYPE_EX.get(raw_type)
        view["hw_size_name"] = item.get("hw_size_name") or _HW_SIZE_BY_VALUE.get(raw_size)
    return view


def _breakpoint_diff(expected: dict[str, Any], observed: dict[str, Any] | None) -> dict[str, Any]:
    if observed is None:
        return {"breakpoint": {"expected": expected, "observed": None}}
    differences: dict[str, Any] = {}
    for field, expected_value in expected.items():
        if field == "addr":
            equal = _addresses_equal(expected_value, observed.get(field))
        else:
            equal = observed.get(field) == expected_value
        if not equal:
            differences[field] = {"expected": expected_value, "observed": observed.get(field)}
    return differences


def _unsupported_restore_fields(snapshot: dict[str, Any]) -> list[str]:
    unsupported = []
    for field, default in _UNSUPPORTED_RESTORE_DEFAULTS.items():
        if field in snapshot and snapshot.get(field) != default:
            unsupported.append(field)
    return unsupported


def _breakpoint_collection_diff(expected_items: list[dict[str, Any]],
                                observed_items: list[dict[str, Any]]) -> list[dict[str, Any]]:
    differences: list[dict[str, Any]] = []
    matched_observed: set[int] = set()
    for expected_item in expected_items:
        expected = _breakpoint_view(expected_item) or {}
        observed = next(
            (
                item for item in observed_items
                if _addresses_equal(item.get("address"), expected.get("addr"))
                and item.get("type") == expected.get("type")
            ),
            None,
        )
        if observed is not None:
            matched_observed.add(id(observed))
        item_diff = _breakpoint_diff(expected, _breakpoint_view(observed))
        if item_diff:
            differences.append({"addr": expected.get("addr"), "differences": item_diff})
    for observed in observed_items:
        if id(observed) not in matched_observed:
            differences.append({"unexpected": _breakpoint_view(observed)})
    return differences


def _breakpoint_request_diff(observed: dict[str, Any] | None, *, addr: str,
                             bp_type: str, condition: str,
                             hw_type: str, hw_size: str) -> dict[str, Any]:
    expected: dict[str, Any] = {
        "addr": addr,
        "enabled": True,
        "type": bp_type,
        "condition": condition,
    }
    if bp_type == "hardware":
        expected["hw_type"] = hw_type
        expected["hw_size_name"] = hw_size
    return _breakpoint_diff(expected, observed)


def _validate_condition(bridge: BridgeCall, expression: str) -> dict[str, Any] | None:
    _, error = _evaluate_expression_value(bridge, expression)
    return error


def _read_condition(bridge: BridgeCall, addr: str, bp_type: str) -> tuple[str | None, dict[str, Any] | None]:
    result = get_breakpoint_condition(bridge, addr, bp_type=bp_type)
    if not result.get("ok"):
        return None, _remap_bridge_error(result, f"read breakpoint condition at {addr}")
    data = _raw_data(result)
    if not isinstance(data, dict) or not isinstance(data.get("condition"), str):
        return None, _error("INVALID_RESPONSE", f"read breakpoint condition at {addr}: missing condition")
    return data["condition"], None


def _restore_breakpoint(bridge: BridgeCall, snapshot: dict[str, Any]) -> dict[str, Any]:
    expected = _breakpoint_view(snapshot)
    addr = str(expected.get("addr")) if expected else None
    bp_type = str(expected.get("type") or "normal") if expected else "normal"
    if not addr:
        return {"attempted": True, "matched": False, "error": "snapshot address is invalid"}
    hw_type = str(expected.get("hw_type") or "execute")
    hw_size = str(expected.get("hw_size_name") or "dword")
    command = set_breakpoint(bridge, addr, bp_type=bp_type, hw_type=hw_type, hw_size=hw_size)
    condition = str(snapshot.get("break_condition") or "")
    condition_command = None
    if command.get("ok") and condition:
        condition_command = set_breakpoint_condition(bridge, addr, condition, bp_type=bp_type)
    toggle_command = None
    if command.get("ok") and snapshot.get("enabled") is False:
        toggle_command = toggle_breakpoint(bridge, addr)
    items, error = _get_breakpoints_checked(bridge, "verify breakpoint rollback")
    observed = _find_breakpoint_in(items or [], addr, bp_type)
    observed_view = _breakpoint_view(observed)
    differences = _breakpoint_diff(expected or {}, observed_view)
    unsupported = _unsupported_restore_fields(expected or {})
    matched = error is None and not differences and not unsupported
    return {
        "attempted": True,
        "command_ok": command.get("ok") is True
        and (condition_command is None or condition_command.get("ok") is True)
        and (toggle_command is None or toggle_command.get("ok") is True),
        "observed": observed_view,
        "matched": matched,
        "differences": differences,
        "unsupported_fields": unsupported,
        "partial": bool(differences or unsupported or error),
        "error": command.get("error") if not command.get("ok") else (
            condition_command.get("error") if condition_command and not condition_command.get("ok") else (
                toggle_command.get("error") if toggle_command and not toggle_command.get("ok") else (
                    error.get("error") if error else None
                )
            )
        ),
    }


def _delete_new_breakpoint_rollback(bridge: BridgeCall, addr: str,
                                    bp_type: str) -> dict[str, Any]:
    command = delete_breakpoint(bridge, addr)
    items, error = _get_breakpoints_checked(bridge, "verify breakpoint rollback")
    observed = _find_breakpoint_in(items or [], addr, bp_type)
    return {
        "attempted": True,
        "command_ok": command.get("ok") is True,
        "observed": _breakpoint_view(observed),
        "matched": error is None and observed is None,
        "error": command.get("error") if not command.get("ok") else (error.get("error") if error else None),
    }


def _breakpoint(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    action = _str_arg(args, "action")
    if action not in {"set", "delete", "toggle", "list", "condition", "clear_all"}:
        return _error("INVALID_ACTION", f"Unknown breakpoint action: {action}")

    if action == "list":
        items, error = _get_breakpoints_checked(bridge, "list breakpoints")
        if error:
            return error
        views = [_breakpoint_view(item) for item in items or []]
        return _ok(f"{len(views)} breakpoint(s)", breakpoints=views)

    addr = _str_arg(args, "addr")
    if action != "clear_all" and not addr:
        return _error("MISSING_PARAM", f"breakpoint {action} requires addr")
    bp_type = _str_arg(args, "type", "normal")
    condition = _str_arg(args, "condition")
    conditions = args.get("conditions")
    op = _str_arg(args, "op", "and")
    hw_type = _str_arg(args, "hw_type", "execute")
    hw_size = _str_arg(args, "hw_size", "dword")

    expression = None
    if action == "condition" or (action == "set" and (condition or conditions)):
        expression = _build_break_condition_expr(condition, conditions, op)
        if isinstance(expression, dict):
            return expression

    if (err := _require_paused(bridge)):
        return err
    if expression and (error := _validate_condition(bridge, expression)):
        return error

    before_items, error = _get_breakpoints_checked(bridge, f"snapshot before breakpoint {action}")
    if error:
        return error
    assert before_items is not None

    if action == "clear_all":
        command = cmd_exec(bridge, "bpc")
        after_items, read_error = _get_breakpoints_checked(bridge, "verify clear all breakpoints")
        matched = command.get("ok") is True and read_error is None and not after_items
        verification = _verification(
            {"action": "clear_all", "count": len(before_items)},
            {"remaining": len(after_items) if after_items is not None else None},
            matched,
            "get_breakpoints",
            command_ok=command.get("ok") is True,
        )
        if matched:
            return _ok("All breakpoints cleared", cleared=len(before_items), breakpoints=[],
                       command="bpc", verification=verification)
        remaining_addresses = {
            _canonical_value(item.get("address")) for item in (after_items or [])
        }
        rollbacks = [
            _restore_breakpoint(bridge, item)
            for item in before_items
            if _canonical_value(item.get("address")) not in remaining_addresses
        ]
        restored_items, restored_error = _get_breakpoints_checked(bridge, "verify clear all rollback")
        collection_differences = _breakpoint_collection_diff(before_items, restored_items or [])
        rollback_matched = (
            restored_error is None
            and not collection_differences
            and all(item.get("matched") for item in rollbacks)
        )
        unsupported = sorted({
            field for item in rollbacks for field in item.get("unsupported_fields", [])
        })
        verification["rollback"] = {
            "attempted": bool(rollbacks),
            "matched": rollback_matched,
            "items": rollbacks,
            "differences": collection_differences,
            "unsupported_fields": unsupported,
        }
        partial = bool(after_items != before_items) and (
            not rollback_matched or bool(unsupported)
        )
        return _mutation_error(
            "BREAKPOINT_FAILED" if not command.get("ok") else "VERIFICATION_FAILED",
            "clear all breakpoints failed independent readback verification",
            verification,
            partial=partial,
            warnings=[f"Unsupported breakpoint restoration field: {field}" for field in unsupported],
            before=[_breakpoint_view(item) for item in before_items],
            observed=[_breakpoint_view(item) for item in (restored_items or after_items or [])],
        )

    before = _find_breakpoint_in(before_items, addr, bp_type)

    if action == "set":
        if before is not None:
            return _error("ALREADY_EXISTS", f"Breakpoint already exists at {addr}", breakpoint=_breakpoint_view(before))
        command = set_breakpoint(bridge, addr, bp_type=bp_type, hw_type=hw_type, hw_size=hw_size)
        condition_command = None
        if command.get("ok") and expression:
            condition_command = set_breakpoint_condition(bridge, addr, expression, bp_type=bp_type)
        after_items, read_error = _get_breakpoints_checked(bridge, f"verify breakpoint set at {addr}")
        observed = _find_breakpoint_in(after_items or [], addr, bp_type)
        observed_view = _breakpoint_view(observed)
        command_ok = command.get("ok") is True and (
            condition_command is None or condition_command.get("ok") is True
        )
        differences = _breakpoint_request_diff(
            observed_view,
            addr=addr,
            bp_type=bp_type,
            condition=expression or "",
            hw_type=hw_type,
            hw_size=hw_size,
        )
        matched = command_ok and read_error is None and not differences
        requested = {"action": "set", "addr": addr, "type": bp_type, "condition": expression or ""}
        if bp_type == "hardware":
            requested.update({"hw_type": hw_type, "hw_size": hw_size})
        verification = _verification(
            requested,
            observed_view,
            matched,
            "get_breakpoints",
            command_ok=command_ok,
            differences=differences,
        )
        if matched:
            return _ok(f"Breakpoint set at {addr}", addr=addr, breakpoint=observed_view,
                       verification=verification)
        rollback = _delete_new_breakpoint_rollback(bridge, addr, bp_type) if (
            observed or command.get("ok") or read_error
        ) else {
            "attempted": False, "matched": True, "observed": None
        }
        verification["rollback"] = rollback
        return _mutation_error(
            "BREAKPOINT_FAILED" if not command_ok else "VERIFICATION_FAILED",
            f"Breakpoint set at {addr} failed independent readback verification",
            verification,
            partial=not rollback.get("matched", False),
            addr=addr,
            breakpoint=observed_view,
            bridge_error=(condition_command or command).get("error") if not command_ok else None,
            readback_error=read_error.get("error") if read_error else None,
        )

    if before is None:
        return _error("NOT_FOUND", f"Breakpoint not found at {addr}")

    if action == "delete":
        command = delete_breakpoint(bridge, addr)
        after_items, read_error = _get_breakpoints_checked(bridge, f"verify breakpoint delete at {addr}")
        observed = _find_breakpoint_in(after_items or [], addr, bp_type)
        matched = command.get("ok") is True and read_error is None and observed is None
        verification = _verification(
            {"action": "delete", "addr": addr, "type": bp_type},
            _breakpoint_view(observed),
            matched,
            "get_breakpoints",
            before=_breakpoint_view(before),
            command_ok=command.get("ok") is True,
        )
        if matched:
            return _ok(f"Breakpoint deleted at {addr}", addr=addr, deleted=True, verification=verification)
        changed = observed is None
        rollback = _restore_breakpoint(bridge, before) if changed else {
            "attempted": False, "matched": True, "observed": _breakpoint_view(observed)
        }
        verification["rollback"] = rollback
        return _mutation_error(
            "BREAKPOINT_FAILED" if not command.get("ok") else "VERIFICATION_FAILED",
            f"Breakpoint delete at {addr} failed independent readback verification",
            verification,
            partial=changed and (
                not rollback.get("matched", False) or rollback.get("partial", False)
            ),
            warnings=[
                f"Unsupported breakpoint restoration field: {field}"
                for field in rollback.get("unsupported_fields", [])
            ],
            addr=addr,
            observed=_breakpoint_view(observed),
        )

    if action == "toggle":
        before_enabled = before.get("enabled") is True
        expected_enabled = not before_enabled
        before_view = _breakpoint_view(before) or {}
        expected_view = deepcopy(before_view)
        expected_view["enabled"] = expected_enabled
        command = toggle_breakpoint(bridge, addr)
        after_items, read_error = _get_breakpoints_checked(bridge, f"verify breakpoint toggle at {addr}")
        observed = _find_breakpoint_in(after_items or [], addr, bp_type)
        observed_view = _breakpoint_view(observed)
        observed_enabled = observed.get("enabled") if observed else None
        differences = _breakpoint_diff(expected_view, observed_view)
        matched = command.get("ok") is True and read_error is None and not differences
        verification = _verification(
            {"action": "toggle", "breakpoint": expected_view},
            observed_view,
            matched,
            "get_breakpoints",
            before=before_view,
            command_ok=command.get("ok") is True,
            differences=differences,
        )
        if matched:
            return _ok(f"Breakpoint toggled at {addr}", addr=addr, enabled=observed_enabled,
                       verification=verification)
        unknown_after = read_error is not None or observed is None
        changed = observed is not None and bool(_breakpoint_diff(before_view, observed_view))
        if changed and observed_enabled is not before_enabled:
            rollback_command = toggle_breakpoint(bridge, addr)
            rollback_items, rollback_error = _get_breakpoints_checked(bridge, "verify breakpoint toggle rollback")
            rollback_observed = _find_breakpoint_in(rollback_items or [], addr, bp_type)
            rollback_view = _breakpoint_view(rollback_observed)
            rollback_differences = _breakpoint_diff(before_view, rollback_view)
            rollback = {
                "attempted": True,
                "command_ok": rollback_command.get("ok") is True,
                "observed": rollback_view,
                "matched": rollback_error is None and not rollback_differences,
                "differences": rollback_differences,
            }
        elif changed:
            rollback_differences = _breakpoint_diff(before_view, observed_view)
            rollback = {
                "attempted": False,
                "matched": False,
                "observed": observed_view,
                "differences": rollback_differences,
                "unsupported_fields": list(rollback_differences),
            }
        else:
            rollback = {"attempted": False, "matched": not unknown_after, "observed": observed_view}
        verification["rollback"] = rollback
        return _mutation_error(
            "BREAKPOINT_FAILED" if not command.get("ok") else "VERIFICATION_FAILED",
            f"Breakpoint toggle at {addr} failed independent readback verification",
            verification,
            partial=unknown_after or (changed and not rollback.get("matched", False)),
            addr=addr,
            enabled=observed_enabled,
        )

    assert action == "condition" and expression is not None
    before_view = _breakpoint_view(before) or {}
    before_condition, condition_error = _read_condition(bridge, addr, bp_type)
    if condition_error:
        return condition_error
    command = set_breakpoint_condition(bridge, addr, expression, bp_type=bp_type)
    observed_condition, read_error = _read_condition(bridge, addr, bp_type)
    after_items, list_error = _get_breakpoints_checked(bridge, f"verify breakpoint condition at {addr}")
    observed = _find_breakpoint_in(after_items or [], addr, bp_type)
    observed_view = _breakpoint_view(observed)
    expected_view = deepcopy(before_view)
    expected_view["break_condition"] = expression
    expected_view["condition"] = expression
    differences = _breakpoint_diff(expected_view, observed_view)
    matched = (
        command.get("ok") is True
        and read_error is None
        and list_error is None
        and observed_condition == expression
        and not differences
    )
    verification = _verification(
        {"action": "condition", "breakpoint": expected_view},
        observed_view,
        matched,
        "get_breakpoint_condition+get_breakpoints",
        before=before_view,
        command_ok=command.get("ok") is True,
        differences=differences,
    )
    if matched:
        return _ok(f"Condition set at {addr}", addr=addr, condition=observed_condition,
                   verification=verification)

    changed = (
        observed_condition is None
        or observed_condition != before_condition
        or bool(_breakpoint_diff(before_view, observed_view))
    )
    if changed:
        if before_condition:
            rollback_command = set_breakpoint_condition(bridge, addr, before_condition, bp_type=bp_type)
        else:
            rollback_command = clear_breakpoint_condition(bridge, addr, bp_type=bp_type)
        rollback_observed, rollback_error = _read_condition(bridge, addr, bp_type)
        rollback_items, rollback_list_error = _get_breakpoints_checked(
            bridge, "verify breakpoint condition rollback"
        )
        rollback_bp = _find_breakpoint_in(rollback_items or [], addr, bp_type)
        rollback_view = _breakpoint_view(rollback_bp)
        rollback_differences = _breakpoint_diff(before_view, rollback_view)
        rollback = {
            "attempted": True,
            "command_ok": rollback_command.get("ok") is True,
            "observed": rollback_view,
            "matched": rollback_error is None and rollback_list_error is None
            and rollback_observed == before_condition and not rollback_differences,
            "differences": rollback_differences,
        }
    else:
        rollback = {"attempted": False, "matched": True, "observed": observed_view}
    verification["rollback"] = rollback
    return _mutation_error(
        "BREAKPOINT_FAILED" if not command.get("ok") else "VERIFICATION_FAILED",
        f"Breakpoint condition at {addr} failed independent readback verification",
        verification,
        partial=changed and not rollback.get("matched", False),
        addr=addr,
        condition=observed_condition,
    )
