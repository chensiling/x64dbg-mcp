from __future__ import annotations

from .common import *

def _set(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    name = _str_arg(args, "name")
    value = _str_arg(args, "value")
    if not name or not value:
        return _error("MISSING_PARAM", "set requires name and value")

    reg_name = name.lower()

    # Get old value
    old_val = None
    if reg_name in ("eip", "rip"):
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            old_val = regs_d.get("rip") or regs_d.get("eip")
    else:
        regs_r = get_registers(bridge, name=name)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            old_val = regs_d.get("value")

    set_r = set_register(bridge, reg_name, value)
    if not set_r.get("ok"):
        return _remap_bridge_error(set_r, f"set {reg_name}")

    # Get new value
    new_val = None
    if reg_name in ("eip", "rip"):
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            new_val = regs_d.get("rip") or regs_d.get("eip")
    else:
        regs_r = get_registers(bridge, name=name)
        regs_d = _raw_data(regs_r)
        if isinstance(regs_d, dict):
            new_val = regs_d.get("value")

    summary = f"Set {name}: {old_val} → {new_val}"
    return _ok(summary, name=name, old=old_val, new=new_val)


def _patch(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    instruction = _str_arg(args, "instruction")
    raw_bytes = _str_arg(args, "bytes")
    nop_count = _str_arg(args, "nop_count")

    if not addr:
        return _error("MISSING_PARAM", "patch requires addr")
    if not instruction and not raw_bytes and not nop_count:
        return _error("MISSING_PARAM", "patch requires instruction, bytes, or nop_count")

    # Determine what to write
    if nop_count:
        np = _int_arg(args, "nop_count", 1, 1, 64)
        patch_bytes = b"\x90" * np
        old_bytes = _read_memory_bytes(bridge, addr, size=np)
        if old_bytes is None:
            return _error("READ_FAILED", f"Cannot read original bytes at {addr}")
        if (err := _write_memory_checked(bridge, addr, patch_bytes, "patch nop")):
            return err
        _save_undo(addr, _bytes_to_hex(old_bytes))
        new_r = read_memory(bridge, addr, size=np)
        new_d = _raw_data(new_r)
        summary = f"Patched {addr}: wrote {np} NOP(s)"
        return _ok(summary, addr=addr, nop_count=np,
                   old_bytes=_bytes_to_hex(old_bytes),
                   new_bytes=new_d.get("data") if isinstance(new_d, dict) else _bytes_to_hex(patch_bytes),
                   remaining_undos=len(_undo_history))

    if instruction:
        asm_r = assemble(bridge, addr, instruction, write=False)
        asm_d = _raw_data(asm_r)
        if not isinstance(asm_d, dict) or not asm_d.get("ok"):
            return _error("ASSEMBLE_FAILED",
                          f"Cannot assemble '{instruction}': {asm_d.get('error') if isinstance(asm_d, dict) else 'unknown'}",
                          addr=addr, instruction=instruction)
        patch_bytes = _hex_to_bytes(str(asm_d.get("bytes", "")))
        if not patch_bytes:
            return _error("ASSEMBLE_FAILED", f"Cannot assemble '{instruction}': no bytes returned",
                          addr=addr, instruction=instruction)
        old_bytes = _read_memory_bytes(bridge, addr, size=len(patch_bytes))
        if old_bytes is None:
            return _error("READ_FAILED", f"Cannot read original bytes at {addr}")
        if (err := _write_memory_checked(bridge, addr, patch_bytes, "patch instruction")):
            return err
        _save_undo(addr, _bytes_to_hex(old_bytes))
        summary = f"Patched {addr}: {instruction}"
        return _ok(summary, addr=addr, instruction=instruction,
                   old_bytes=_bytes_to_hex(old_bytes),
                   new_bytes=_bytes_to_hex(patch_bytes),
                   assembler_ok=True,
                   remaining_undos=len(_undo_history))

    if raw_bytes:
        patch_bytes = _hex_to_bytes(raw_bytes)
        if not patch_bytes:
            return _error("INVALID_PARAM", "bytes must be even-length hex")
        old_bytes = _read_memory_bytes(bridge, addr, size=len(patch_bytes))
        if old_bytes is None:
            return _error("READ_FAILED", f"Cannot read original bytes at {addr}")
        if (err := _write_memory_checked(bridge, addr, patch_bytes, "patch bytes")):
            return err
        _save_undo(addr, _bytes_to_hex(old_bytes))
        summary = f"Patched {addr}: wrote bytes"
        return _ok(summary, addr=addr,
                   old_bytes=_bytes_to_hex(old_bytes),
                   new_bytes=_bytes_to_hex(patch_bytes),
                   remaining_undos=len(_undo_history))

    return _error("UNKNOWN", "patch: unknown error")


def _undo(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr") or None
    entry = _pop_undo(addr)
    if not entry:
        return _error("NOTHING_TO_UNDO", "No patches to undo" + (f" at {addr}" if addr else ""))
    addr_restore = entry["addr"]
    old_bytes = str(entry["bytes"])
    restore_bytes = _hex_to_bytes(old_bytes)
    if restore_bytes is None:
        return _error("PARSE_ERROR", "Stored undo bytes are not valid hex", restored_addr=addr_restore)
    if (err := _write_memory_checked(bridge, addr_restore, restore_bytes, "undo")):
        return err
    remaining = len(_undo_history)
    summary = f"Undo: restored {addr_restore} ({remaining} undos remaining)"
    return _ok(summary, restored_addr=addr_restore,
               restored_bytes=_bytes_to_hex(restore_bytes),
               restored_size=len(restore_bytes),
               remaining_undos=remaining)


def _breakpoint(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    action = _str_arg(args, "action")
    if action != "list":
        if (err := _require_paused(bridge)):
            return err
    addr = _str_arg(args, "addr")
    bp_type = _str_arg(args, "type", "normal")
    condition = _str_arg(args, "condition")
    conditions = args.get("conditions")
    op = _str_arg(args, "op", "and")
    hw_type = _str_arg(args, "hw_type", "execute")
    hw_size = _str_arg(args, "hw_size", "dword")

    if action == "list":
        bps = _breakpoint_summary_items(bridge)
        return _ok(f"{len(bps)} breakpoint(s)", breakpoints=bps)

    if action == "clear_all":
        before = _breakpoint_summary_items(bridge)
        clear_r = cmd_exec(bridge, "bpc")
        if not clear_r.get("ok"):
            return _remap_bridge_error(clear_r, "clear all breakpoints")
        clear_d = _raw_data(clear_r)
        if isinstance(clear_d, dict) and clear_d.get("ok") is False:
            return _error("COMMAND_FAILED", "clear all breakpoints: x64dbg bpc command failed")
        after = _breakpoint_summary_items(bridge)
        if after:
            return _error("COMMAND_FAILED",
                          f"clear all breakpoints: {len(after)} breakpoint(s) remain",
                          before=before, breakpoints=after)
        return _ok("All breakpoints cleared",
                   cleared=len(before),
                   breakpoints=[],
                   command="bpc")

    if not addr:
        return _error("MISSING_PARAM", f"breakpoint {action} requires addr")

    if action == "set":
        set_r = set_breakpoint(bridge, addr, bp_type=bp_type, hw_type=hw_type, hw_size=hw_size)
        if not set_r.get("ok"):
            return _remap_bridge_error(set_r, f"set breakpoint at {addr}")
        if conditions and isinstance(conditions, list) and len(conditions) > 0:
            expr = _build_break_condition_expr("", conditions, op)
            if isinstance(expr, dict):
                return expr
            cond_r = set_breakpoint_condition(bridge, addr, expr, bp_type=bp_type)
            if not cond_r.get("ok"):
                return _remap_bridge_error(cond_r, f"set breakpoint condition at {addr}")
        elif condition:
            cond_r = set_breakpoint_condition(bridge, addr, condition, bp_type=bp_type)
            if not cond_r.get("ok"):
                return _remap_bridge_error(cond_r, f"set breakpoint condition at {addr}")
        # Verify
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        found = None
        if isinstance(bp_data, list):
            for b in bp_data:
                if isinstance(b, dict) and b.get("address") == addr:
                    found = {"addr": b.get("address"), "enabled": b.get("enabled"),
                             "type": b.get("type"), "condition": b.get("break_condition")}
                    break
        return _ok(f"Breakpoint set at {addr}", addr=addr, breakpoint=found)

    elif action == "delete":
        del_r = delete_breakpoint(bridge, addr)
        if not del_r.get("ok"):
            return _remap_bridge_error(del_r, f"delete breakpoint at {addr}")
        return _ok(f"Breakpoint deleted at {addr}", addr=addr, deleted=True)

    elif action == "toggle":
        toggle_r = toggle_breakpoint(bridge, addr)
        if not toggle_r.get("ok"):
            return _remap_bridge_error(toggle_r, f"toggle breakpoint at {addr}")
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        found = None
        if isinstance(bp_data, list):
            for b in bp_data:
                if isinstance(b, dict) and b.get("address") == addr:
                    found = {"addr": b.get("address"), "enabled": b.get("enabled")}
                    break
        return _ok(f"Breakpoint toggled at {addr}",
                   addr=addr,
                   enabled=found.get("enabled") if found else None)

    elif action == "condition":
        expr = _build_break_condition_expr(condition, conditions, op)
        if isinstance(expr, dict):
            return expr
        cond_set_r = set_breakpoint_condition(bridge, addr, expr, bp_type=bp_type)
        if not cond_set_r.get("ok"):
            return _remap_bridge_error(cond_set_r, f"set breakpoint condition at {addr}")
        # Verify
        cond_r = get_breakpoint_condition(bridge, addr, bp_type=bp_type)
        cond_d = _raw_data(cond_r)
        final_condition = cond_d.get("condition") if isinstance(cond_d, dict) else expr
        return _ok(f"Condition set at {addr}",
                   addr=addr,
                   condition=final_condition,
                   verified=final_condition)

    return _error("INVALID_ACTION", f"Unknown breakpoint action: {action}")
