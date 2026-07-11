from __future__ import annotations

from .common import *
from .state import _state


def _movement_ok(summary: str, mode: str, old_ip: str | None, ip: str | None,
                 state: str, stop_reason: dict[str, Any], *, target: str | None = None,
                 changed_regs: dict[str, Any] | None = None,
                 watched_memory: dict[str, Any] | None = None,
                 snapshot: dict[str, Any] | None = None, **extra: Any) -> dict[str, Any]:
    return _ok(
        summary,
        kind="movement",
        mode=mode,
        **{
            "from": old_ip,
            "to": ip,
            "target": target,
            "state": state,
            "stop_reason": stop_reason,
            "changed_regs": changed_regs or {},
            "watched_memory": watched_memory,
            "snapshot": snapshot,
            # Compatibility aliases retained for existing clients.
            "old_ip": old_ip,
            "ip": ip,
            **extra,
        },
    )


def _compact_snapshot(state: str, ip: str | None, module: str | None,
                      instruction: dict[str, Any] | None,
                      disasm: list[dict[str, Any]] | None = None) -> dict[str, Any]:
    return {
        "state": state,
        "ip": ip,
        "module": module,
        "instruction": instruction,
        "disasm": disasm,
    }


def _movement_breakpoints(bridge: BridgeCall, operation: str) -> tuple[list[dict[str, Any]] | None, dict[str, Any] | None]:
    result = get_breakpoints(bridge)
    if not result.get("ok"):
        return None, _remap_bridge_error(result, operation)
    data = _raw_data(result)
    if not isinstance(data, list):
        return None, _error("INVALID_RESPONSE", f"{operation}: bridge returned no breakpoint list")
    return [item for item in data if isinstance(item, dict)], None


def _movement_find_breakpoint(items: list[dict[str, Any]], addr: str) -> dict[str, Any] | None:
    return next(
        (item for item in items if item.get("type") == "normal" and _addresses_equal(item.get("address"), addr)),
        None,
    )


def _cleanup_go_to_breakpoint(bridge: BridgeCall, addr: str, *, created: bool,
                              toggled: bool) -> dict[str, Any]:
    if not created and not toggled:
        return {"attempted": False, "matched": True}
    command = delete_breakpoint(bridge, addr) if created else toggle_breakpoint(bridge, addr)
    items, error = _movement_breakpoints(bridge, "verify go_to breakpoint cleanup")
    observed = _movement_find_breakpoint(items or [], addr)
    matched = error is None and (observed is None if created else (
        observed is not None and observed.get("enabled") is False
    ))
    return {
        "attempted": True,
        "command_ok": command.get("ok") is True,
        "matched": matched,
        "observed": observed,
        "error": command.get("error") if not command.get("ok") else (
            error.get("error") if error else None
        ),
    }


def _step_and_report(args: dict[str, Any], bridge: BridgeCall,
                     step_fn, label: str) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    before_r = get_registers(bridge)
    if not before_r.get("ok"):
        return _remap_bridge_error(before_r, f"{label.lower()} register snapshot")
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        return _error("INVALID_RESPONSE", f"{label.lower()} register snapshot returned no register object")

    # Watch: snapshot memory before step
    has_watch = False
    watch_addrs_str: list[str] = []
    before_mem: dict[str, str | None] = {}
    watch_addrs = args.get("watch_addrs")
    if watch_addrs and isinstance(watch_addrs, list) and len(watch_addrs) > 0:
        watch_addrs_str = [str(a) for a in watch_addrs]
        has_watch = True
        before_mem = _snapshot_memory(bridge, watch_addrs_str)

    # Step
    step_r = step_fn(bridge)
    if not step_r.get("ok"):
        return _remap_bridge_error(step_r, label.lower())

    old_ip = before_d.get("rip") or before_d.get("eip")

    # Wait for the async step command to complete. x64dbg can briefly report
    # paused with the old RIP immediately after DbgCmdExec.
    wait_info = _wait_after_debug_command(bridge, old_ip=str(old_ip) if old_ip else None,
                                          timeout_ms=10000)
    st = str(wait_info.get("state") or "unknown")

    # Watch: snapshot memory after step
    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    # Get regs after
    after_d = wait_info.get("regs")
    if not isinstance(after_d, dict) or not after_d:
        after_d = _regs_data(bridge)

    # Diff
    changes = _changed_regs(before_d, after_d)
    ip = after_d.get("rip") or after_d.get("eip")
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [{
        "type": "step_wait",
        "polls": wait_info.get("polls"),
        "saw_running": wait_info.get("saw_running"),
        "timed_out": wait_info.get("timed_out"),
    }]
    if wait_info.get("did_not_advance"):
        warnings.append("Step command completed but instruction pointer did not advance.")
        findings.append({
            "type": "step_did_not_advance",
            "message": "RIP/EIP is unchanged after stepping; a breakpoint or debugger event may have re-stopped at the same address.",
        })
    if wait_info.get("timed_out"):
        warnings.append("Timed out waiting for step command to complete.")

    # Get current instruction
    instr = None
    module_display = None
    disasm_list = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=3 if _bool_arg(args, "include_disasm", True) else 1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                instr = {"addr": instrs[0].get("address"), "instr": instrs[0].get("instruction"),
                         "bytes": instrs[0].get("bytes_text")}
                if len(instrs) > 1:
                    disasm_list = [{"addr": i.get("address"), "instr": i.get("instruction"),
                                   "bytes": i.get("bytes_text")}
                                  for i in instrs if isinstance(i, dict)]

        module = _resolve_module_for(bridge, ip)
        module_display = _build_module_display(module)

    summary = f"{label}: {old_ip} → {ip}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    # A breakpoint enriches the movement result; it never replaces its shape.
    bp = _check_breakpoint_hit(bridge, str(ip) if ip else None)
    snapshot = _compact_snapshot(st, str(ip) if ip else None, module_display, instr, disasm_list)
    if bp and not wait_info.get("did_not_advance"):
        state_result = _state({}, bridge)
        if state_result.get("ok") and isinstance(state_result.get("data"), dict):
            snapshot = state_result["data"]

    mode = "step_into" if label == "Step into" else "step_over"
    return _movement_ok(
        summary,
        mode,
        str(old_ip) if old_ip else None,
        str(ip) if ip else None,
        st,
        {"type": "breakpoint", "message": "stopped at enabled breakpoint", "breakpoint": bp}
        if bp else _stop_reason(bridge, st, str(ip) if ip else None,
                                timed_out=bool(wait_info.get("timed_out"))),
        changed_regs=changes,
        watched_memory=watched,
        snapshot=snapshot,
        module=module_display,
        instruction=instr,
        disasm=disasm_list,
        **_workflow_fields(findings=findings, evidence=evidence, warnings=warnings),
    )


def _step_into(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    return _step_and_report(args, bridge, debug_step_in, "Step into")


def _step_over(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    return _step_and_report(args, bridge, debug_step_over, "Step over")


def _step_out(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    before_r = get_registers(bridge)
    if not before_r.get("ok"):
        return _remap_bridge_error(before_r, "step out register snapshot")
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        return _error("INVALID_RESPONSE", "step out register snapshot returned no register object")
    old_ip = before_d.get("rip") or before_d.get("eip")

    # Watch memory
    has_watch = False
    watch_addrs_str: list[str] = []
    before_mem: dict[str, str | None] = {}
    watch_addrs = args.get("watch_addrs")
    if watch_addrs and isinstance(watch_addrs, list) and len(watch_addrs) > 0:
        watch_addrs_str = [str(a) for a in watch_addrs]
        has_watch = True
        before_mem = _snapshot_memory(bridge, watch_addrs_str)

    step_r = debug_step_out(bridge)
    if not step_r.get("ok"):
        return _remap_bridge_error(step_r, "step out")

    wait_info = _wait_after_debug_command(bridge, old_ip=str(old_ip) if old_ip else None,
                                          timeout_ms=30000)
    st = str(wait_info.get("state") or "unknown")
    after_d = wait_info.get("regs")
    if not isinstance(after_d, dict) or not after_d:
        after_d = _regs_data(bridge)
    ip = after_d.get("rip") or after_d.get("eip")

    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [{
        "type": "step_out_wait",
        "polls": wait_info.get("polls"),
        "saw_running": wait_info.get("saw_running"),
        "timed_out": wait_info.get("timed_out"),
    }]

    stopped_at_ret = False
    executed_ret = False
    return_addr = None
    if st == "paused" and ip:
        ret_disasm_r = disassemble(bridge, str(ip), count=1)
        ret_disasm_d = _raw_data(ret_disasm_r)
        ret_instr = None
        if isinstance(ret_disasm_d, dict):
            instrs = ret_disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs and isinstance(instrs[0], dict):
                ret_instr = str(instrs[0].get("instruction") or "").strip().lower()
        if ret_instr and ret_instr.startswith("ret"):
            stopped_at_ret = True
            ret_eval = evaluate(bridge, "[rsp]" if "rsp" in after_d else "[esp]")
            ret_eval_d = _raw_data(ret_eval)
            if isinstance(ret_eval_d, dict):
                return_addr = ret_eval_d.get("value")
            evidence.append({"type": "step_out_ret", "ret_ip": ip, "return_addr": return_addr})

            ret_step_r = debug_step_in(bridge)
            if ret_step_r.get("ok"):
                ret_wait = _wait_after_debug_command(bridge, old_ip=str(ip), timeout_ms=10000)
                evidence.append({
                    "type": "step_out_execute_ret",
                    "polls": ret_wait.get("polls"),
                    "saw_running": ret_wait.get("saw_running"),
                    "timed_out": ret_wait.get("timed_out"),
                })
                st = str(ret_wait.get("state") or "unknown")
                final_regs = ret_wait.get("regs")
                if isinstance(final_regs, dict) and final_regs:
                    after_d = final_regs
                else:
                    after_d = _regs_data(bridge)
                ip = after_d.get("rip") or after_d.get("eip")
                executed_ret = True
                if ret_wait.get("timed_out"):
                    warnings.append("Timed out while executing RET during step_out.")
                if return_addr and ip and _addr_to_int(str(ip)) != _addr_to_int(str(return_addr)):
                    warnings.append(f"step_out executed RET but stopped at {ip}, not expected return address {return_addr}.")
                    findings.append({
                        "type": "step_out_unexpected_ip",
                        "message": "RET execution did not stop at the stack return address.",
                        "expected": return_addr,
                        "actual": ip,
                    })
            else:
                warnings.append("step_out stopped at RET but failed to execute RET to caller.")
                findings.append({
                    "type": "step_out_stopped_before_return",
                    "message": "Underlying StepOut stopped at RET and the follow-up RET step failed.",
                    "ret_ip": ip,
                    "return_addr": return_addr,
                })

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    changes = _changed_regs(before_d, after_d)

    instr = None
    module_display = None
    disasm_list = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=3 if _bool_arg(args, "include_disasm", True) else 1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                instr = {"addr": instrs[0].get("address"), "instr": instrs[0].get("instruction"),
                         "bytes": instrs[0].get("bytes_text")}
                if len(instrs) > 1:
                    disasm_list = [{"addr": i.get("address"), "instr": i.get("instruction"),
                                   "bytes": i.get("bytes_text")}
                                  for i in instrs if isinstance(i, dict)]
        module = _resolve_module_for(bridge, ip)
        module_display = _build_module_display(module)

    summary = f"Step out: {old_ip} → {ip}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    bp = _check_breakpoint_hit(bridge, str(ip) if ip else None)
    snapshot = _compact_snapshot(st, str(ip) if ip else None, module_display, instr, disasm_list)
    if bp:
        state_result = _state({}, bridge)
        if state_result.get("ok") and isinstance(state_result.get("data"), dict):
            snapshot = state_result["data"]

    return _movement_ok(
        summary,
        "step_out",
        str(old_ip) if old_ip else None,
        str(ip) if ip else None,
        st,
        {"type": "breakpoint", "message": "stopped at enabled breakpoint", "breakpoint": bp}
        if bp else _stop_reason(bridge, st, str(ip) if ip else None,
                                timed_out=bool(wait_info.get("timed_out"))),
        changed_regs=changes,
        watched_memory=watched,
        snapshot=snapshot,
        return_addr=return_addr,
        stopped_at_ret=stopped_at_ret,
        executed_ret=executed_ret,
        module=module_display,
        instruction=instr,
        disasm=disasm_list,
        **_workflow_fields(findings=findings, evidence=evidence, warnings=warnings),
    )


def _go_to(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "go_to requires addr")

    before_r = get_registers(bridge)
    if not before_r.get("ok"):
        return _remap_bridge_error(before_r, "go_to register snapshot")
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        return _error("INVALID_RESPONSE", "go_to register snapshot returned no register object")
    old_ip = before_d.get("rip") or before_d.get("eip")

    # Watch memory
    has_watch = False
    watch_addrs_str: list[str] = []
    before_mem: dict[str, str | None] = {}
    watch_addrs = args.get("watch_addrs")
    if watch_addrs and isinstance(watch_addrs, list) and len(watch_addrs) > 0:
        watch_addrs_str = [str(a) for a in watch_addrs]
        has_watch = True
        before_mem = _snapshot_memory(bridge, watch_addrs_str)

    breakpoint_items, breakpoint_error = _movement_breakpoints(bridge, "snapshot go_to breakpoint")
    if breakpoint_error:
        return breakpoint_error
    existing_bp = _movement_find_breakpoint(breakpoint_items or [], addr)
    created_temp_bp = False
    toggled_existing_bp = False
    if existing_bp:
        if not existing_bp.get("enabled"):
            toggle_r = toggle_breakpoint(bridge, addr)
            if not toggle_r.get("ok"):
                return _remap_bridge_error(toggle_r, f"go_to enable breakpoint at {addr}")
            toggled_existing_bp = True
    else:
        set_r = set_breakpoint(bridge, addr, bp_type="normal")
        if not set_r.get("ok"):
            return _remap_bridge_error(set_r, f"go_to set temporary breakpoint at {addr}")
        created_temp_bp = True

    verified_items, verify_error = _movement_breakpoints(bridge, "verify go_to breakpoint")
    verified_bp = _movement_find_breakpoint(verified_items or [], addr)
    breakpoint_matched = verify_error is None and verified_bp is not None and verified_bp.get("enabled") is True
    if not breakpoint_matched:
        rollback = _cleanup_go_to_breakpoint(
            bridge, addr, created=created_temp_bp, toggled=toggled_existing_bp
        )
        verification = {
            "requested": {"addr": addr, "enabled": True},
            "observed": verified_bp,
            "matched": False,
            "method": "get_breakpoints",
            "rollback": rollback,
        }
        return _mutation_error(
            "VERIFICATION_FAILED",
            f"go_to breakpoint at {addr} failed independent readback verification",
            verification,
            partial=not rollback.get("matched", False),
            readback_error=verify_error.get("error") if verify_error else None,
        )

    run_r = debug_run(bridge)
    if not run_r.get("ok"):
        cleanup = _cleanup_go_to_breakpoint(
            bridge, addr, created=created_temp_bp, toggled=toggled_existing_bp
        )
        error = _remap_bridge_error(run_r, "go_to run")
        if not cleanup.get("matched"):
            error["limitations"] = {
                "warnings": ["go_to failed and temporary breakpoint cleanup was not verified."],
                "failed_sources": [],
                "partial": True,
                "truncated": False,
                "has_more": False,
                "cursor": None,
            }
        error["verification"] = {"cleanup": cleanup, "matched": False}
        return error

    state_r = _wait_while_running(bridge, timeout_ms=30000)
    st = _state_text(state_r)

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    cleanup = _cleanup_go_to_breakpoint(
        bridge, addr, created=created_temp_bp, toggled=toggled_existing_bp
    )

    after_r = get_registers(bridge)
    after_d = _raw_data(after_r)
    after_registers_failed = not after_r.get("ok") or not isinstance(after_d, dict)
    if not isinstance(after_d, dict):
        after_d = {}
    ip = after_d.get("rip") or after_d.get("eip")

    changes = _changed_regs(before_d, after_d)
    hit = _addresses_equal(ip, addr) if ip else False

    instr = None
    module_display = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=1)
        disasm_d = _raw_data(disasm_r)
        if isinstance(disasm_d, dict):
            instrs = disasm_d.get("instructions", [])
            if isinstance(instrs, list) and instrs:
                instr = {"addr": instrs[0].get("address"), "instr": instrs[0].get("instruction"),
                         "bytes": instrs[0].get("bytes_text")}
        module = _resolve_module_for(bridge, ip)
        module_display = _build_module_display(module)

    timed_out = st == "running"
    bp = ({"addr": addr, "type": "normal", "temporary": created_temp_bp} if hit else None)
    if not hit and ip:
        bp = _check_breakpoint_hit(bridge, ip)

    summary = f"Go to {addr}: {'hit' if hit else 'missed'}"
    summary += f" | {old_ip} → {ip or '?'}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    snapshot = _compact_snapshot(st, str(ip) if ip else None, module_display, instr)
    if st == "paused":
        state_result = _state({}, bridge)
        if state_result.get("ok") and isinstance(state_result.get("data"), dict):
            snapshot = state_result["data"]
    reason = (
        {"type": "breakpoint", "message": "stopped at enabled breakpoint", "breakpoint": bp}
        if bp else _stop_reason(bridge, st, str(ip) if ip else None, timed_out=timed_out)
    )
    result = _movement_ok(
        summary,
        "go_to",
        str(old_ip) if old_ip else None,
        str(ip) if ip else None,
        st,
        reason,
        target=addr,
        changed_regs=changes,
        watched_memory=watched,
        snapshot=snapshot,
        hit=hit,
        timed_out=timed_out,
        temporary_breakpoint_cleanup=cleanup,
        module=module_display,
        instruction=instr,
    )
    if not cleanup.get("matched"):
        result["limitations"] = {
            "warnings": ["Temporary go_to breakpoint cleanup was not verified."],
            "failed_sources": [],
            "partial": True,
            "truncated": False,
            "has_more": False,
            "cursor": None,
        }
    if after_registers_failed:
        result["limitations"] = {
            "warnings": result.get("limitations", {}).get("warnings", [])
            + ["Register readback failed after go_to stopped."],
            "failed_sources": ["get_registers"],
            "partial": True,
            "truncated": False,
            "has_more": False,
            "cursor": None,
        }
    return result


def _run(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    timeout_ms = _int_arg(args, "timeout_ms", 30000, 0, 600000)
    before_result = get_registers(bridge)
    if not before_result.get("ok"):
        return _remap_bridge_error(before_result, "run register snapshot")
    before_d = _raw_data(before_result)
    if not isinstance(before_d, dict):
        return _error("INVALID_RESPONSE", "run register snapshot returned no register object")
    old_ip = _ip_from_regs(before_d)
    run_r = debug_run(bridge)
    if not run_r.get("ok"):
        return _remap_bridge_error(run_r, "run")
    wait_info = _wait_after_debug_command(bridge, old_ip=old_ip, timeout_ms=timeout_ms,
                                          same_ip_grace_ms=750)
    st = str(wait_info.get("state") or "unknown")
    if st == "running":
        reason = _stop_reason(bridge, st, None, timed_out=True)
        return _movement_ok(
            "Still running (timeout)", "run", old_ip, None, "running", reason,
            snapshot=None,
            timed_out=True,
            **_workflow_fields(
                evidence=[{"type": "run_wait", "timeout_ms": timeout_ms,
                           "polls": wait_info.get("polls")}],
                warnings=["MCP wait timed out; debuggee is still running and was not paused."],
            ),
        )
    if st == "stopped":
        return _movement_ok(
            "Debugged process exited", "run", old_ip, None, "stopped",
            _stop_reason(bridge, st, None), snapshot=None, timed_out=False,
        )

    state_result = _state({"disasm_count": "8", "stack_frames": "3",
                           "include_threads": "true", "include_breakpoints": "true"}, bridge)
    snapshot = state_result.get("data") if state_result.get("ok") and isinstance(state_result.get("data"), dict) else None
    ip = str(snapshot.get("ip")) if isinstance(snapshot, dict) and snapshot.get("ip") else None
    after_regs = snapshot.get("regs") if isinstance(snapshot, dict) and isinstance(snapshot.get("regs"), dict) else {}
    changes = _changed_regs(before_d, after_regs)
    warnings = [] if snapshot is not None else ["State snapshot failed after execution stopped."]
    failed_sources = [] if snapshot is not None else ["state"]
    result = _movement_ok(
        f"Run stopped: {old_ip} -> {ip or '?'}",
        "run",
        old_ip,
        ip,
        st,
        _stop_reason(bridge, st, ip),
        changed_regs=changes,
        snapshot=snapshot,
        timed_out=False,
        **_workflow_fields(
            evidence=[{
                "type": "run_wait",
                "timeout_ms": timeout_ms,
                "polls": wait_info.get("polls"),
                "saw_running": wait_info.get("saw_running"),
            }],
            warnings=warnings,
        ),
    )
    if failed_sources:
        result["limitations"] = {
            "warnings": warnings,
            "failed_sources": failed_sources,
            "partial": True,
            "truncated": False,
            "has_more": False,
            "cursor": None,
        }
    return result
