from __future__ import annotations

from .common import *
from .state import _state

def _step_and_report(args: dict[str, Any], bridge: BridgeCall,
                     step_fn, label: str) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    before_r = get_registers(bridge)
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        before_d = {}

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

    # Check if we hit a breakpoint — if so, return full state
    bp = _check_breakpoint_hit(bridge, str(ip) if ip else None)
    if bp and not wait_info.get("did_not_advance"):
        return _state({}, bridge)

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
               module=module_display,
               instruction=instr,
               disasm=disasm_list,
               changed_regs=changes if changes else None,
               watched_memory=watched if watched else None,
               **_workflow_fields(findings=findings, evidence=evidence, warnings=warnings))


def _step_into(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    return _step_and_report(args, bridge, debug_step_in, "Step into")


def _step_over(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    return _step_and_report(args, bridge, debug_step_over, "Step over")


def _step_out(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    before_r = get_registers(bridge)
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        before_d = {}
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
    if bp:
        return _state({}, bridge)

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
               return_addr=return_addr,
               stopped_at_ret=stopped_at_ret,
               executed_ret=executed_ret,
               module=module_display,
               instruction=instr,
               disasm=disasm_list,
               changed_regs=changes if changes else None,
               watched_memory=watched if watched else None,
               **_workflow_fields(findings=findings, evidence=evidence, warnings=warnings))


def _go_to(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "go_to requires addr")

    before_r = get_registers(bridge)
    before_d = _raw_data(before_r)
    if not isinstance(before_d, dict):
        before_d = {}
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

    existing_bp = _find_breakpoint(bridge, addr, bp_type="normal")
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

    run_r = debug_run(bridge)
    if not run_r.get("ok"):
        if created_temp_bp:
            delete_breakpoint(bridge, addr)
        elif toggled_existing_bp:
            toggle_breakpoint(bridge, addr)
        return _remap_bridge_error(run_r, "go_to run")

    state_r = _wait_while_running(bridge, timeout_ms=30000)
    st = _state_text(state_r)

    watched = None
    if has_watch:
        after_mem = _snapshot_memory(bridge, watch_addrs_str)
        watched = _diff_memory(before_mem, after_mem)

    if created_temp_bp:
        delete_breakpoint(bridge, addr)
    elif toggled_existing_bp:
        toggle_breakpoint(bridge, addr)

    after_r = get_registers(bridge)
    after_d = _raw_data(after_r)
    if not isinstance(after_d, dict):
        after_d = {}
    ip = after_d.get("rip") or after_d.get("eip")

    changes = _changed_regs(before_d, after_d)
    hit = ip == addr if ip else False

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
    if not hit and ip:
        bp = _check_breakpoint_hit(bridge, ip)
        if bp:
            return _state({}, bridge)

    summary = f"Go to {addr}: {'hit' if hit else 'missed'}"
    summary += f" | {old_ip} → {ip or '?'}"
    if isinstance(instr, dict) and instr.get("instr"):
        summary += f" | {instr['instr']}"
    if changes:
        changed_names = ", ".join(changes.keys())
        summary += f" [changed: {changed_names}]"

    return _ok(summary,
               state=st,
               ip=ip,
               old_ip=old_ip,
                target=addr,
                hit=hit,
                timed_out=timed_out,
                module=module_display,
                instruction=instr,
                changed_regs=changes if changes else None,
                watched_memory=watched if watched else None)


def _run(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    timeout_ms = _int_arg(args, "timeout_ms", 30000, 0, 600000)
    before_d = _regs_data(bridge)
    old_ip = _ip_from_regs(before_d)
    run_r = debug_run(bridge)
    if not run_r.get("ok"):
        return _remap_bridge_error(run_r, "run")
    wait_info = _wait_after_debug_command(bridge, old_ip=old_ip, timeout_ms=timeout_ms,
                                          same_ip_grace_ms=750)
    st = str(wait_info.get("state") or "unknown")
    if st == "running":
        reason = _stop_reason(bridge, st, None, timed_out=True)
        return _ok("Still running (timeout)",
                   state="running", ip=None, timed_out=True,
                   stop_reason=reason,
                   **_workflow_fields(
                       evidence=[{"type": "run_wait", "timeout_ms": timeout_ms,
                                  "polls": wait_info.get("polls")}],
                       warnings=["MCP wait timed out; debuggee is still running and was not paused."],
                   ))
    if st == "stopped":
        return _ok("Debugged process exited",
                   state="stopped", ip=None, timed_out=False,
                   stop_reason=_stop_reason(bridge, st, None))
    result = _state({"disasm_count": "8", "stack_frames": "3",
                     "include_threads": "true", "include_breakpoints": "true"}, bridge)
    if result.get("ok") and isinstance(result.get("data"), dict):
        ip = result["data"].get("ip")
        result["data"]["timed_out"] = False
        result["data"]["stop_reason"] = _stop_reason(bridge, st, str(ip) if ip else None)
        result["data"].setdefault("evidence", [])
        if isinstance(result["data"]["evidence"], list):
            result["data"]["evidence"].append({
                "type": "run_wait",
                "timeout_ms": timeout_ms,
                "polls": wait_info.get("polls"),
                "saw_running": wait_info.get("saw_running"),
            })
    return result
