from __future__ import annotations

from .common import *


def _status_context_projection(data: dict[str, Any]) -> dict[str, Any]:
    return {
        "state": data.get("state"),
        "plugin_id": data.get("plugin_id"),
        "target_active": data.get("target_active"),
        "target_pid": data.get("target_pid"),
        "target_image": data.get("target_image"),
        "target_generation": data.get("target_generation"),
        "event_seq": data.get("event_seq"),
        "thread_id": data.get("thread_id"),
        "last_event": deepcopy(data.get("last_event")) if isinstance(data.get("last_event"), dict) else None,
        "current": deepcopy(data.get("current")) if isinstance(data.get("current"), dict) else None,
    }


def _status(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    _ = args
    state_r = get_debug_state(bridge)
    state_d, state_error = _require_debug_state_payload(state_r, "status")
    if state_error:
        return state_error
    assert state_d is not None
    st = state_d["state"]
    if st != "stopped":
        missing_identity = [
            field for field in TARGET_IDENTITY_FIELDS
            if not isinstance(state_d.get(field), str) or not state_d.get(field)
        ]
        if missing_identity:
            return _error(
                "INVALID_RESPONSE",
                "status: active debugger target identity is incomplete",
                missing_fields=missing_identity,
            )
    warnings: list[str] = []
    failed_sources: list[str] = []
    evidence: list[dict[str, Any]] = [{"type": "debugger_state", "state": st}]
    next_actions: list[dict[str, Any]] = []

    target = {
        "pid": state_d.get("target_pid"),
        "image": state_d.get("target_image"),
        "generation": state_d.get("target_generation"),
    }
    last_event = state_d.get("last_event") if isinstance(state_d.get("last_event"), dict) else {}
    event = {"seq": state_d.get("event_seq"), **last_event}
    evidence.append({"type": "target_identity", **target})
    evidence.append({"type": "debugger_event", **event})

    modules_r = get_modules(bridge)
    modules_d = _raw_data(modules_r)
    modules = modules_d.get("modules") if isinstance(modules_d, dict) else None
    if not modules_r.get("ok") or not isinstance(modules, list):
        failed_sources.append("get_modules")
        modules = []
    module_count = len(modules)

    thread_count = None
    current_thread = None
    thr_r = get_threads(bridge)
    thr_d = _raw_data(thr_r)
    if isinstance(thr_d, dict) and isinstance(thr_d.get("threads"), list):
        threads = thr_d["threads"]
        thread_count = len(threads)
        current_thread = thr_d.get("current_thread")
    else:
        failed_sources.append("get_threads")

    breakpoint_count = None
    bp_r = get_breakpoints(bridge)
    bp_d = _raw_data(bp_r)
    if isinstance(bp_d, list):
        breakpoint_count = len(bp_d)
    else:
        failed_sources.append("get_breakpoints")

    ip = None
    module_display = None
    current: dict[str, Any] | None = None
    if st == "paused":
        current_raw = state_d.get("current") if isinstance(state_d.get("current"), dict) else {}
        ip = current_raw.get("ip")
        if _addr_to_int(ip) is None:
            regs_r = get_registers(bridge)
            regs_d = _raw_data(regs_r)
            ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None
            if _addr_to_int(ip) is None:
                failed_sources.append("get_registers")
                ip = None
        if ip:
            current = {
                "ip": ip,
                "module": current_raw.get("module"),
                "path": current_raw.get("module_path"),
                "base": None,
                "rva": None,
            }
            module_info, module_error = _validated_module_info(
                get_module_info(bridge, addr=str(ip)), "status current module"
            )
            if module_error:
                failed_sources.append("get_module_info:current")
            elif module_info:
                base_int = _addr_to_int(module_info.get("base"))
                ip_int = _addr_to_int(ip)
                current.update({
                    "module": module_info.get("name"),
                    "path": module_info.get("path"),
                    "base": module_info.get("base"),
                    "rva": _hex(ip_int - base_int) if base_int is not None and ip_int is not None else None,
                })
                module_display = _build_module_display({**module_info, "rva": current["rva"]})
            evidence.append({"type": "current_location", **current})
        next_actions.extend([
            {"tool": "state", "args": {}, "reason": "get full paused context"},
            {"tool": "analyze_function", "args": {"addr": str(ip)} if ip else {}, "reason": "summarize code at current IP"},
            {"tool": "module_summary", "args": {}, "reason": "triage current module"},
        ])
    elif st == "running":
        next_actions.append({"tool": "pause", "args": {}, "reason": "pause the target before analysis"})
    elif st == "stopped":
        warnings.append("No active debug target is loaded.")

    completion_r = get_debug_state(bridge)
    completion_d, completion_error = _require_debug_state_payload(completion_r, "status completion context")
    if completion_error:
        return completion_error
    assert completion_d is not None
    before_projection = _status_context_projection(state_d)
    after_projection = _status_context_projection(completion_d)
    if before_projection != after_projection:
        return _error(
            "CONTEXT_CHANGED",
            "status target, event, state, or current location changed while status was collected; retry",
            before=before_projection,
            after=after_projection,
        )

    summary = f"Debugger {st}"
    if ip:
        summary += f" at {ip}"
    if module_display:
        summary += f" ({module_display})"

    return _ok(summary,
               state=st,
               target=target,
               current=current,
               event=event,
               ip=ip,
               module=module_display,
               modules=module_count,
               threads={"count": thread_count, "current": current_thread},
               breakpoints=breakpoint_count,
               **_workflow_fields(
                   evidence=evidence,
                   next_actions=next_actions,
                   warnings=warnings + [f"Optional status source failed: {item}" for item in failed_sources],
                   failed_sources=failed_sources,
                   partial=bool(failed_sources),
               ))


def _pause(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    timeout_ms = _int_arg(args, "timeout_ms", 5000, 0, 60000)
    state_r = get_debug_state(bridge)
    state_d, state_error = _require_debug_state_payload(state_r, "pause status")
    if state_error:
        return state_error
    assert state_d is not None
    st = state_d["state"]
    if st == "stopped":
        return _error("DEBUGGER_STOPPED", "No debug target is loaded. Open an executable first.")

    if st != "paused":
        pause_r = debug_pause(bridge)
        if not pause_r.get("ok"):
            return _remap_bridge_error(pause_r, "pause")
        state_r = _wait_while_running(bridge, timeout_ms=timeout_ms)
        state_d, state_error = _require_debug_state_payload(state_r, "pause wait")
        if state_error:
            return state_error
        assert state_d is not None
        st = state_d["state"]

    if st == "running":
        return _ok("Pause timed out; debuggee is still running",
                   state="running",
                   timed_out=True,
                   **_workflow_fields(
                       findings=[{"type": "state", "message": "debuggee did not pause before timeout"}],
                       next_actions=[{"tool": "pause", "args": {"timeout_ms": str(max(timeout_ms, 10000))},
                                      "reason": "retry with a longer timeout"}],
                       warnings=["x64dbg still reports running; paused-only analysis tools will fail."],
                   ))

    if st != "paused":
        return _ok(f"Debugger is {st}", state=st,
                   **_workflow_fields(warnings=[f"Unexpected debugger state after pause: {st}"]))

    result = _state({"disasm_count": "8", "stack_frames": "3",
                     "include_threads": "true", "include_breakpoints": "true"}, bridge)
    if result.get("ok") and isinstance(result.get("data"), dict):
        result["data"].update(_workflow_fields(
            evidence=[{"type": "debugger_state", "state": "paused"}],
            next_actions=[
                {"tool": "analyze_function", "args": {}, "reason": "summarize code at current IP"},
                {"tool": "module_summary", "args": {}, "reason": "triage current module"},
            ],
        ))
    return result


def _state(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    state_r = get_debug_state(bridge)
    state_d, state_error = _require_debug_state_payload(state_r, "state")
    if state_error:
        return state_error
    assert state_d is not None
    st = state_d["state"]

    if st != "paused":
        return _ok(f"Debugger is {st}", state=st, ip=None, message="Debugger is not paused; limited context available.")

    disasm_count = _int_arg(args, "disasm_count", 12, 1, 64)
    stack_frames = _int_arg(args, "stack_frames", 5, 1, 32)
    include_threads = _bool_arg(args, "include_threads", True)
    include_breakpoints = _bool_arg(args, "include_breakpoints", True)

    # Registers
    regs_r = get_registers(bridge)
    if not regs_r.get("ok"):
        return _remap_bridge_error(regs_r, "state registers")
    regs_d = _raw_data(regs_r)
    if not isinstance(regs_d, dict):
        return _error("INVALID_RESPONSE", "state registers: bridge returned no register object")
    ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None
    if not ip:
        return _error("INVALID_RESPONSE", "state registers: instruction pointer is missing")
    failed_sources: list[str] = []

    # Strip zeros from XMM to save tokens
    non_zero_xmm = {}
    non_zero_xmm = _strip_zeros_xmm(regs_d)
    # Slim regs: only GPRs + eflags
    regs = {k: regs_d[k] for k in [
        "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15",
        "rip", "eflags",
        "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi", "eip",
    ] if k in regs_d}

    # Disassembly at IP
    disasm = None
    if ip:
        disasm_r = disassemble(bridge, ip, count=disasm_count)
        disasm_data = _raw_data(disasm_r)
        if isinstance(disasm_data, dict) and isinstance(disasm_data.get("instructions"), list):
            instrs = disasm_data["instructions"]
            structured: list[dict[str, Any]] = []
            malformed = False
            for index, instruction in enumerate(instrs):
                fact_error = _instruction_fact_error(instruction, f"state disassembly instruction {index}")
                if fact_error:
                    malformed = True
                    break
                assert isinstance(instruction, dict)
                structured.append(_slim_instruction_fact(instruction))
            if malformed:
                failed_sources.append("disassemble:structured_facts")
            else:
                disasm = structured
        else:
            failed_sources.append("disassemble")

    # Call stack (slim)
    callstack = None
    if ip:
        cs_r = get_call_stack(bridge, stack_words=0)
        cs_data = _raw_data(cs_r)
        if isinstance(cs_data, dict) and isinstance(cs_data.get("callstack"), list):
            frames = cs_data["callstack"]
            callstack = []
            for i, f in enumerate(frames if isinstance(frames, list) else []):
                if not isinstance(f, dict):
                    continue
                ret = f.get("to") or f.get("return_to")
                comment = f.get("comment", "")
                callstack.append({
                    "index": i,
                    "current": i == 0,
                    "ret": ret,
                    "symbol": comment if comment else str(ret or ""),
                })
                if len(callstack) >= stack_frames:
                    break
        else:
            failed_sources.append("get_call_stack")

    # Threads summary
    threads_summary = None
    if include_threads:
        thr_r = get_threads(bridge)
        thr_data = _raw_data(thr_r)
        if isinstance(thr_data, dict) and isinstance(thr_data.get("threads"), list):
            threads_raw = thr_data["threads"]
            current_thr = thr_data.get("current_thread")
            threads_summary = {
                "count": len(threads_raw) if isinstance(threads_raw, list) else 0,
                "current": current_thr,
                "list": [
                    {"id": t.get("thread_id"), "name": t.get("name", ""),
                     "cip": t.get("cip"), "suspend": t.get("suspend_count")}
                    for t in (threads_raw if isinstance(threads_raw, list) else [])
                    if isinstance(t, dict)
                ],
            }
        else:
            failed_sources.append("get_threads")

    # Breakpoints summary
    bps_summary = None
    if include_breakpoints:
        bp_r = get_breakpoints(bridge)
        bp_data = _raw_data(bp_r)
        if isinstance(bp_data, list):
            bps_summary = [{"addr": b.get("address"), "enabled": b.get("enabled"),
                            "type": b.get("type"), "condition": b.get("break_condition"),
                            "name": b.get("name")}
                           for b in bp_data if isinstance(b, dict)]
        else:
            failed_sources.append("get_breakpoints")

    # Module
    module, module_failures = _resolve_module_for_checked(bridge, ip)
    failed_sources.extend(module_failures)
    module_display = _build_module_display(module)

    # Label & comment
    label_text = None
    comment_text = None
    if ip:
        label_r = get_label(bridge, ip)
        label_d = _raw_data(label_r)
        if isinstance(label_d, dict):
            label_text = label_d.get("label")
        elif not label_r.get("ok"):
            failed_sources.append("get_label")

        comment_r = get_comment(bridge, ip)
        comment_d = _raw_data(comment_r)
        if isinstance(comment_d, dict):
            comment_text = comment_d.get("comment")
        elif not comment_r.get("ok"):
            failed_sources.append("get_comment")

    summary = f"Debugger {st} at {ip or '?'}"
    if module_display:
        summary += f" ({module_display})"

    return _ok(summary,
               state=st, ip=ip, module=module_display,
               label=label_text if label_text else None,
               comment=comment_text if comment_text else None,
               regs=regs,
               xmm=non_zero_xmm if non_zero_xmm else None,
               disasm=disasm,
               callstack=callstack,
               threads=threads_summary,
               breakpoints=bps_summary,
               **_workflow_fields(
                   warnings=[f"Optional state source failed: {item}" for item in dict.fromkeys(failed_sources)],
                   failed_sources=list(dict.fromkeys(failed_sources)),
                   partial=bool(failed_sources),
               ))
