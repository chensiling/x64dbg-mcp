from __future__ import annotations

from .common import *

def _examine(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "examine start context")
    if context_error:
        return context_error
    assert context_before is not None
    addr = _str_arg(args, "addr")
    size = _int_arg(args, "size", 256, 1, 4096)
    if not addr:
        return _error("MISSING_PARAM", "examine requires addr")

    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")
    addr = _hex(addr_int)

    # Resolve module and page
    failed_sources: list[str] = []
    module, module_failures = _resolve_module_for_checked(bridge, addr)
    failed_sources.extend(module_failures)
    module_display = _build_module_display(module)
    page, page_failures = _resolve_page_for_checked(bridge, addr)
    failed_sources.extend(page_failures)

    # Label & comment
    label_r = get_label(bridge, addr)
    label_text, label_failure = _exact_label_checked(label_r, addr)
    if label_failure:
        failed_sources.append(f"{label_failure['source']}:{label_failure['code']}")

    comment_r = get_comment(bridge, addr)
    comment_text, comment_failure = _exact_comment_checked(comment_r, addr)
    if comment_failure:
        failed_sources.append(f"{comment_failure['source']}:{comment_failure['code']}")

    # Decide type: code section → disassemble
    is_exec = page and _is_executable_page(page)

    if is_exec:
        # Try function info
        func_r = get_function_info(bridge, addr)
        func_d, func_error = _function_info_response_checked(
            func_r, addr, f"get_function_info:{addr}",
        )
        if func_error:
            failure = _resolver_failure(f"get_function_info:{addr}", func_error)
            failed_sources.append(f"{failure['source']}:{failure['code']}")

        # Disassemble
        disasm_r = disassemble(bridge, addr, count=8)
        instrs, disasm_error = _disassembly_response_checked(
            disasm_r, addr, 8, f"disassemble code at {addr}",
        )
        if disasm_error:
            return disasm_error
        assert instrs is not None

        disasm_slim: list[dict[str, Any]] = []
        for instruction in instrs:
            assert isinstance(instruction, dict)
            disasm_slim.append(_slim_instruction_fact(instruction))

        summary = f"Code at {addr}"
        if module_display:
            summary += f" ({module_display})"
        if func_d is not None:
            summary += f" | function {func_d.get('start')}–{func_d.get('end')}"

        changed = _ensure_analysis_context(bridge, context_before, "examine")
        if changed:
            return changed
        return _ok(summary, type="code", addr=addr,
                   module=module_display,
                   label=label_text if label_text else None,
                   comment=comment_text if comment_text else None,
                   disasm=disasm_slim,
                   function=func_d,
                   **_workflow_fields(
                       warnings=[f"Optional examine source failed: {item}" for item in dict.fromkeys(failed_sources)],
                       failed_sources=list(dict.fromkeys(failed_sources)),
                       partial=bool(failed_sources),
                   ))

    # Try string via primitive read_memory + Python decoding.
    raw_string, string_error = _read_memory_bytes_checked(
        bridge, addr, min(1024, MAX_MEMORY_CHUNK), "read string probe"
    )
    if string_error:
        failed_sources.append("read_memory:string_probe")
    if raw_string:
        decoded = _decode_string_from_bytes(raw_string)
        if decoded:
            encoding, text = decoded
            summary = f"String at {addr}: \"{text[:80]}{'...' if len(text)>80 else ''}\""
            changed = _ensure_analysis_context(bridge, context_before, "examine")
            if changed:
                return changed
            return _ok(summary, type="string", addr=addr,
                       module=module_display, string=text, encoding=encoding,
                       label=label_text if label_text else None,
                       comment=comment_text if comment_text else None,
                       **_workflow_fields(
                           warnings=[f"Optional examine source failed: {item}" for item in dict.fromkeys(failed_sources)],
                           failed_sources=list(dict.fromkeys(failed_sources)),
                           partial=bool(failed_sources),
                       ))

    # Fallback: hex dump
    raw, read_error = _read_memory_bytes_checked(bridge, addr, size, f"read data at {addr}")
    if read_error:
        return read_error
    assert raw is not None
    hex_str = " ".join(f"{b:02X}" for b in raw[:min(len(raw), 128)])
    ascii_str = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in raw[:min(len(raw), 128)])
    summary = f"Data at {addr}"
    if module_display:
        summary += f" ({module_display})"
    changed = _ensure_analysis_context(bridge, context_before, "examine")
    if changed:
        return changed
    return _ok(summary, type="data", addr=addr,
               module=module_display, hex=hex_str, ascii=ascii_str,
               label=label_text if label_text else None,
               comment=comment_text if comment_text else None,
               **_workflow_fields(
                   warnings=[f"Optional examine source failed: {item}" for item in dict.fromkeys(failed_sources)],
                   failed_sources=list(dict.fromkeys(failed_sources)),
                   partial=bool(failed_sources),
               ))


def _stack(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "stack start context")
    if context_error:
        return context_error
    assert context_before is not None
    depth = _int_arg(args, "count", 16, 1, 128)
    cs_r = get_call_stack(bridge, stack_words=0)
    cs_data, cs_error = _call_stack_response_checked(cs_r, 0, "stack")
    if cs_error:
        return cs_error
    assert cs_data is not None

    frames = []
    if isinstance(cs_data, dict):
        raw_frames = cs_data.get("callstack", [])
        for f in (raw_frames if isinstance(raw_frames, list) else []):
            if not isinstance(f, dict):
                continue
            ret = f.get("to") or f.get("return_to")
            comment = f.get("comment", "")
            module = ""
            to_details = f.get("to_details", {})
            if isinstance(to_details, dict) and to_details.get("module"):
                module = str(to_details["module"])
            frames.append({
                "ret": ret,
                "symbol": comment if comment else str(ret or ""),
                "module": module,
            })
            if len(frames) >= depth:
                break

    total = cs_data.get("total") if isinstance(cs_data, dict) else len(frames)
    changed = _ensure_analysis_context(bridge, context_before, "stack")
    if changed:
        return changed
    summary = f"Call stack: {len(frames)}/{total} frames"
    return _ok(summary, depth=len(frames), total=total, frames=frames)


def _xrefs(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "xrefs start context")
    if context_error:
        return context_error
    assert context_before is not None
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "xrefs requires addr")
    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_ADDRESS", f"Invalid address: {addr}")
    addr = _hex(addr_int)

    xr = get_xrefs(bridge, addr)
    raw_xrefs, xrefs_error = _xrefs_response_checked(xr, addr, f"xrefs to {addr}")
    if xrefs_error:
        return xrefs_error
    assert raw_xrefs is not None
    xref_list = []
    failed_sources: list[str] = []
    warnings: list[str] = []
    if not raw_xrefs:
        _record_empty_xref_uncertainty(addr, failed_sources, warnings)
    for x in raw_xrefs:
        x_addr = str(x["addr"])
        x_type = x["type"]
        mod, module_failures = _resolve_module_for_checked(bridge, x_addr)
        failed_sources.extend(f"{item}:{x_addr}" for item in module_failures)
        x_module = _build_module_display(mod)
        ds = disassemble(bridge, x_addr, count=1)
        ds_instrs, ds_error = _disassembly_response_checked(
            ds, x_addr, 1, f"disassemble:xref:{x_addr}",
        )
        x_instr = ds_instrs[0]["instruction"] if ds_error is None and ds_instrs else None
        if ds_error:
            failure = _resolver_failure(f"disassemble:xref:{x_addr}", ds_error)
            failed_sources.append(f"{failure['source']}:{failure['code']}")
        xref_list.append({
            "addr": x_addr, "type": x_type,
            "module": x_module, "instruction": x_instr,
        })

    count = len(xref_list)
    changed = _ensure_analysis_context(bridge, context_before, "xrefs")
    if changed:
        return changed
    summary = (
        f"Xrefs to {addr}: {count} reference(s)"
        if count else f"Xrefs to {addr}: empty result (SDK query status is uncertain)"
    )
    return _ok(
        summary,
        addr=addr,
        count=count,
        xrefs=xref_list,
        **_workflow_fields(
            warnings=warnings + [
                f"Optional xref enrichment failed: {item}"
                for item in dict.fromkeys(failed_sources)
                if not item.endswith(":EMPTY_UNVERIFIED")
            ],
            failed_sources=list(dict.fromkeys(failed_sources)),
            partial=bool(failed_sources),
        ),
    )


def _info(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "info start context")
    if context_error:
        return context_error
    assert context_before is not None
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "info requires addr")
    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_ADDRESS", f"Invalid address: {addr}")
    addr = _hex(addr_int)

    failed_sources: list[str] = []
    warnings: list[str] = []
    module, module_failures = _resolve_module_for_checked(bridge, addr)
    failed_sources.extend(module_failures)
    page, page_failures = _resolve_page_for_checked(bridge, addr)
    failed_sources.extend(page_failures)

    label_r = get_label(bridge, addr)
    label_text, label_failure = _exact_label_checked(label_r, addr)
    if label_failure:
        failed_sources.append(f"{label_failure['source']}:{label_failure['code']}")

    comment_r = get_comment(bridge, addr)
    comment_text, comment_failure = _exact_comment_checked(comment_r, addr)
    if comment_failure:
        failed_sources.append(f"{comment_failure['source']}:{comment_failure['code']}")

    func_r = get_function_info(bridge, addr)
    func_d, func_error = _function_info_response_checked(
        func_r, addr, f"get_function_info:{addr}",
    )
    if func_error:
        failure = _resolver_failure(f"get_function_info:{addr}", func_error)
        failed_sources.append(f"{failure['source']}:{failure['code']}")

    xrefs_data = None
    if _bool_arg(args, "include_xrefs", False):
        xr = get_xrefs(bridge, addr)
        raw_xrefs, xrefs_error = _xrefs_response_checked(xr, addr, f"get_xrefs:{addr}")
        if xrefs_error:
            failure = _resolver_failure(f"get_xrefs:{addr}", xrefs_error)
            failed_sources.append(f"{failure['source']}:{failure['code']}")
        else:
            assert raw_xrefs is not None
            xrefs_data = {"addr": addr, "count": _hex(len(raw_xrefs)), "xrefs": raw_xrefs}
            if not raw_xrefs:
                _record_empty_xref_uncertainty(addr, failed_sources, warnings)

    parts = [addr]
    if module:
        name = module.get("name", "")
        if name:
            parts.append(str(name))
    changed = _ensure_analysis_context(bridge, context_before, "info")
    if changed:
        return changed
    summary = "Info: " + ", ".join(parts)

    return _ok(summary,
               addr=addr,
               module=module,
               page=page,
               label=label_text,
               comment=comment_text,
               function=func_d,
               xrefs=xrefs_data,
               **_workflow_fields(
                   warnings=warnings + [
                       f"Optional info source failed: {item}"
                       for item in dict.fromkeys(failed_sources)
                       if not item.endswith(":EMPTY_UNVERIFIED")
                   ],
                   failed_sources=list(dict.fromkeys(failed_sources)),
                   partial=bool(failed_sources),
               ),
               )
