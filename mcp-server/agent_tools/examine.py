from __future__ import annotations

from .common import *

def _examine(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    size = _int_arg(args, "size", 256, 1, 4096)
    if not addr:
        return _error("MISSING_PARAM", "examine requires addr")

    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")

    # Resolve module and page
    failed_sources: list[str] = []
    module, module_failures = _resolve_module_for_checked(bridge, addr)
    failed_sources.extend(module_failures)
    module_display = _build_module_display(module)
    page, page_failures = _resolve_page_for_checked(bridge, addr)
    failed_sources.extend(page_failures)

    # Label & comment
    label_r = get_label(bridge, addr)
    label_d = _raw_data(label_r)
    label_text = label_d.get("label") if isinstance(label_d, dict) else None
    if not label_r.get("ok"):
        failed_sources.append("get_label")

    comment_r = get_comment(bridge, addr)
    comment_d = _raw_data(comment_r)
    comment_text = comment_d.get("comment") if isinstance(comment_d, dict) else None
    if not comment_r.get("ok"):
        failed_sources.append("get_comment")

    # Decide type: code section → disassemble
    is_exec = page and _is_executable_page(page)

    if is_exec:
        # Try function info
        func_r = get_function_info(bridge, addr)
        func_d = _raw_data(func_r)
        if not func_r.get("ok"):
            failed_sources.append("get_function_info")

        # Disassemble
        disasm_r = disassemble(bridge, addr, count=8)
        if not disasm_r.get("ok"):
            return _remap_bridge_error(disasm_r, f"disassemble code at {addr}")
        disasm_d = _raw_data(disasm_r)
        if not isinstance(disasm_d, dict) or not isinstance(disasm_d.get("instructions"), list):
            return _error("INVALID_RESPONSE", f"disassemble code at {addr}: missing instruction list")
        instrs = disasm_d["instructions"]

        disasm_slim: list[dict[str, Any]] = []
        for index, instruction in enumerate(instrs):
            fact_error = _instruction_fact_error(instruction, f"examine instruction {index}")
            if fact_error:
                return fact_error
            assert isinstance(instruction, dict)
            disasm_slim.append(_slim_instruction_fact(instruction))

        summary = f"Code at {addr}"
        if module_display:
            summary += f" ({module_display})"
        if isinstance(func_d, dict) and func_d.get("ok"):
            summary += f" | function {func_d.get('start')}–{func_d.get('end')}"

        return _ok(summary, type="code", addr=addr,
                   module=module_display,
                   label=label_text if label_text else None,
                   comment=comment_text if comment_text else None,
                   disasm=disasm_slim,
                   function=func_d if isinstance(func_d, dict) and func_d.get("ok") else None,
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
    mem_r = read_memory(bridge, addr, size=size)
    if not mem_r.get("ok"):
        return _remap_bridge_error(mem_r, f"read data at {addr}")
    mem_d = _raw_data(mem_r)
    hex_str = ""
    ascii_str = ""
    if isinstance(mem_d, dict) and mem_d.get("data"):
        try:
            hex_data = mem_d["data"]
            raw = bytes.fromhex(hex_data[2:] if hex_data.startswith("0x") else hex_data)
            hex_str = " ".join(f"{b:02X}" for b in raw[:min(len(raw), 128)])
            ascii_str = "".join(chr(b) if 0x20 <= b < 0x7F else "." for b in raw[:min(len(raw), 128)])
        except (ValueError, TypeError):
            return _error("INVALID_RESPONSE", f"read data at {addr}: bridge returned invalid hexadecimal data")
    else:
        return _error("INVALID_RESPONSE", f"read data at {addr}: bridge returned no memory data")
    summary = f"Data at {addr}"
    if module_display:
        summary += f" ({module_display})"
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
    depth = _int_arg(args, "count", 16, 1, 128)
    cs_r = get_call_stack(bridge, stack_words=0)
    if not cs_r.get("ok"):
        return _remap_bridge_error(cs_r, "stack")
    cs_data = _raw_data(cs_r)
    if not isinstance(cs_data, dict) or not isinstance(cs_data.get("callstack"), list):
        return _error("INVALID_RESPONSE", "stack: bridge returned no callstack list")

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
    summary = f"Call stack: {len(frames)}/{total} frames"
    return _ok(summary, depth=len(frames), total=total, frames=frames)


def _xrefs(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "xrefs requires addr")

    xr = get_xrefs(bridge, addr)
    if not xr.get("ok"):
        return _remap_bridge_error(xr, f"xrefs to {addr}")
    xr_data = _raw_data(xr)
    if not isinstance(xr_data, dict) or not isinstance(xr_data.get("xrefs"), list):
        return _error("INVALID_RESPONSE", f"xrefs to {addr}: bridge returned no xref list")
    xref_list = []
    failed_sources: list[str] = []
    if isinstance(xr_data, dict):
        raw_xrefs = xr_data.get("xrefs", [])
        for x in (raw_xrefs if isinstance(raw_xrefs, list) else []):
            if not isinstance(x, dict):
                continue
            x_addr = x.get("addr")
            x_type = x.get("type", "unknown")
            # Annotate with module and instruction
            x_module = None
            x_instr = None
            if x_addr:
                mod, module_failures = _resolve_module_for_checked(bridge, str(x_addr))
                failed_sources.extend(f"{item}:{x_addr}" for item in module_failures)
                x_module = _build_module_display(mod)
                ds = disassemble(bridge, str(x_addr), count=1)
                ds_d = _raw_data(ds)
                if isinstance(ds_d, dict):
                    ds_instrs = ds_d.get("instructions", [])
                    if isinstance(ds_instrs, list) and ds_instrs:
                        x_instr = ds_instrs[0].get("instruction")
                if not ds.get("ok") or not isinstance(ds_d, dict):
                    failed_sources.append(f"disassemble:xref:{x_addr}")
            xref_list.append({
                "addr": x_addr, "type": x_type,
                "module": x_module, "instruction": x_instr,
            })

    count = len(xref_list)
    summary = f"Xrefs to {addr}: {count} reference(s)"
    return _ok(
        summary,
        addr=addr,
        count=count,
        xrefs=xref_list,
        **_workflow_fields(
            warnings=[f"Optional xref enrichment failed: {item}" for item in dict.fromkeys(failed_sources)],
            failed_sources=list(dict.fromkeys(failed_sources)),
            partial=bool(failed_sources),
        ),
    )


def _info(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    addr = _str_arg(args, "addr")
    if not addr:
        return _error("MISSING_PARAM", "info requires addr")

    failed_sources: list[str] = []
    module, module_failures = _resolve_module_for_checked(bridge, addr)
    failed_sources.extend(module_failures)
    page, page_failures = _resolve_page_for_checked(bridge, addr)
    failed_sources.extend(page_failures)

    label_r = get_label(bridge, addr)
    label_d = _raw_data(label_r)
    if not label_r.get("ok"):
        failed_sources.append("get_label")

    comment_r = get_comment(bridge, addr)
    comment_d = _raw_data(comment_r)
    if not comment_r.get("ok"):
        failed_sources.append("get_comment")

    func_r = get_function_info(bridge, addr)
    func_d = _raw_data(func_r)
    if not func_r.get("ok"):
        failed_sources.append("get_function_info")

    xrefs_data = None
    if _bool_arg(args, "include_xrefs", False):
        xr = get_xrefs(bridge, addr)
        xrefs_data = _raw_data(xr)
        if not xr.get("ok") or not isinstance(xrefs_data, dict):
            failed_sources.append("get_xrefs")

    parts = [addr]
    if module:
        name = module.get("name", "")
        if name:
            parts.append(str(name))
    summary = "Info: " + ", ".join(parts)

    return _ok(summary,
               addr=addr,
               module=module,
               page=page,
               label=label_d.get("label") if isinstance(label_d, dict) else None,
               comment=comment_d.get("comment") if isinstance(comment_d, dict) else None,
               function=func_d if isinstance(func_d, dict) and func_d.get("ok") else None,
               xrefs=xrefs_data,
               **_workflow_fields(
                   warnings=[f"Optional info source failed: {item}" for item in dict.fromkeys(failed_sources)],
                   failed_sources=list(dict.fromkeys(failed_sources)),
                   partial=bool(failed_sources),
               ),
               )
