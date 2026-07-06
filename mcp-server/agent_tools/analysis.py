from __future__ import annotations

from .common import *
from .discover import _strings

def _module_summary(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err

    module_arg = _str_arg(args, "module")
    limit = _int_arg(args, "count", 25, 1, 100)
    module = _resolve_module_arg(bridge, module_arg)
    if not module or not module.get("base"):
        target = module_arg or "current IP module"
        return _error("NOT_FOUND", f"Module not found: {target}")

    module = _merge_module_info(bridge, module)
    base = str(module.get("base"))
    name = str(module.get("name") or base)
    size = module.get("size")
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = [
        {"type": "module", "name": name, "base": base, "size": size, "path": module.get("path")}
    ]

    imports_raw: list[Any] = []
    imports_count = 0
    imports_source = "enum_imports"
    imports_r = enum_imports(bridge, addr=base)
    imports_d = _raw_data(imports_r)
    imports_enum_ok = isinstance(imports_d, dict)
    if isinstance(imports_d, dict):
        imports_raw = imports_d.get("imports", []) if isinstance(imports_d.get("imports"), list) else []
        imports_count = _count_value(imports_d.get("count"), len(imports_raw))

    exports_raw: list[Any] = []
    exports_count = 0
    exports_source = "enum_exports"
    exports_r = enum_exports(bridge, addr=base)
    exports_d = _raw_data(exports_r)
    exports_enum_ok = isinstance(exports_d, dict)
    if isinstance(exports_d, dict):
        exports_raw = exports_d.get("exports", []) if isinstance(exports_d.get("exports"), list) else []
        exports_count = _count_value(exports_d.get("count"), len(exports_raw))

    symbols_sample: list[dict[str, Any]] = []
    symbols_raw: list[Any] = []
    symbols_count = 0
    symbols_r = get_symbols(bridge, base)
    symbols_d = _raw_data(symbols_r)
    if isinstance(symbols_d, dict):
        symbols_raw = symbols_d.get("symbols", [])
        if isinstance(symbols_raw, list):
            symbols_count = len(symbols_raw)
            for sym in symbols_raw:
                if not isinstance(sym, dict):
                    continue
                name_text = _pick_name(sym)
                if not name_text:
                    continue
                symbols_sample.append({
                    "name": name_text,
                    "addr": sym.get("address"),
                    "type": sym.get("type"),
                })
                if len(symbols_sample) >= limit:
                    break
    else:
        warnings.append("Symbols could not be enumerated for this module.")

    symbol_imports = [
        sym for sym in symbols_raw
        if isinstance(sym, dict) and str(sym.get("type", "")).lower() == "import"
    ] if isinstance(symbols_raw, list) else []
    symbol_exports = [
        sym for sym in symbols_raw
        if isinstance(sym, dict) and str(sym.get("type", "")).lower() == "export"
    ] if isinstance(symbols_raw, list) else []

    import_addr_key = "iat_va"
    if (not imports_enum_ok or imports_count == 0) and symbol_imports:
        imports_raw = symbol_imports
        imports_count = len(symbol_imports)
        imports_source = "symbols"
        import_addr_key = "address"
        warnings.append("enum_imports unavailable or empty; imports derived from symbols.")
    elif not imports_enum_ok:
        warnings.append("Imports could not be enumerated for this module.")

    export_addr_key = "va"
    if (not exports_enum_ok or exports_count == 0) and symbol_exports:
        exports_raw = symbol_exports
        exports_count = len(symbol_exports)
        exports_source = "symbols"
        export_addr_key = "address"
        warnings.append("enum_exports unavailable or empty; exports derived from symbols.")
    elif not exports_enum_ok:
        warnings.append("Exports could not be enumerated for this module.")

    evidence.append({"type": "imports", "count": imports_count, "source": imports_source})
    evidence.append({"type": "exports", "count": exports_count, "source": exports_source})

    import_sample = _limited_named_items(imports_raw, limit, import_addr_key)
    export_sample = _limited_named_items(exports_raw, limit, export_addr_key)
    interesting_imports = [item for item in import_sample if item.get("categories")]

    category_counts: dict[str, int] = {}
    for item in imports_raw:
        if not isinstance(item, dict):
            continue
        for category in _api_categories(_pick_name(item)):
            category_counts[category] = category_counts.get(category, 0) + 1

    for category, count in sorted(category_counts.items()):
        findings.append({
            "type": "api_surface",
            "category": category,
            "count": count,
            "message": f"imports suggest {category.replace('_', ' ')} behavior",
        })

    pages, executable_page_count, rwx_page_count = _module_pages(bridge, module, limit)
    evidence.append({"type": "memory_pages", "executable": executable_page_count, "rwx": rwx_page_count})
    if rwx_page_count:
        findings.append({
            "type": "memory_permission",
            "severity": "suspicious",
            "message": f"{rwx_page_count} executable writable page(s) in module range",
        })

    strings_data = None
    strings_result = _strings({"module": base, "count": str(limit), "min_length": "4"}, bridge)
    if strings_result.get("ok"):
        strings_data = strings_result.get("data")
        if isinstance(strings_data, dict):
            evidence.append({"type": "strings", "sample_count": strings_data.get("count")})
    else:
        warnings.append("String scan failed for this module.")

    current_ip = None
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    if isinstance(regs_d, dict):
        current_ip = regs_d.get("rip") or regs_d.get("eip")

    next_actions: list[dict[str, Any]] = [
        {"tool": "symbols", "args": {"query": "CreateFile", "module": name}, "reason": "search for concrete file APIs if file behavior matters"},
        {"tool": "strings", "args": {"module": base, "count": str(limit)}, "reason": "expand embedded string evidence"},
    ]
    current_module = _resolve_module_for(bridge, str(current_ip)) if current_ip else None
    if current_module and current_module.get("base") == base:
        next_actions.insert(0, {"tool": "analyze_function", "args": {"addr": str(current_ip)}, "reason": "summarize current function in this module"})
    if interesting_imports:
        first_iat = interesting_imports[0].get("iat_va") or interesting_imports[0].get("addr")
        if first_iat:
            next_actions.append({"tool": "xrefs",
                                 "args": {"addr": str(first_iat)},
                                 "reason": "find code references to the first interesting import thunk"})

    truncated = (
        len(imports_raw) > limit or len(exports_raw) > limit or
        symbols_count > limit or executable_page_count > len(pages) or
        (isinstance(strings_data, dict) and _count_value(strings_data.get("count")) >= limit)
    )

    summary = (
        f"Module {name} at {base}: {imports_count} import(s), {exports_count} export(s), "
        f"{symbols_count} symbol(s), {executable_page_count} executable page(s)"
    )
    if category_counts:
        summary += " | API surface: " + ", ".join(f"{k}={v}" for k, v in sorted(category_counts.items()))

    return _ok(summary,
               module={
                   "name": name,
                   "base": base,
                   "size": size,
                   "path": module.get("path"),
               },
               imports={"count": imports_count, "source": imports_source,
                        "sample": import_sample, "interesting": interesting_imports},
               exports={"count": exports_count, "source": exports_source, "sample": export_sample},
               symbols={"count": symbols_count, "sample": symbols_sample},
               strings=strings_data,
               executable_pages={"count": executable_page_count, "rwx_count": rwx_page_count, "sample": pages},
               api_categories=category_counts,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings, truncated=truncated))


def _analyze_function(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err

    addr = _str_arg(args, "addr")
    if not addr:
        regs_r = get_registers(bridge)
        regs_d = _raw_data(regs_r)
        addr = str(regs_d.get("rip") or regs_d.get("eip") or "") if isinstance(regs_d, dict) else ""
    if not addr:
        return _error("MISSING_PARAM", "analyze_function requires addr or a paused current IP")
    if _addr_to_int(addr) is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")

    max_instr = _int_arg(args, "count", 80, 1, 200)
    include_disasm = _bool_arg(args, "include_disasm", True)
    warnings: list[str] = []
    findings: list[dict[str, Any]] = []
    evidence: list[dict[str, Any]] = []
    next_actions: list[dict[str, Any]] = []

    func_r = get_function_info(bridge, addr)
    func_d = _raw_data(func_r)
    if isinstance(func_d, dict) and func_d.get("ok"):
        start = str(func_d.get("start"))
        end = str(func_d.get("end"))
        function = {
            "start": start,
            "end": end,
            "size": func_d.get("size"),
            "source": "x64dbg",
            "confidence": "high",
        }
    else:
        symbol_bounds = _symbol_bounds_for_addr(bridge, addr)
        if symbol_bounds:
            start = str(symbol_bounds.get("start"))
            end = str(symbol_bounds.get("end")) if symbol_bounds.get("end") else None
            function = symbol_bounds
            warnings.append("x64dbg has no function boundary for this address; using nearest symbol bounds.")
            findings.append({
                "type": "function_boundary",
                "message": "function boundary derived from nearest symbols",
                "confidence": symbol_bounds.get("confidence"),
            })
        else:
            start = addr
            end = None
            function = {
                "start": start,
                "end": None,
                "size": None,
                "source": "heuristic_window",
                "confidence": "low",
            }
            warnings.append("x64dbg has no function boundary for this address; analysis uses a forward instruction window.")
            findings.append({"type": "function_boundary", "message": "function boundary is unknown", "confidence": "low"})

    module_display = _build_module_display(_resolve_module_for(bridge, start))
    evidence.append({
        "type": "function",
        "start": start,
        "end": end,
        "module": module_display,
        "source": function.get("source"),
        "confidence": function.get("confidence"),
    })

    disasm_r = disassemble(bridge, start, count=max_instr, end=end)
    disasm_d = _raw_data(disasm_r)
    instrs = disasm_d.get("instructions", []) if isinstance(disasm_d, dict) else []
    if not isinstance(instrs, list):
        instrs = []

    disasm_slim: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    branches: list[dict[str, Any]] = []
    string_refs: list[dict[str, Any]] = []
    returns: list[dict[str, Any]] = []
    seen_strings: set[str] = set()
    api_category_counts: dict[str, int] = {}

    for instr in instrs:
        if not isinstance(instr, dict):
            continue
        instr_addr = instr.get("address")
        text = str(instr.get("instruction") or "")
        lower = text.strip().lower()
        branch_dest = instr.get("branch_dest")
        entry = {"addr": instr_addr, "instr": text}
        if instr.get("branch"):
            entry["branch_dest"] = branch_dest
        if include_disasm:
            disasm_slim.append(entry)

        if lower.startswith("call"):
            call_entry: dict[str, Any] = {"addr": instr_addr, "instr": text}
            if branch_dest:
                target_desc = _describe_value(bridge, branch_dest, decode_string=False)
                call_entry["target"] = target_desc
                for category in _api_categories(text + " " + str(target_desc.get("module", ""))):
                    api_category_counts[category] = api_category_counts.get(category, 0) + 1
                if target_desc.get("module"):
                    call_entry["module"] = target_desc.get("module")
            else:
                for category in _api_categories(text):
                    api_category_counts[category] = api_category_counts.get(category, 0) + 1
            categories = _api_categories(text + " " + str(call_entry.get("module", "")))
            if categories:
                call_entry["categories"] = categories
            calls.append(call_entry)
        elif instr.get("branch"):
            branches.append({"addr": instr_addr, "instr": text, "dest": branch_dest})

        if lower.startswith("ret"):
            returns.append({"addr": instr_addr, "instr": text})

        probe_addrs = _instruction_immediates(text)
        for probe in probe_addrs:
            desc = _describe_value(bridge, probe)
            if desc.get("string"):
                key = str(desc.get("value"))
                if key not in seen_strings:
                    seen_strings.add(key)
                    string_refs.append({
                        "addr": instr_addr,
                        "ref": desc.get("value"),
                        "string": desc.get("string"),
                        "encoding": desc.get("encoding"),
                        "page": desc.get("page"),
                    })
                    if len(string_refs) >= 25:
                        break

    callers = _xref_summary(bridge, start, 25)
    evidence.append({"type": "disassembly", "inspected": len(instrs), "requested": max_instr})
    evidence.append({"type": "xrefs", "callers_sample": len(callers)})
    if calls:
        evidence.append({"type": "calls", "count": len(calls)})
    if string_refs:
        evidence.append({"type": "strings", "count": len(string_refs)})
        findings.append({"type": "string_refs", "message": f"{len(string_refs)} referenced string(s) found"})
    for category, count in sorted(api_category_counts.items()):
        findings.append({
            "type": "api_call",
            "category": category,
            "count": count,
            "message": f"function calls APIs associated with {category.replace('_', ' ')}",
        })

    current_args = None
    regs_r = get_registers(bridge)
    regs_d = _raw_data(regs_r)
    current_ip = regs_d.get("rip") or regs_d.get("eip") if isinstance(regs_d, dict) else None
    start_int = _addr_to_int(start)
    end_int = _addr_to_int(end) if end else None
    ip_int = _addr_to_int(current_ip)
    if ip_int is not None and start_int is not None and (end_int is None or start_int <= ip_int <= end_int):
        current_args, arg_warning = _current_call_args_data(bridge, stack_args=4)
        if arg_warning:
            warnings.append(arg_warning)
        elif current_args:
            evidence.append({"type": "current_call_args", "ip": current_args.get("ip")})

    next_actions.append({"tool": "xrefs", "args": {"addr": start}, "reason": "inspect callers and references"})
    if calls:
        first_target = calls[0].get("target") if isinstance(calls[0].get("target"), dict) else None
        target_value = first_target.get("value") if isinstance(first_target, dict) else None
        if target_value:
            next_actions.append({"tool": "examine", "args": {"addr": str(target_value)}, "reason": "inspect first call target"})
    if string_refs:
        next_actions.append({"tool": "xrefs", "args": {"addr": str(string_refs[0]["ref"])}, "reason": "find other uses of the first referenced string"})
    if current_args:
        next_actions.append({"tool": "current_call_args", "args": {}, "reason": "refresh call-site argument interpretation before stepping"})

    truncated = len(instrs) >= max_instr and bool(end)
    summary = f"Function {start}"
    if end:
        summary += f"-{end}"
    summary += f": inspected {len(instrs)} instruction(s), {len(calls)} call(s), {len(string_refs)} string ref(s), {len(callers)} xref sample(s)"

    return _ok(summary,
               addr=addr,
               module=module_display,
               function=function,
               disasm=disasm_slim if include_disasm else None,
               calls=calls,
               branches=branches[:50],
               returns=returns,
               string_refs=string_refs,
               xrefs=callers,
               current_call_args=current_args,
               api_categories=api_category_counts,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings, truncated=truncated))


def _current_call_args(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err

    stack_args = _int_arg(args, "stack_args", 4, 0, 16)
    data, warning = _current_call_args_data(bridge, stack_args=stack_args)
    if data is None:
        return _error("COMMAND_FAILED", warning or "current call arguments are unavailable")

    warnings = [warning] if warning else []
    instruction = data.get("instruction")
    instr_text = str(instruction.get("instr") if isinstance(instruction, dict) else "")
    findings: list[dict[str, Any]] = []
    is_call_site = bool(data.get("is_call_site"))
    if instr_text and not is_call_site:
        warnings.append("Current instruction is not a CALL; values are register/stack state, not guaranteed call-site arguments.")
        findings.append({
            "type": "not_call_site",
            "message": "current instruction is not a CALL; returned values are a register/stack snapshot",
        })

    evidence = [{"type": "calling_convention", "name": "win64", "register_args": ["rcx", "rdx", "r8", "r9"]}]
    if instruction:
        evidence.append({"type": "instruction", **instruction})

    next_actions: list[dict[str, Any]] = []
    target = data.get("call_target")
    if isinstance(target, dict) and target.get("value"):
        next_actions.append({"tool": "examine", "args": {"addr": str(target["value"])}, "reason": "inspect current call target"})

    if is_call_site:
        summary = f"Current call args at {data.get('ip')}"
    else:
        summary = f"Current register/stack snapshot at {data.get('ip')} (not a call site)"
    if instr_text:
        summary += f": {instr_text}"

    return _ok(summary,
               **data,
               **_workflow_fields(findings=findings, evidence=evidence,
                                  next_actions=next_actions, warnings=warnings))
