from __future__ import annotations

from .common import *
from .discover import _strings

def _record_source_failure(failure: dict[str, str] | None, failed_sources: list[str],
                           warnings: list[str]) -> None:
    if not failure:
        return
    failed_sources.append(f"{failure['source']}:{failure['code']}")
    warnings.append(f"Optional source failed: {failure['source']} ({failure['code']}): {failure['message']}")


def _module_summary(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "module summary start context")
    if context_error:
        return context_error
    assert context_before is not None

    module_arg = _str_arg(args, "module")
    limit = _int_arg(args, "count", 25, 1, 100)
    module, resolution_source, module_error = _resolve_module_arg_checked(
        bridge, module_arg,
        require_base_match=bool(module_arg and module_arg.lower().startswith("0x")),
        current_context=context_before,
    )
    if module_error:
        return module_error
    assert module is not None
    base = str(module["base"])
    name = str(module["name"])
    size = str(module["size"])

    warnings: list[str] = []
    failed_sources: list[str] = []
    observations: list[dict[str, Any]] = [{
        "type": "module",
        "name": name,
        "base": base,
        "size": size,
        "path": module.get("path"),
        "selection": resolution_source,
    }]
    derivations: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []

    imports_source_name = f"enum_imports:{base}"
    exports_source_name = f"enum_exports:{base}"
    symbols_source_name = f"get_symbols:{base}"
    imports_checked, imports_error = _module_bound_collection_checked(
        enum_imports(bridge, addr=base), module, "imports", imports_source_name,
    )
    exports_checked, exports_error = _module_bound_collection_checked(
        enum_exports(bridge, addr=base), module, "exports", exports_source_name,
    )
    symbols_checked, symbols_error = _symbols_response_checked(
        get_symbols(bridge, base), module, symbols_source_name,
    )
    imports_raw = imports_checked or []
    exports_raw = exports_checked or []
    symbols_raw = symbols_checked or []
    imports_failure = _resolver_failure(imports_source_name, imports_error) if imports_error else None
    exports_failure = _resolver_failure(exports_source_name, exports_error) if exports_error else None
    symbols_failure = _resolver_failure(symbols_source_name, symbols_error) if symbols_error else None
    _record_source_failure(imports_failure, failed_sources, warnings)
    _record_source_failure(exports_failure, failed_sources, warnings)
    _record_source_failure(symbols_failure, failed_sources, warnings)

    imports_source = "enum_imports"
    exports_source = "enum_exports"
    if imports_failure and not symbols_failure:
        imports_raw = [item for item in symbols_raw if isinstance(item, dict)
                       and str(item.get("type") or "").casefold() == "import"]
        imports_source = "symbols_exact_type"
        derivations.append({
            "type": "import_fallback",
            "method": "filter exact symbol type 'import'",
            "inputs": {"symbols": len(symbols_raw)},
            "result_count": len(imports_raw),
        })
    if exports_failure and not symbols_failure:
        exports_raw = [item for item in symbols_raw if isinstance(item, dict)
                       and str(item.get("type") or "").casefold() == "export"]
        exports_source = "symbols_exact_type"
        derivations.append({
            "type": "export_fallback",
            "method": "filter exact symbol type 'export'",
            "inputs": {"symbols": len(symbols_raw)},
            "result_count": len(exports_raw),
        })

    import_addr_key = "iat_va" if imports_source == "enum_imports" else "address"
    export_addr_key = "va" if exports_source == "enum_exports" else "address"
    import_name_producer = "import" if imports_source == "enum_imports" else "symbol"
    export_name_producer = "export" if exports_source == "enum_exports" else "symbol"
    import_sample = _limited_named_items(
        imports_raw, limit, import_addr_key, import_name_producer,
    )
    export_sample = _limited_named_items(
        exports_raw, limit, export_addr_key, export_name_producer,
    )
    symbols_sample = _limited_named_items(symbols_raw, limit, "address", "symbol")
    interesting_imports: list[dict[str, Any]] = []
    category_counts: dict[str, int] = {}
    api_signals_returned = 0
    for item in imports_raw:
        if not isinstance(item, dict):
            continue
        api_name = _pick_name(item, import_name_producer)
        address = item.get(import_addr_key) or item.get("iat_va") or item.get("address")
        item_signals = _api_signals(api_name, {"module": name, "address": address, "source": "import"},
                                    imports_source)
        if item_signals and len(interesting_imports) < limit:
            interesting_imports.append({"name": api_name, "addr": address,
                                        "signal_ids": [signal["rule_id"] for signal in item_signals]})
        remaining_signal_slots = max(0, limit - api_signals_returned)
        signals.extend(item_signals[:remaining_signal_slots])
        api_signals_returned += min(len(item_signals), remaining_signal_slots)
        for signal in item_signals:
            category = str(signal["category"])
            category_counts[category] = category_counts.get(category, 0) + 1
    if category_counts:
        derivations.append({
            "type": "api_signal_counts",
            "method": "count normalized exact-name rule matches",
            "inputs": {"imports": len(imports_raw)},
            "counts": category_counts,
        })
    observations.extend([
        {"type": "imports", "count": len(imports_raw), "source": imports_source},
        {"type": "exports", "count": len(exports_raw), "source": exports_source},
        {"type": "symbols", "count": len(symbols_raw), "source": "get_symbols"},
    ])

    pages, executable_page_count, rwx_page_count, pages_error = _module_pages_checked(bridge, module, limit)
    if pages_error:
        failure = _resolver_failure(f"get_memory_map:{base}", pages_error)
        _record_source_failure(failure, failed_sources, warnings)
    else:
        observations.append({
            "type": "memory_pages",
            "module": name,
            "executable": executable_page_count,
            "rwx": rwx_page_count,
        })
        if rwx_page_count:
            signals.append(_rwx_signal(rwx_page_count, module))

    strings_data = None
    strings_result = _strings({"module": base, "count": str(limit), "min_length": "4"}, bridge)
    if strings_result.get("ok") and isinstance(strings_result.get("data"), dict):
        strings_data = strings_result["data"]
        observations.append({
            "type": "string_sample",
            "count": strings_data.get("count"),
            "coverage": strings_data.get("coverage"),
        })
        nested_failures = strings_data.get("failed_sources")
        if isinstance(nested_failures, list):
            failed_sources.extend(f"strings:{item}" for item in nested_failures)
        nested_signals = strings_data.get("signals")
        if isinstance(nested_signals, list):
            signals.extend(item for item in nested_signals if isinstance(item, dict))
    else:
        failure = _resolver_failure(f"strings:{base}", strings_result)
        _record_source_failure(failure, failed_sources, warnings)

    changed = _ensure_analysis_context(bridge, context_before, "module summary")
    if changed:
        return changed

    next_actions: list[dict[str, Any]] = [
        {"tool": "strings", "args": {"module": base, "count": str(limit)},
         "reason": "continue the complete-module string evidence scan"},
    ]
    if interesting_imports and interesting_imports[0].get("addr"):
        next_actions.append({
            "tool": "xrefs",
            "args": {"addr": str(interesting_imports[0]["addr"])},
            "reason": "inspect references to the first exact API-rule import",
        })
    truncated = (
        len(imports_raw) > limit or len(exports_raw) > limit or len(symbols_raw) > limit
        or executable_page_count > len(pages)
        or bool(isinstance(strings_data, dict) and strings_data.get("has_more"))
    )
    summary = (
        f"Module {name} at {base}: {len(imports_raw)} import(s), {len(exports_raw)} export(s), "
        f"{len(symbols_raw)} symbol(s), {executable_page_count} executable page(s)"
    )
    return _ok(
        summary,
        module={"name": name, "base": base, "size": size, "path": module.get("path"),
                "selection": resolution_source,
                "defaulted_to_current_module": resolution_source == "current_ip"},
        imports={"count": len(imports_raw), "source": imports_source, "sample": import_sample,
                 "rule_matches": interesting_imports[:limit]},
        exports={"count": len(exports_raw), "source": exports_source, "sample": export_sample},
        symbols={"count": len(symbols_raw), "sample": symbols_sample},
        strings=strings_data,
        executable_pages={"count": executable_page_count, "rwx_count": rwx_page_count, "sample": pages},
        api_signal_counts=category_counts,
        **_workflow_fields(
            evidence=observations,
            derivations=derivations,
            signals=signals,
            next_actions=next_actions,
            warnings=list(dict.fromkeys(warnings)),
            failed_sources=list(dict.fromkeys(failed_sources)),
            partial=bool(failed_sources),
            truncated=truncated,
        ),
    )


def _function_bounds(bridge: BridgeCall, addr: str, failed_sources: list[str],
                     warnings: list[str], derivations: list[dict[str, Any]]) -> tuple[
                         str, str | None, dict[str, Any]]:
    function_result = get_function_info(bridge, addr)
    function_data, function_error = _function_info_response_checked(
        function_result, addr, f"get_function_info:{addr}",
    )
    if function_data is not None:
        start = str(function_data["start"])
        end = str(function_data["end"])
        return start, end, {
            "start": start, "end": end, "size": function_data["size"],
            "source": "x64dbg", "confidence": "bridge_fact",
        }
    if function_error:
        _record_source_failure(
            _resolver_failure(f"get_function_info:{addr}", function_error),
            failed_sources, warnings,
        )

    symbol_bounds, symbol_failures = _symbol_bounds_for_addr_checked(bridge, addr)
    for failure in symbol_failures:
        _record_source_failure(failure, failed_sources, warnings)
    if symbol_bounds:
        start = str(symbol_bounds["start"])
        end = str(symbol_bounds["end"]) if symbol_bounds.get("end") else None
        derivations.append({
            "type": "function_boundary",
            "method": "nearest exact-address-ordered module symbols",
            "inputs": {"address": addr, "symbol": symbol_bounds.get("symbol")},
            "result": {"start": start, "end": end},
            "confidence": symbol_bounds.get("confidence"),
        })
        warnings.append("x64dbg has no function boundary; nearest symbol bounds are a derivation.")
        return start, end, symbol_bounds

    derivations.append({
        "type": "function_boundary",
        "method": "forward instruction window",
        "inputs": {"address": addr},
        "result": {"start": addr, "end": None},
        "confidence": "low",
    })
    warnings.append("Function boundary is unavailable; collection uses a forward instruction window.")
    return addr, None, {"start": addr, "end": None, "size": None,
                        "source": "forward_window", "confidence": "low"}


def _inclusive_function_coverage(
        instructions: list[dict[str, Any]], inclusive_end: str, instruction_cap: int,
        ) -> dict[str, Any]:
    end_value = _canonical_hex_to_int(inclusive_end)
    assert end_value is not None
    covered_through: int | None = None
    zero_size_stop = False
    decode_complete = True
    for instruction in instructions:
        address = _canonical_hex_to_int(instruction.get("address"))
        size = _canonical_hex_to_int(instruction.get("size"))
        assert address is not None and size is not None
        if instruction.get("decoded") is not True:
            decode_complete = False
        if size == 0:
            zero_size_stop = True
            break
        covered_through = address + size - 1

    bytes_complete = covered_through is not None and covered_through >= end_value
    if bytes_complete:
        stop_reason = "function_end"
    elif zero_size_stop:
        stop_reason = "decoder_stop"
    elif len(instructions) >= instruction_cap:
        stop_reason = "instruction_cap"
    else:
        stop_reason = "uncovered_suffix"
    return {
        "bytes_complete": bytes_complete,
        "decode_complete": decode_complete,
        "complete": bytes_complete and decode_complete,
        "covered_through": _hex(min(covered_through, end_value))
        if covered_through is not None else None,
        "required_end": inclusive_end,
        "stop_reason": stop_reason,
    }


def _observed_window_coverage(
        instructions: list[dict[str, Any]], exclusive_end: str | None,
        instruction_cap: int,
        ) -> dict[str, Any]:
    end_value = _canonical_hex_to_int(exclusive_end) if exclusive_end is not None else None
    covered_through: int | None = None
    zero_size_stop = False
    decode_complete = True
    for instruction in instructions:
        address = _canonical_hex_to_int(instruction.get("address"))
        size = _canonical_hex_to_int(instruction.get("size"))
        assert address is not None and size is not None
        if instruction.get("decoded") is not True:
            decode_complete = False
        if size == 0:
            zero_size_stop = True
            break
        covered_through = address + size - 1

    range_complete = (
        end_value is not None
        and covered_through is not None
        and covered_through >= end_value - 1
    )
    if range_complete:
        stop_reason = "observed_range_end"
    elif zero_size_stop:
        stop_reason = "decoder_stop"
    elif len(instructions) >= instruction_cap:
        stop_reason = "instruction_cap"
    elif end_value is not None:
        stop_reason = "uncovered_suffix"
    elif covered_through == MAX_X64_ADDRESS:
        stop_reason = "address_space_end"
    else:
        stop_reason = "uncovered_window"

    truncated = stop_reason in {
        "decoder_stop", "instruction_cap", "uncovered_suffix", "uncovered_window",
    }
    return {
        "bytes_complete": range_complete,
        "decode_complete": decode_complete,
        "complete": False,
        "covered_through": _hex(covered_through) if covered_through is not None else None,
        "required_end": exclusive_end,
        "end_semantics": "exclusive" if exclusive_end is not None else None,
        "stop_reason": stop_reason,
        "scope_verified": False,
        "whole_function_count_available": False,
        "truncated": truncated,
    }


def _analyze_function(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "function analysis start context")
    if context_error:
        return context_error
    assert context_before is not None

    addr = _str_arg(args, "addr")
    used_current_location = not bool(addr)
    if used_current_location:
        registers = get_registers(bridge)
        register_data, register_error = _current_registers_response_checked(
            registers, context_before, "function analysis current IP",
        )
        if register_error:
            return register_error
        assert register_data is not None
        addr = str(register_data.get("rip") or register_data.get("eip"))
    if _addr_to_int(addr) is None:
        return _error("MISSING_PARAM" if not addr else "INVALID_ADDRESS",
                      "analyze_function requires a valid addr or paused current IP")
    addr = _hex(_addr_to_int(addr) or 0)
    max_instr = _int_arg(args, "count", 80, 1, 200)
    include_disasm = _bool_arg(args, "include_disasm", True)

    warnings: list[str] = []
    failed_sources: list[str] = []
    observations: list[dict[str, Any]] = []
    derivations: list[dict[str, Any]] = []
    signals: list[dict[str, Any]] = []
    start, end, function = _function_bounds(bridge, addr, failed_sources, warnings, derivations)

    module, module_failures = _resolve_module_for_evidence_checked(bridge, start)
    for failure in module_failures:
        _record_source_failure(failure, failed_sources, warnings)
    module_display = _build_module_display(module)
    observations.append({
        "type": "function_scope" if function.get("source") == "x64dbg" else "requested_address",
        "start": start if function.get("source") == "x64dbg" else addr,
        "end": end if function.get("source") == "x64dbg" else None,
        "module": module_display,
        "source": function.get("source"),
    })
    function_source = str(function.get("source"))
    exact_function_scope = function_source == "x64dbg"
    inclusive_function_end = end if exact_function_scope else None
    disasm_end = end
    if inclusive_function_end is not None:
        inclusive_end_value = _canonical_hex_to_int(inclusive_function_end)
        assert inclusive_end_value is not None
        disasm_end = (_hex(inclusive_end_value + 1)
                      if inclusive_end_value < MAX_X64_ADDRESS else None)
    disasm_result = disassemble(bridge, start, count=max_instr, end=disasm_end)
    instructions, disasm_error = _disassembly_response_checked(
        disasm_result, start, max_instr, f"analyze function disassembly at {start}",
        requested_end=disasm_end, requested_inclusive_end=inclusive_function_end,
    )
    if disasm_error:
        return disasm_error
    assert instructions is not None

    disasm_slim: list[dict[str, Any]] = []
    calls: list[dict[str, Any]] = []
    branches: list[dict[str, Any]] = []
    returns: list[dict[str, Any]] = []
    string_refs: list[dict[str, Any]] = []
    seen_strings: set[tuple[str, str]] = set()
    resolver_cache: dict[str, Any] = {}
    decoded_count = 0
    undecoded_addresses: list[str] = []
    for instruction in instructions:
        assert isinstance(instruction, dict)
        slim = _slim_instruction_fact(instruction)
        if include_disasm:
            disasm_slim.append(slim)
        if instruction["decoded"] is not True:
            undecoded_addresses.append(str(instruction["address"]))
            warnings.append(f"Instruction at {instruction['address']} was not decoded; no facts were inferred from display text.")
            continue
        decoded_count += 1
        if instruction["call"] is True:
            target_value, target_method, target_limits = _structured_instruction_target(instruction)
            call_entry: dict[str, Any] = {
                "addr": instruction["address"],
                "instruction": instruction["instruction"],
                "mnemonic": instruction["mnemonic"],
                "target": {"address": target_value, "method": target_method} if target_value else None,
                "limitations": target_limits,
            }
            if target_value:
                api_name, name_source, resolution_failures = _resolve_exact_target_name(
                    bridge, target_value, resolver_cache
                )
                if api_name:
                    call_entry["target"].update({"name": api_name, "name_source": name_source})
                    signals.extend(_api_signals(
                        api_name,
                        {"callsite": instruction["address"], "target": target_value},
                        str(name_source),
                    ))
                if resolution_failures:
                    call_entry["target"]["resolution_errors"] = resolution_failures
                    failed_sources.extend(f"{item['source']}:{item['code']}" for item in resolution_failures)
                    warnings.append(
                        f"Target name resolution failed at {instruction['address']}; address {target_value} is retained."
                    )
            else:
                call_entry["limitations"].append(
                    "Indirect target is unavailable from structured operands; display text was not parsed."
                )
            calls.append(call_entry)
        elif instruction["branch"] is True or instruction["branch_kind"] == "branch":
            target_value, target_method, target_limits = _structured_instruction_target(instruction)
            branches.append({
                "addr": instruction["address"],
                "mnemonic": instruction["mnemonic"],
                "target": target_value,
                "target_method": target_method,
                "limitations": target_limits,
            })
        if _instruction_is_return(instruction):
            returns.append({"addr": instruction["address"], "mnemonic": instruction["mnemonic"]})

        if len(string_refs) >= 25:
            continue
        for reference in _structured_instruction_references(instruction):
            described, description_failures = _describe_value_checked(
                bridge, reference["address"],
            )
            for failure in description_failures:
                _record_source_failure(failure, failed_sources, warnings)
            if not described.get("string"):
                continue
            key = (str(described["value"]), str(described.get("encoding") or ""))
            if key in seen_strings:
                continue
            seen_strings.add(key)
            item = {
                "instruction_address": instruction["address"],
                "string_address": described["value"],
                "reference_source": reference["source"],
                "string": described["string"],
                "encoding": described.get("encoding"),
                "page": described.get("page"),
            }
            string_refs.append(item)
            signals.extend(_string_signals(item, "structured_instruction_reference"))
            if len(string_refs) >= 25:
                break

    exact_function_coverage = None
    observed_window_coverage = None
    whole_function_counts_complete = False
    if inclusive_function_end is not None:
        exact_function_coverage = _inclusive_function_coverage(
            instructions, inclusive_function_end, max_instr,
        )
        function["coverage"] = exact_function_coverage
        whole_function_counts_complete = exact_function_coverage["complete"] is True
        if exact_function_coverage["bytes_complete"] is not True:
            failed_sources.append(f"disassemble:{start}:INCOMPLETE_COVERAGE")
            warnings.append(
                "Disassembly stopped before the inclusive function end; whole-function counts are unavailable."
            )
    else:
        observed_window_coverage = _observed_window_coverage(
            instructions, end, max_instr,
        )
        function["coverage"] = observed_window_coverage
        warnings.append(
            "Function boundaries are unverified; counts describe only the observed window, not the whole function."
        )
        if observed_window_coverage["truncated"] is True:
            failed_sources.append(f"disassemble:{start}:INCOMPLETE_COVERAGE")
            stop_reason = observed_window_coverage["stop_reason"]
            if stop_reason == "instruction_cap":
                warnings.append(
                    "The observed window reached the instruction cap; unobserved instructions may remain."
                )
            elif stop_reason == "decoder_stop":
                warnings.append(
                    "The decoder stopped before the observed window was complete."
                )
            else:
                warnings.append(
                    "Disassembly stopped before the observed window was complete."
                )

    if undecoded_addresses:
        failed_sources.extend(
            f"disassemble:{address}:DECODE_UNAVAILABLE"
            for address in undecoded_addresses
        )
        if exact_function_scope:
            warnings.append(
                "One or more function bytes lack decoded instruction facts; whole-function counts are unavailable."
            )
        else:
            warnings.append(
                "One or more observed addresses lack decoded instruction facts; the window is incomplete."
            )

    if not whole_function_counts_complete:
        incomplete_signal_limitation = (
            "This signal comes from an incomplete or unverified observed window; "
            "unobserved instructions may change the result."
        )
        for signal in signals:
            limitations = signal.get("limitations")
            if isinstance(limitations, list) and incomplete_signal_limitation not in limitations:
                limitations.append(incomplete_signal_limitation)

    xrefs_result = get_xrefs(bridge, start)
    xrefs_source = f"get_xrefs:{start}"
    raw_xrefs_checked, xrefs_error = _xrefs_response_checked(
        xrefs_result, start, xrefs_source,
    )
    raw_xrefs = raw_xrefs_checked or []
    xrefs_failure = _resolver_failure(xrefs_source, xrefs_error) if xrefs_error else None
    if xrefs_failure:
        failure = xrefs_failure
        _record_source_failure(failure, failed_sources, warnings)
        callers: list[dict[str, Any]] = []
    else:
        if not raw_xrefs:
            _record_empty_xref_uncertainty(start, failed_sources, warnings)
        callers, xref_enrichment_failures = _xref_summary(bridge, raw_xrefs, 25)
        for failure in xref_enrichment_failures:
            _record_source_failure(failure, failed_sources, warnings)
    disassembly_observation = {
        "type": "disassembly", "returned": len(instructions), "decoded": decoded_count,
        "requested": max_instr,
    }
    if exact_function_coverage is not None:
        disassembly_observation["coverage"] = exact_function_coverage
    observations.append(disassembly_observation)
    for fact_type, facts in (
            ("calls", calls), ("branches", branches), ("returns", returns),
            ("string_references", string_refs)):
        observation: dict[str, Any] = {"type": fact_type}
        if not whole_function_counts_complete:
            observation.update({
                "observed_count": len(facts),
                "whole_function_count_available": False,
            })
        else:
            observation["count"] = len(facts)
        observations.append(observation)
    observations.append({"type": "xrefs", "sample_count": len(callers)})

    current_args = None
    current = context_before.get("current")
    current_ip = current.get("ip") if isinstance(current, dict) else None
    start_int = _addr_to_int(start)
    end_int = _addr_to_int(end) if end else None
    ip_int = _addr_to_int(current_ip)
    current_in_bound = (
        end_int is None
        or (ip_int <= end_int if function.get("source") == "x64dbg" else ip_int < end_int)
    ) if ip_int is not None else False
    if (used_current_location and ip_int is not None
            and start_int is not None and start_int <= ip_int
            and current_in_bound):
        current_args, args_error, args_failures, args_warnings = _current_call_args_data(
            bridge, stack_args=4, context=context_before,
        )
        if args_error:
            if args_error.get("error", {}).get("code") == "CONTEXT_CHANGED":
                return args_error
            failure = _resolver_failure("current_call_args", args_error)
            _record_source_failure(failure, failed_sources, warnings)
        else:
            failed_sources.extend(args_failures)
            warnings.extend(args_warnings)
            if current_args:
                observations.append({"type": "current_call_args", "ip": current_args.get("ip")})

    changed = _ensure_analysis_context(bridge, context_before, "function analysis")
    if changed:
        return changed
    next_actions = [{"tool": "xrefs", "args": {"addr": start},
                     "reason": "inspect callers and direct references"}]
    if calls and isinstance(calls[0].get("target"), dict) and calls[0]["target"].get("address"):
        next_actions.append({"tool": "examine", "args": {"addr": calls[0]["target"]["address"]},
                             "reason": "inspect the first structured call target"})
    if exact_function_coverage is not None:
        has_more = exact_function_coverage["bytes_complete"] is not True
    else:
        assert observed_window_coverage is not None
        has_more = observed_window_coverage["truncated"] is True
    if inclusive_function_end is not None and not whole_function_counts_complete:
        summary = (
            f"Function {start}-{end}: incomplete analysis coverage with "
            f"{decoded_count} decoded instruction(s); whole-function call and return totals are unavailable"
        )
    elif exact_function_scope:
        summary = (
            f"Function {start}{f'-{end}' if end else ''}: {decoded_count} decoded instruction(s), "
            f"{len(calls)} call(s), {len(string_refs)} string reference(s), {len(callers)} xref sample(s)"
        )
    else:
        scope_name = "symbol-derived window" if function_source == "symbols" else "forward window"
        observed_extent = f" {start}-{end}" if end else f" from {start}"
        prefix = "Observed prefix of" if has_more else "Observed"
        summary = (
            f"{prefix} {scope_name}{observed_extent}: {decoded_count} decoded instruction(s), "
            f"{len(calls)} observed call(s), {len(string_refs)} observed string reference(s), "
            f"{len(callers)} xref sample(s); whole-function totals are unavailable"
        )
    return _ok(
        summary,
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
        **_workflow_fields(
            evidence=observations,
            derivations=derivations,
            signals=signals,
            next_actions=next_actions,
            warnings=list(dict.fromkeys(warnings)),
            failed_sources=list(dict.fromkeys(failed_sources)),
            partial=bool(failed_sources) or not exact_function_scope or (
                exact_function_coverage is not None
                and exact_function_coverage["complete"] is not True
            ),
            truncated=has_more,
        ),
    )


def _current_call_args(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    context_before, context_error = _read_analysis_context(bridge, "current call arguments start context")
    if context_error:
        return context_error
    assert context_before is not None
    stack_args = _int_arg(args, "stack_args", 4, 0, 16)
    data, data_error, failed_sources, warnings = _current_call_args_data(
        bridge, stack_args=stack_args, context=context_before,
    )
    if data_error:
        return data_error
    assert data is not None
    changed = _ensure_analysis_context(bridge, context_before, "current call arguments")
    if changed:
        return changed

    instruction = data.get("instruction") if isinstance(data.get("instruction"), dict) else None
    is_call_site = data.get("is_call_site") is True
    if not is_call_site:
        warnings.append(
            "Current structured instruction is not a CALL; values are a register/stack snapshot, not call arguments."
        )
    observations = [{"type": "instruction", **instruction}] if instruction else []
    derivations = [{
        "type": "calling_convention",
        "method": "Windows x64 ABI register and shadow-space mapping",
        "inputs": {"registers": ["rcx", "rdx", "r8", "r9"], "stack_args": stack_args},
        "result": "win64",
    }]
    signals: list[dict[str, Any]] = []
    target = data.get("call_target")
    if isinstance(target, dict) and isinstance(target.get("name"), str):
        signals.extend(_api_signals(
            target["name"], {"callsite": data.get("ip"), "target": target.get("value")},
            str(target.get("name_source") or "exact_resolver"),
        ))
    summary = (
        f"Current call arguments at {data.get('ip')}" if is_call_site
        else f"Current register/stack snapshot at {data.get('ip')} (not a call site)"
    )
    return _ok(
        summary,
        **data,
        **_workflow_fields(
            evidence=observations,
            derivations=derivations,
            signals=signals,
            warnings=list(dict.fromkeys(warnings)),
            failed_sources=list(dict.fromkeys(failed_sources)),
            partial=bool(failed_sources),
        ),
    )
