from __future__ import annotations

from .common import *

_STRING_CURSOR_WARNING = (
    "The opaque continuation cursor may contain potentially sensitive target-memory "
    "read-ahead; do not decode, inspect, log, or modify it."
)


def _search(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    find = _str_arg(args, "find")
    pattern = _str_arg(args, "pattern")
    max_results = _int_arg(args, "count", 20, 1, 100)
    cursor_text = _str_arg(args, "cursor")

    if not find or not pattern:
        return _error("MISSING_PARAM", "search requires find and pattern")

    if find not in {"bytes", "string"}:
        return _error("INVALID_PARAM", f"Unknown search type: {find}")

    if find == "bytes":
        needle = _hex_to_bytes(pattern)
        if not needle:
            return _error("INVALID_PARAM", "byte search pattern must be even-length hex")
        if len(needle) > MAX_SCAN_PATTERN_BYTES:
            return _error(
                "RESOURCE_LIMIT",
                f"byte search pattern exceeds {MAX_SCAN_PATTERN_BYTES} bytes",
            )
        canonical_query = _bytes_to_hex(needle)
        encodings = ["bytes"]
        min_length = 0
        sort = "address"
    else:
        if len(pattern) > MAX_SCAN_QUERY_CHARS:
            return _error(
                "RESOURCE_LIMIT",
                f"string search pattern exceeds {MAX_SCAN_QUERY_CHARS} characters",
            )
        canonical_query = _normalize_search_text(pattern)
        if not canonical_query:
            return _error("INVALID_PARAM", "string search pattern is empty after normalization")
        if len(canonical_query) > MAX_SCAN_QUERY_CHARS:
            return _error(
                "RESOURCE_LIMIT",
                f"normalized string query exceeds {MAX_SCAN_QUERY_CHARS} characters",
            )
        needle = None
        encodings = ["ascii", "utf-16-le"]
        min_length = 2
        sort = "finalization_order"

    context_before, context_error = _read_analysis_context(bridge, "search start context")
    if context_error:
        return context_error
    assert context_before is not None
    ranges, plan_metadata, range_error = _readable_ranges_checked(bridge)
    if range_error:
        return range_error
    if not ranges:
        return _error("NO_READABLE_RANGES", "Memory map contains no readable ranges")
    plan_hash = _range_plan_hash(ranges)
    scope = {"kind": "process_readable_memory"}

    binding = _cursor_binding(
        "search", find, canonical_query, scope, min_length, encodings, sort,
        max_results, plan_hash, context_before,
    )
    resume: dict[str, Any] | None = None
    if cursor_text:
        payload, cursor_error = _validate_analysis_cursor(cursor_text, binding)
        if cursor_error:
            return cursor_error
        assert payload is not None
        if find == "bytes":
            last_key = payload["last_key"]
            if not isinstance(last_key, list) or len(last_key) > 1:
                return _error("INVALID_CURSOR", "Byte-search cursor has an invalid last key")
            if last_key and _addr_to_int(last_key[0]) is None:
                return _error("INVALID_CURSOR", "Byte-search cursor address is invalid")
        else:
            last_key = payload["last_key"]
            if last_key != [] and _parse_string_cursor_key(last_key) is None:
                return _error("INVALID_CURSOR", "String-search cursor state is invalid")
        resume = payload["resume"]

    if find == "bytes":
        assert needle is not None
        search_result = _scan_bytes_ranges(
            bridge, ranges, needle, max_results + 1, plan_metadata, resume,
        )
    else:
        search_result = _scan_string_ranges(
            bridge, ranges, min_length, max_results + 1, plan_metadata,
            canonical_query, resume,
        )

    if isinstance(search_result, dict):
        changed = _ensure_analysis_context(bridge, context_before, "search")
        if changed:
            return changed
        return search_result

    raw_matches, failed_sources, failure_details, coverage, outcome = search_result
    page_matches = raw_matches[:max_results]

    resume_state: dict[str, Any] | None = None
    if len(raw_matches) > max_results:
        if find == "bytes":
            candidate_resume = outcome.get("resume")
            if not isinstance(candidate_resume, dict):
                return _error("INVALID_RESPONSE", "Byte scanner omitted result-limit continuation state")
            resume_state = deepcopy(candidate_resume)
            resume_state["pending"] = [str(item["addr"]) for item in raw_matches[max_results:]]
        else:
            candidate_resume = outcome.get("resume")
            if not isinstance(candidate_resume, dict):
                return _error("INVALID_RESPONSE", "String scanner omitted result-limit continuation state")
            resume_state = deepcopy(candidate_resume)
            resume_state["pending"] = deepcopy(raw_matches[max_results:])
    elif outcome.get("reason") == "budget":
        candidate_resume = outcome.get("resume")
        if not isinstance(candidate_resume, dict):
            return _error("INVALID_RESPONSE", "Scanner omitted budget continuation state")
        resume_state = deepcopy(candidate_resume)

    matches = []
    warnings: list[str] = []
    for m in page_matches:
        if not isinstance(m, dict):
            continue
        m_addr = m.get("addr")
        entry = {"addr": m_addr, "module": m.get("module")}
        if find == "string":
            entry.update({
                "string": m.get("text"),
                "encoding": m.get("encoding"),
                "length": m.get("length"),
                "byte_length": m.get("byte_length"),
                "text_truncated": m.get("text_truncated"),
                "terminated": m.get("terminated"),
                "alignment": m.get("alignment"),
                "ambiguous": m.get("ambiguous"),
                "overlap_group": m.get("overlap_group"),
                "limitation": m.get("limitation"),
                "finalization_order": m.get("finalization_order"),
            })
        if find == "bytes" and m_addr:
            ds = disassemble(bridge, str(m_addr), count=1)
            ds_d = _raw_data(ds)
            if ds.get("ok") and isinstance(ds_d, dict):
                ds_instrs = ds_d.get("instructions")
                if isinstance(ds_instrs, list) and ds_instrs and isinstance(ds_instrs[0], dict):
                    entry["instruction"] = ds_instrs[0].get("instruction")
                else:
                    failure = {
                        "source": f"disassemble:search_match:{m_addr}",
                        "code": "INVALID_RESPONSE",
                        "message": "disassembler returned no instruction list",
                    }
                    failed_sources.append(f"{failure['source']}:{failure['code']}")
                    warnings.append(
                        f"Optional source failed: {failure['source']} ({failure['code']}): {failure['message']}"
                    )
            else:
                failure = _resolver_failure(f"disassemble:search_match:{m_addr}", ds)
                failed_sources.append(f"{failure['source']}:{failure['code']}")
                warnings.append(
                    f"Optional source failed: {failure['source']} ({failure['code']}): {failure['message']}"
                )
        matches.append(entry)
    changed = _ensure_analysis_context(bridge, context_before, "search")
    if changed:
        return changed
    next_cursor = None
    if resume_state is not None:
        try:
            if find == "bytes":
                next_cursor = _encode_analysis_cursor(
                    binding, resume_state,
                    [str(matches[-1]["addr"])] if matches else [],
                )
            else:
                next_cursor = _encode_analysis_cursor(
                    binding, resume_state,
                    _serialized_string_key(page_matches[-1]) if page_matches else [],
                )
        except ValueError as exc:
            return _error("RESOURCE_LIMIT", f"Search continuation state is not representable: {exc}")
    has_more = next_cursor is not None
    retry_required = outcome.get("reason") == "read_failure"
    if find == "string" and any(item.get("ambiguous") is True for item in page_matches):
        warnings.append(
            "Some string matches have overlapping valid decodings; inspect overlap_group and limitation."
        )
    if has_more and find == "string":
        warnings.append(_STRING_CURSOR_WARNING)
    if retry_required:
        warnings.append(
            "Memory coverage failed after earlier results; no cursor was issued. Retry the original query after recovery."
        )
    coverage.update({
        "scope": scope,
        "range_plan_hash": plan_hash,
        "stop_reason": outcome.get("reason"),
        "retry_required": retry_required,
    })

    summary = f"Search '{find}': {len(matches)} match(es) for '{pattern}'"
    return _ok(
        summary,
        find=find,
        pattern=pattern,
        sort=sort,
        count=len(matches),
        matches=matches,
        coverage=coverage,
        **_workflow_fields(
            evidence=[{"type": "search_coverage", **coverage}],
            truncated=has_more,
            warnings=list(dict.fromkeys(warnings)),
            failed_sources=failed_sources,
            partial=bool(failed_sources),
            has_more=has_more,
            cursor=next_cursor,
        ),
    )


def _symbols(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    query = _str_arg(args, "query").lower()
    module_filter = _str_arg(args, "module").lower()
    if not query:
        return _error("MISSING_PARAM", "symbols requires query")

    mods_r = get_modules(bridge)
    if not mods_r.get("ok"):
        return _remap_bridge_error(mods_r, "symbols module enumeration")
    mods_d = _raw_data(mods_r)
    if not isinstance(mods_d, dict) or not isinstance(mods_d.get("modules"), list):
        return _error("INVALID_RESPONSE", "symbols module enumeration returned no module list")
    modules_list = mods_d["modules"]

    results = []
    failed_sources: list[str] = []
    selected_modules = 0
    successful_sources = 0
    for mod in (modules_list if isinstance(modules_list, list) else []):
        if not isinstance(mod, dict):
            continue
        mod_name = str(mod.get("name", "")).lower()
        if module_filter and module_filter not in mod_name:
            continue
        mod_base = mod.get("base")
        if not mod_base:
            continue
        selected_modules += 1
        syms_r = get_symbols(bridge, str(mod_base))
        syms_d = _raw_data(syms_r)
        if not syms_r.get("ok") or not isinstance(syms_d, dict) or not isinstance(syms_d.get("symbols"), list):
            failed_sources.append(f"get_symbols:{mod_name or mod_base}")
            continue
        successful_sources += 1
        syms_list = syms_d["symbols"]
        for s in (syms_list if isinstance(syms_list, list) else []):
            if not isinstance(s, dict):
                continue
            name = str(s.get("undecorated") or s.get("decorated") or "").lower()
            if query in name:
                results.append({
                    "name": s.get("undecorated") or s.get("decorated"),
                    "addr": s.get("address"),
                    "module": mod_name,
                    "type": s.get("type"),
                })
                if len(results) >= 50:
                    break
        if len(results) >= 50:
            break

    if selected_modules and successful_sources == 0 and failed_sources:
        return _error(
            "SYMBOL_SOURCE_FAILED",
            "All selected module symbol sources failed",
            failed_sources=failed_sources,
        )

    summary = f"Symbols matching '{query}': {len(results)} found"
    return _ok(
        summary,
        query=query,
        count=len(results),
        symbols=results,
        **_workflow_fields(
            truncated=len(results) >= 50,
            warnings=[f"Symbol source failed: {item}" for item in failed_sources],
            failed_sources=failed_sources,
            partial=bool(failed_sources),
        ),
    )


def _strings(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    module = _str_arg(args, "module")
    addr = _str_arg(args, "addr")
    size = _int_arg(args, "size", 0, 0, 1024 * 1024 * 1024)
    min_len = _int_arg(args, "min_length", 4, 1, 256)
    max_results = _int_arg(args, "count", 100, 1, 500)
    cursor_text = _str_arg(args, "cursor")

    if bool(module) == bool(addr):
        return _error("MISSING_PARAM" if not module else "INVALID_PARAM",
                      "strings requires exactly one of module or addr")
    context_before, context_error = _read_analysis_context(bridge, "strings start context")
    if context_error:
        return context_error
    assert context_before is not None

    module_info = None
    if module:
        if "size" in args:
            return _error("INVALID_PARAM", "size cannot override a module scan; the complete module is scanned")
        module_info, resolution_source, module_error = _resolve_module_arg_checked(
            bridge, module, require_base_match=True
        )
        if module_error:
            return module_error
        assert module_info is not None
        addr_int = _addr_to_int(module_info.get("base"))
        size = _addr_to_int(module_info.get("size")) or 0
        assert addr_int is not None
        addr = _hex(addr_int)
        scope = {
            "kind": "module",
            "base": addr,
            "size": _hex(size),
            "name": str(module_info.get("name")),
            "resolution": str(resolution_source),
        }
        label = str(module_info.get("name"))
    else:
        if "size" not in args:
            return _error("MISSING_PARAM", "strings with addr requires an explicit size")
        if size <= 0:
            return _error("INVALID_PARAM", "strings size must be greater than zero")
        addr_int = _addr_to_int(addr)
        if addr_int is None:
            return _error("INVALID_ADDRESS", f"Invalid address: {addr}")
        if addr_int > MAX_X64_ADDRESS - (size - 1):
            return _error("INVALID_PARAM", "strings range exceeds the x64 address space")
        addr = _hex(addr_int)
        scope = {"kind": "range", "base": addr, "size": _hex(size)}
        label = ""

    requested_ranges = [(addr_int, size, label)]
    ranges, plan_metadata, range_error = _readable_ranges_checked(bridge, requested_ranges)
    if range_error:
        return range_error
    if not ranges:
        return _error("NO_READABLE_RANGES", "String scan scope contains no readable ranges")
    plan_hash = _range_plan_hash(ranges)
    binding = _cursor_binding(
        "strings", "strings", "", scope, min_len, ["ascii", "utf-16-le"],
        "finalization_order", max_results, plan_hash, context_before,
    )
    resume: dict[str, Any] | None = None
    if cursor_text:
        payload, cursor_error = _validate_analysis_cursor(cursor_text, binding)
        if cursor_error:
            return cursor_error
        assert payload is not None
        if payload["last_key"] != [] and _parse_string_cursor_key(payload["last_key"]) is None:
            return _error("INVALID_CURSOR", "String cursor state is invalid")
        resume = payload["resume"]

    scan_result = _scan_string_ranges(
        bridge, ranges, min_len, max_results + 1, plan_metadata, "", resume,
    )
    changed = _ensure_analysis_context(bridge, context_before, "strings")
    if changed:
        return changed
    if isinstance(scan_result, dict):
        return scan_result
    raw_results, failed_sources, failure_details, coverage, outcome = scan_result
    results = raw_results[:max_results]
    resume_state: dict[str, Any] | None = None
    if len(raw_results) > max_results:
        candidate_resume = outcome.get("resume")
        if not isinstance(candidate_resume, dict):
            return _error("INVALID_RESPONSE", "String scanner omitted result-limit continuation state")
        resume_state = deepcopy(candidate_resume)
        resume_state["pending"] = deepcopy(raw_results[max_results:])
    elif outcome.get("reason") == "budget":
        candidate_resume = outcome.get("resume")
        if not isinstance(candidate_resume, dict):
            return _error("INVALID_RESPONSE", "String scanner omitted budget continuation state")
        resume_state = deepcopy(candidate_resume)
    next_cursor = None
    if resume_state is not None:
        try:
            next_cursor = _encode_analysis_cursor(
                binding, resume_state, _serialized_string_key(results[-1]) if results else [],
            )
        except ValueError as exc:
            return _error("RESOURCE_LIMIT", f"String continuation state is not representable: {exc}")
    has_more = next_cursor is not None
    retry_required = outcome.get("reason") == "read_failure"
    coverage.update({
        "scope": scope,
        "range_plan_hash": plan_hash,
        "stop_reason": outcome.get("reason"),
        "retry_required": retry_required,
    })
    observations = [
        {"type": "string", "address": item["addr"], "encoding": item["encoding"],
         "byte_length": item["byte_length"], "terminated": item["terminated"],
         "alignment": item["alignment"], "ambiguous": item["ambiguous"],
         "overlap_group": item["overlap_group"], "limitation": item["limitation"],
         "finalization_order": item["finalization_order"]}
        for item in results
    ]
    observations.append({"type": "string_scan_coverage", **coverage})
    signals = [signal for item in results for signal in _string_signals(item, "strings")]
    warnings: list[str] = []
    if any(item.get("ambiguous") is True for item in results):
        warnings.append(
            "Some strings have overlapping valid decodings; inspect overlap_group and limitation."
        )
    if has_more:
        warnings.append(_STRING_CURSOR_WARNING)
    if int(plan_metadata.get("excluded_bytes", "0")):
        warnings.append("Non-readable or guarded bytes were excluded from the requested scan scope.")
    if retry_required:
        warnings.append(
            "Memory coverage failed after earlier results; no cursor was issued. Retry the original query after recovery."
        )

    summary = f"Strings in range: {len(results)} found (min length={min_len})"
    return _ok(
        summary,
        addr=addr,
        size=size,
        min_length=min_len,
        sort="finalization_order",
        count=len(results),
        strings=results,
        module=module_info,
        coverage=coverage,
        **_workflow_fields(
            evidence=observations,
            signals=signals,
            truncated=has_more,
            warnings=warnings,
            failed_sources=failed_sources,
            partial=bool(failed_sources),
            has_more=has_more,
            cursor=next_cursor,
        ),
    )
