from __future__ import annotations

from .common import *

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

    context_before, context_error = _read_analysis_context(bridge, "search start context")
    if context_error:
        return context_error
    assert context_before is not None
    ranges, range_error = _readable_ranges_checked(bridge)
    if range_error:
        return range_error
    if not ranges:
        return _error("NO_READABLE_RANGES", "Memory map contains no readable ranges")
    plan_hash = _range_plan_hash(ranges)
    scope = {"kind": "process_readable_memory"}

    resume_at: int | None = None
    last_string_key: tuple[int, str, int] | None = None
    if find == "bytes":
        needle = _hex_to_bytes(pattern)
        if not needle:
            return _error("INVALID_PARAM", "byte search pattern must be even-length hex")
        canonical_query = _bytes_to_hex(needle)
        encodings = ["bytes"]
        min_length = 0
        sort = "address"
    else:
        canonical_query = _normalize_search_text(pattern)
        if not canonical_query:
            return _error("INVALID_PARAM", "string search pattern is empty after normalization")
        needle = None
        encodings = ["ascii", "utf-16-le"]
        min_length = 2
        sort = "address,encoding,byte_length"

    binding = _cursor_binding(
        "search", find, canonical_query, scope, min_length, encodings, sort,
        max_results, plan_hash, context_before,
    )
    if cursor_text:
        payload, cursor_error = _validate_analysis_cursor(cursor_text, binding)
        if cursor_error:
            return cursor_error
        assert payload is not None
        if find == "bytes":
            last_key = payload["last_key"]
            if not isinstance(last_key, list) or len(last_key) != 1:
                return _error("INVALID_CURSOR", "Byte-search cursor has an invalid last key")
            last_address = _addr_to_int(last_key[0])
            if last_address is None or last_address >= MAX_X64_ADDRESS:
                return _error("INVALID_CURSOR", "Byte-search cursor address is invalid")
            resume_at = last_address + 1
            expected_resume = {
                "strategy": "last_match_plus_one",
                "address": _hex(resume_at),
                "overlap": str(len(needle or b"") - 1),
            }
            if payload["resume"] != expected_resume:
                return _error("INVALID_CURSOR", "Byte-search cursor resume state is invalid")
        else:
            last_string_key = _parse_string_cursor_key(payload["last_key"])
            if last_string_key is None or payload["resume"] != {"strategy": "rescan_after_key"}:
                return _error("INVALID_CURSOR", "String-search cursor state is invalid")

    if find == "bytes":
        assert needle is not None
        search_result = _scan_bytes_ranges(bridge, ranges, needle, max_results + 1, resume_at)
    else:
        search_result = _scan_string_ranges(
            bridge, ranges, min_length, max_results + 1, last_string_key, canonical_query
        )

    if isinstance(search_result, dict):
        changed = _ensure_analysis_context(bridge, context_before, "search")
        if changed:
            return changed
        return search_result

    if find == "bytes":
        raw_matches, failed_sources, coverage, _ = search_result
    else:
        raw_matches, failed_sources, coverage = search_result
    has_more = len(raw_matches) > max_results
    page_matches = raw_matches[:max_results]

    matches = []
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
            })
        if find == "bytes" and m_addr:
            ds = disassemble(bridge, str(m_addr), count=1)
            ds_d = _raw_data(ds)
            if isinstance(ds_d, dict):
                ds_instrs = ds_d.get("instructions")
                if isinstance(ds_instrs, list) and ds_instrs:
                    entry["instruction"] = ds_instrs[0].get("instruction")
            if (not ds.get("ok") or not isinstance(ds_d, dict)
                    or not isinstance(ds_d.get("instructions"), list)):
                failed_sources.append(f"disassemble:search_match:{m_addr}")
        matches.append(entry)
    changed = _ensure_analysis_context(bridge, context_before, "search")
    if changed:
        return changed
    next_cursor = None
    if has_more and matches:
        if find == "bytes":
            last_address = _addr_to_int(matches[-1]["addr"])
            assert last_address is not None and needle is not None
            next_cursor = _encode_analysis_cursor(
                binding,
                {"strategy": "last_match_plus_one", "address": _hex(last_address + 1),
                 "overlap": str(len(needle) - 1)},
                [_hex(last_address)],
            )
        else:
            next_cursor = _encode_analysis_cursor(
                binding, {"strategy": "rescan_after_key"},
                _serialized_string_key(page_matches[-1]),
            )
    coverage.update({"scope": scope, "range_plan_hash": plan_hash})

    summary = f"Search '{find}': {len(matches)} match(es) for '{pattern}'"
    return _ok(
        summary,
        find=find,
        pattern=pattern,
        count=len(matches),
        matches=matches,
        coverage=coverage,
        **_workflow_fields(
            evidence=[{"type": "search_coverage", **coverage}],
            truncated=has_more,
            warnings=[f"Optional search enrichment failed: {item}" for item in failed_sources],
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

    ranges = [(addr_int, size, label)]
    plan_hash = _range_plan_hash(ranges)
    binding = _cursor_binding(
        "strings", "strings", "", scope, min_len, ["ascii", "utf-16-le"],
        "address,encoding,byte_length", max_results, plan_hash, context_before,
    )
    last_key = None
    if cursor_text:
        payload, cursor_error = _validate_analysis_cursor(cursor_text, binding)
        if cursor_error:
            return cursor_error
        assert payload is not None
        last_key = _parse_string_cursor_key(payload["last_key"])
        if last_key is None or payload["resume"] != {"strategy": "rescan_after_key"}:
            return _error("INVALID_CURSOR", "String cursor state is invalid")

    scan_result = _scan_string_ranges(bridge, ranges, min_len, max_results + 1, last_key)
    changed = _ensure_analysis_context(bridge, context_before, "strings")
    if changed:
        return changed
    if isinstance(scan_result, dict):
        return scan_result
    raw_results, failed_sources, coverage = scan_result
    has_more = len(raw_results) > max_results
    results = raw_results[:max_results]
    next_cursor = None
    if has_more and results:
        next_cursor = _encode_analysis_cursor(
            binding, {"strategy": "rescan_after_key"}, _serialized_string_key(results[-1])
        )
    coverage.update({"scope": scope, "range_plan_hash": plan_hash})
    observations = [
        {"type": "string", "address": item["addr"], "encoding": item["encoding"],
         "byte_length": item["byte_length"], "terminated": item["terminated"]}
        for item in results
    ]
    observations.append({"type": "string_scan_coverage", **coverage})
    signals = [signal for item in results for signal in _string_signals(item, "strings")]

    summary = f"Strings in range: {len(results)} found (min length={min_len})"
    return _ok(
        summary,
        addr=addr,
        size=size,
        min_length=min_len,
        count=len(results),
        strings=results,
        module=module_info,
        coverage=coverage,
        **_workflow_fields(
            evidence=observations,
            signals=signals,
            truncated=has_more,
            warnings=[f"String scan source failed: {item}" for item in failed_sources],
            failed_sources=failed_sources,
            partial=bool(failed_sources),
            has_more=has_more,
            cursor=next_cursor,
        ),
    )
