from __future__ import annotations

from .common import *

def _search(args: dict[str, Any], bridge: BridgeCall) -> dict[str, Any]:
    if (err := _require_paused(bridge)):
        return err
    find = _str_arg(args, "find")
    pattern = _str_arg(args, "pattern")
    max_results = _int_arg(args, "count", 20, 1, 100)

    if not find or not pattern:
        return _error("MISSING_PARAM", "search requires find and pattern")

    if find == "bytes":
        search_result = _search_bytes_python(bridge, pattern, max_results)
    elif find == "string":
        search_result = _search_string_python(bridge, pattern, max_results)
    else:
        return _error("INVALID_PARAM", f"Unknown search type: {find}")

    if isinstance(search_result, dict) and search_result.get("ok") is False:
        return search_result

    raw_matches, failed_sources = search_result if isinstance(search_result, tuple) else ([], [])
    matches = []
    for m in raw_matches:
        if not isinstance(m, dict):
            continue
        m_addr = m.get("addr")
        entry = {"addr": m_addr, "module": m.get("module")}
        if find == "string":
            entry["string"] = m.get("string")
        if find == "bytes" and m_addr:
            ds = disassemble(bridge, str(m_addr), count=1)
            ds_d = _raw_data(ds)
            if isinstance(ds_d, dict):
                ds_instrs = ds_d.get("instructions", [])
                if isinstance(ds_instrs, list) and ds_instrs:
                    entry["instruction"] = ds_instrs[0].get("instruction")
            if not ds.get("ok") or not isinstance(ds_d, dict):
                failed_sources.append(f"disassemble:search_match:{m_addr}")
        matches.append(entry)
        if len(matches) >= max_results:
            break

    summary = f"Search '{find}': {len(matches)} match(es) for '{pattern}'"
    return _ok(
        summary,
        find=find,
        pattern=pattern,
        count=len(matches),
        matches=matches,
        **_workflow_fields(
            truncated=len(matches) >= max_results,
            warnings=[f"Optional search enrichment failed: {item}" for item in failed_sources],
            failed_sources=failed_sources,
            partial=bool(failed_sources),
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

    # Determine scan range
    if module:
        # Module name or base address
        mod_base = _addr_to_int(module)
        if mod_base is None:
            mod_base = None
            # Try to find by name
            mods_r = get_modules(bridge)
            if not mods_r.get("ok"):
                return _remap_bridge_error(mods_r, "strings module enumeration")
            mods_d = _raw_data(mods_r)
            if not isinstance(mods_d, dict) or not isinstance(mods_d.get("modules"), list):
                return _error("INVALID_RESPONSE", "strings module enumeration returned no module list")
            if isinstance(mods_d, dict):
                for m in mods_d["modules"]:
                    if isinstance(m, dict) and module.lower() in str(m.get("name", "")).lower():
                        mod_base = _addr_to_int(m.get("base"))
                        size = _addr_to_int(m.get("size")) or (256 * 1024)
                        break
        if mod_base is None:
            return _error("NOT_FOUND", f"Module not found: {module}")
        addr = _hex(mod_base)

    if not addr:
        return _error("MISSING_PARAM", "strings requires module or addr[+size]")
    if not size:
        size = 65536  # Default 64K

    addr_int = _addr_to_int(addr)
    if addr_int is None:
        return _error("INVALID_PARAM", f"Invalid address: {addr}")

    results = []
    offset = 0
    previous_tail = b""
    any_read = False
    failed_sources: list[str] = []
    while offset < size and len(results) < max_results:
        chunk_size = min(MAX_MEMORY_CHUNK, size - offset)
        chunk, chunk_error = _read_memory_bytes_checked(
            bridge, addr_int + offset, chunk_size, f"strings read at {_hex(addr_int + offset)}"
        )
        if chunk_error:
            failed_sources.append(f"read_memory:{_hex(addr_int + offset)}")
            offset += chunk_size
            previous_tail = b""
            continue
        assert chunk is not None
        any_read = True
        scan = previous_tail + chunk
        scan_base = addr_int + offset - len(previous_tail)
        for s_addr, text in _extract_ascii_strings(scan, scan_base, min_len=min_len):
            results.append({
                "addr": _hex(s_addr),
                "text": text[:200],
                "length": len(text),
            })
            if len(results) >= max_results:
                break
        previous_tail = scan[-256:]
        offset += chunk_size

    if not any_read:
        return _error("READ_FAILED", f"Cannot read memory at {addr}")

    summary = f"Strings in range: {len(results)} found (min length={min_len})"
    return _ok(
        summary,
        addr=addr,
        size=size,
        min_length=min_len,
        count=len(results),
        strings=results,
        **_workflow_fields(
            truncated=len(results) >= max_results,
            warnings=[f"String scan source failed: {item}" for item in failed_sources],
            failed_sources=failed_sources,
            partial=bool(failed_sources),
        ),
    )
