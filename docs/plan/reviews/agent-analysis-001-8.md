# agent-analysis-001 Review Round 8

- Previous review: `docs/plan/reviews/agent-analysis-001-7.md`
- Fix commit: `3505f6b0686a390d9cba05262bbf0a310a492c89`
- Scope: F-09 through F-12; full task-path review

## Findings

### 1. P1 blocking: module summary accepts another module's imports as API evidence

**Design:** `docs/architecture/README.md:30-32,49-51`, `docs/architecture/mcp-result-contract.md:69-83`, and F-11 require deterministic composition, direct observations, and rule signals backed by the source actually requested.

**Code:** `mcp-server/agent_tools/analysis.py:7-15` validates only that a collection field is a list. Calls at `analysis.py:59-67` do not bind `enum_imports`, `enum_exports`, or `get_symbols` response identity to the requested module base. `analysis.py:101-126` then treats names from that unbound collection as imports of the selected module and emits API signals.

An independent fixture requested `module_summary(module="notepad.exe")` at base `0x100000`, but returned `enum_imports.module_base="0x200000"` with an exact `send` import at `0x200100`. The result was `ok=true`, `partial=false` and emitted `api.network.socket` with `module="notepad.exe"`. Validate canonical returned module identity, count, and item fields before observations, fallback derivations, or signals; malformed optional sources must be failed sources and signal-free.

### 2. P1 blocking: name-selected module scans can be redirected by unbound metadata

**Design:** `docs/architecture/README.md:30-32,49-50`, `docs/architecture/mcp-result-contract.md:69-83`, the task complete-coverage objective, and F-12 require the effective scan scope to be the module the user selected.

**Code:** `mcp-server/agent_tools/common.py:2564-2577` checks only that `get_module_info` is internally parseable. After exact name selection, `common.py:2615-2644` does not require the returned base/name to match the selected module entry. `mcp-server/agent_tools/discover.py:328-359` trusts that result as the string-scan base, size, name, and cursor scope.

An independent fixture selected `notepad.exe` at `0x100000`, then returned valid-looking `user32.dll` metadata at `0x200000` from `get_module_info(addr="0x100000")`. `strings(module="notepad.exe")` returned `ok=true`, `partial=false`, scanned `0x200000`, and exposed a string placed only in `user32.dll`. Bind canonical metadata to the selected base and name (and current-IP containment for the default path) before scanning.

### 3. P1 blocking: function and disassembly facts are not bound to the analyzed address

**Design:** `docs/architecture/README.md:30-32,49-50`, `docs/architecture/mcp-result-contract.md:69-83`, and F-09 require structured instruction facts to describe the requested location; malformed required facts must not authorize targets or signals.

**Code:** `mcp-server/agent_tools/analysis.py:213-239` accepts function bounds without requiring inner `ok=true`, canonical fields, size consistency, or containment of the requested address. `analysis.py:311-321` validates individual instruction shapes but not the disassembly response address/count or its first instruction against the request. The same omission exists for current-IP analysis at `mcp-server/agent_tools/common.py:3438-3453`.

One fixture requested `analyze_function(addr="0x100000")`, returned function bounds `0x200000-0x200100`, and supplied a structured CALL at `0x100000`; the result was `ok=true`, `partial=false`, retained the contradictory scope, and emitted `api.network.socket`. A second fixture reported IP `0x100000` but returned a CALL instruction at `0x100100` to `current_call_args`; it also emitted the API signal. Bind function bounds and disassembly envelope/instruction addresses to each effective request before consuming structured facts.

## Round 7 Closure

The Round 7 findings are closed at this commit:

- Exhaustive immediate-size checks over `0..65` accepted only `{1,2,4,8,16,32,64}`.
- Checked reads rejected missing, foreign, noncanonical, or mismatched response `addr`/`size`. Required failures retained `INVALID_RESPONSE`; optional failures were partial and produced no string evidence or signals.
- Label, module, and symbol resolver matrices enforced request binding, canonical fields, containment, types, normal no-label misses, and symbol-cache failure replay across both `analyze_function` and `current_call_args`.

## Verification

- `python -m unittest discover -s mcp-server\tests -v`: 105/105 passed (67 analysis-contract tests).
- Independent adversarial fixtures covered all SDK immediate sizes, six read-identity mutations, later required-read partial behavior, optional analyze/stack/examine reads, resolver shape matrices, and cached symbol failure replay.
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Draft 2020-12 schema validation: 25/25 tools and all 50 input/output schemas passed.
- Static audit found no Agent Tool parsing of instruction display text for deterministic facts.
- `git diff --check HEAD`: passed before this review; the worktree was clean.

No live x64dbg connection, execution, or mutation was performed.

## Conclusion

`blocked`

The Round 7 changes are correct, but Findings 1-3 allow unbound bridge data to become direct evidence, scan output, or API signals. They must be fixed and independently re-reviewed before merge.
