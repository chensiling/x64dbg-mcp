# agent-analysis-001 Review Round 1

- Baseline: `c1e5323`
- Reviewed commit: `8786cb061578d61effbbff33b32917f724ebd7c9`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: target/event guards do not require one paused target snapshot

**Design:** `docs/architecture/README.md` (State And Lifecycle), `docs/architecture/mcp-result-contract.md` (Output Envelope), and F-10 require plugin ID, PID, image, generation, event, and debugger state to remain coherent during collection.

**Code:** `mcp-server/agent_tools/common.py:37`, `common.py:322-367`, and `common.py:379-447` omit `target_image` and paused state from analysis/cursor identity. `mcp-server/agent_tools/state.py:5-135` has no completion guard, so `data.target/event` can disagree with the final top-level context.

External failure injection returned `ok=true` when a strings scan changed from paused to running with the same event, and when `target_image` changed from `A.exe` to `B.exe`. A status fixture also returned target/event A in `data` and target/event B in `context`. Require paused before and after, bind the full target identity into cursors, and reject mixed status snapshots.

### 2. P1 blocking: unavailable decode facts still drive control behavior

**Design:** `docs/architecture/README.md` (Ownership) and F-09 require deterministic engine facts; an instruction with `decoded=false` cannot authorize a call, return, or trap conclusion.

**Code:** `mcp-server/agent_tools/common.py:1768-1769`, `common.py:2029-2033`, and `common.py:2266-2279` consume mnemonic/call fields without a decoded gate. `mcp-server/agent_tools/movement.py:321-342` can issue an additional `debug_step_in` after treating an undecoded instruction as RET.

Fixtures confirmed that undecoded `ret` passes `_instruction_is_return`, undecoded `int3` becomes `trap_or_exception`, and undecoded CALL is reported as a call site. Gate all deterministic use on `decoded is True`; undecoded records may retain display data only with unavailable fact confidence.

### 3. P1 blocking: operand snapshots are emitted as static targets and references

**Design:** `docs/architecture/mcp-result-contract.md` (Evidence Classes) and F-09 require reproducible facts with correct resolver semantics, including direct/indirect targets and LEA behavior.

**Code:** `mcp-server/agent_tools/common.py:1772-1806` resolves any operand as a target, `common.py:1809-1835` promotes ordinary register `value` fields to references, and `common.py:1860-1885` calls target resolution for every decoded instruction rather than control flow only.

An external fixture made `mov rax, rbx` expose the current RBX value as both `target` and `reference`; a LEA fixture exposed dereferenced memory scalar `0xDEADBEEF` as its target despite correctly saying LEA does not dereference. Restrict target resolution to CALL/branch instructions, treat register values as explicitly dynamic snapshots only where appropriate, and use LEA's effective address without dereferencing it.

### 4. P1 blocking: the readable scan plan omits valid bytes and overstates coverage

**Design:** `docs/architecture/mcp-result-contract.md` (Errors And Empty Results), the `agent-analysis-001` objective, and F-12 require complete coverage, typed gaps, and no successful empty result after an incomplete source.

**Code:** `mcp-server/agent_tools/common.py:664-718` merges adjacent ranges only when labels match and treats execute-only `PAGE_EXECUTE` as readable. Byte carry and string extractor state reset per range at `common.py:856-863` and `common.py:1076-1082`. `mcp-server/agent_tools/discover.py:296-312` scans module/range strings directly without intersecting the memory map.

Fixtures found zero matches for a byte pattern and a string spanning two contiguous readable pages whose `info` labels differed, while coverage reported `complete=true`. A readable/no-access/readable range made `strings` skip the memory map and fail one 64 KiB read, losing strings on both readable sides. A committed execute-only page was also admitted to the readable plan. Build one strict map-intersection plan, whitelist readable protections, preserve stream state across truly contiguous regions regardless of annotation, and reset only at real gaps/failures.

### 5. P1 blocking: partial pages issue cursors that permanently lose results

**Design:** `docs/architecture/mcp-result-contract.md` (Errors And Empty Results) and F-12 require a cursor tied to effective coverage and paged concatenation equivalent to a complete one-shot scan.

**Code:** `mcp-server/agent_tools/discover.py:97-144` and `discover.py:318-325` derive `has_more/cursor` only from `count+1`; failed ranges from `common.py:871-877` and `common.py:1092-1100` are not represented in resume state.

With ALPHA in a transiently failed first chunk and BRAVO/CHARLIE in the second, page 1 returned BRAVO with `partial=true` and a cursor. After recovery, page 2 returned CHARLIE; concatenation permanently omitted ALPHA, while one-shot returned all three. Do not issue a continuation for incomplete coverage unless the cursor carries and revisits every failed interval and cumulative coverage.

### 6. P1 blocking: the UTF-16LE scanner rejects valid strings and emits misaligned records

**Design:** `docs/plan/tasks/agent-analysis-001.md` (Verification) and F-12 require UTF-16LE support across chunks with deduplication.

**Code:** `mcp-server/agent_tools/common.py:953-1010` decodes one 16-bit code unit at a time and probes both byte alignments heuristically. It cannot combine surrogate pairs and can accept a second, odd-aligned interpretation.

`AB\U0001F600CD` encoded as valid UTF-16LE returned a complete successful empty result; a CJK fixture produced both the valid record and odd-aligned text. Use a bounded streaming UTF-16LE decoder with surrogate state, preserve it across chunks, and suppress overlapping alignment artifacts.

### 7. P2 blocking: malformed and failed structured sources can become empty success

**Design:** `docs/architecture/mcp-result-contract.md` (Errors And Empty Results) and F-09 require typed required-source failures and explicit partial optional-source failures.

**Code:** `mcp-server/agent_tools/common.py:1720-1765` validates nested operand/immediate/memory/read facts only shallowly; `scalar_available=true` without `scalar_value` passes. `common.py:1888-1997` silently drops several resolver/read failures. `common.py:2088-2106` re-fetches xrefs and converts a second-call failure to `[]`; `mcp-server/agent_tools/analysis.py:397-405` therefore reports complete empty callers.

An alternating xref fixture returned one xref on the validated call and failed the duplicate call; `analyze_function` returned `ok=true`, `partial=false`, and `xrefs=[]`. Validate nested variants, reuse the validated payload, and propagate every optional resolver/read failure through `failed_sources`.

### 8. P2 blocking: string-signal evidence reports the instruction address as the string address

**Design:** `docs/architecture/mcp-result-contract.md` (Evidence Classes) and F-11 require limited signals backed by accurate observations.

**Code:** `mcp-server/agent_tools/analysis.py:384-393` stores the callsite in `addr` and the string location in `ref`; `mcp-server/agent_tools/common.py:1678-1683` chooses `addr` first. A URL at `0x9000` referenced by instruction `0x1000` was reported with evidence address `0x1000`. Return distinct `instruction_address` and `string_address` fields, with the latter as the signal location.

### 9. P2 blocking: scanner work has no enforceable per-call resource bound

**Design:** the `agent-analysis-001` complete-coverage objective and F-12 require continuation metadata for scans that cannot finish in one bounded call.

**Code:** `mcp-server/agent_tools/definitions.py:523` has no search-pattern length limit; `mcp-server/agent_tools/discover.py:247-271` allows a 1 GiB explicit range and bypasses that limit for authoritative module sizes; loops at `common.py:856-902` and `common.py:1076-1107` have no range, chunk, byte, or time budget. String pagination rescans the full scope on every page.

Bound pattern size, normalized ranges, failed intervals, chunks/bytes per call, and cursor state. Budget exhaustion must return `has_more=true` with a resumable cursor rather than monopolizing the broker.

### 10. P3 non-blocking: dotted API normalization can create a false exact-name signal

**Design:** F-11 permits limited rule signals but requires the match method and limitation to be honest.

**Code:** `mcp-server/agent_tools/common.py:1602-1619` strips every dotted prefix. `widget.send` therefore produces `api.network.socket` with `match_method=normalized_exact_name`. Restrict qualification stripping to known module/symbol forms or report the looser method. The existing signal limitation prevents this precision issue from blocking the round by itself.

## Verified Behaviors

- Direct and indirect decoded CALL fixtures use structured fields; misleading display text does not override them.
- RET and LEA display text is not parsed in Agent Tools.
- `SendMessageW` maps to a limited `user_interface` signal, while exact `send` maps to a limited network signal; no behavior finding is emitted.
- Exact module-name/base resolution uses authoritative `get_module_info` base, size, name, and path.
- Normal overlap pagination, exact-count `count+1`, HMAC tamper rejection, query/count/scope/plan/plugin/PID/generation/event binding, ASCII and basic UTF-16LE cross-chunk strings passed existing fixtures. Target image/state binding remains covered by Finding 1.

## Verification Run

- `python -m unittest discover -s mcp-server\tests -v`: 57/57 passed.
- `python -m py_compile` over every Python file under `mcp-server`: passed.
- Independent `jsonschema` meta-validation: 25/25 input/output schema pairs passed.
- Static `rg` audit found no Agent Tool regex/split parsing of instruction display text for deterministic facts.
- External inline fixtures covered state/image changes, mixed status context, decoded=false RET/INT3, ordinary operands, LEA, malformed scalar facts, map gaps, label boundaries, execute-only pages, surrogate pairs, transient read failures, cursor concatenation, and duplicate-xref failure.
- `git diff --check c1e5323 8786cb061578d61effbbff33b32917f724ebd7c9`: passed.

No live x64dbg operation or mutation was performed. Real plugin event timing, memory protection behavior, and packaged broker pagination remain for the final unified deployment test.

## Conclusion

`blocked`

The commit passes its added regression suite, but Findings 1-9 violate F-09 through F-12 delivery contracts and require implementation changes before merge.
