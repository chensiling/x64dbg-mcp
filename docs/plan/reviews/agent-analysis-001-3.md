# agent-analysis-001 Review Round 3

- Previous review: `docs/plan/reviews/agent-analysis-001-2.md`
- Fix commit: `f3bade6d0e4c8e19a4b1caa503962c0fed9f3106`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: odd-aligned CJK arbitration still selects a misaligned fragment

**Design:** `docs/plan/tasks/agent-analysis-001.md` (Verification), F-12, and `docs/architecture/mcp-result-contract.md` (Errors And Empty Results) require complete dual-alignment UTF-16LE scanning without overlap artifacts.

**Code:** `mcp-server/agent_tools/common.py:1282-1349` scores a non-overlapping selection mainly by encoded span and generic character quality. A wrong alignment with one extra printable code point can therefore outweigh the real string.

An external odd-address fixture containing `中文测试字符串甲乙` returned `ⴀ...N` from the opposite lane and omitted the real CJK text while reporting `coverage.complete=true`. The same fixture retained U+0100, `ALPHA`/`BETA`, and an odd-aligned surrogate pair across the 3072-byte read boundary, so this is specifically an arbitration failure rather than a stream-decoding failure.

### 2. P1 blocking: the 16-candidate pruning limit silently drops complete strings

**Design:** F-12 requires complete results and paged concatenation equivalent to one-shot scanning.

**Code:** `mcp-server/agent_tools/common.py:1356-1364` globally keeps only the 16 highest-scoring unresolved candidates before overlap components are safely finalized.

For 40 adjacent null-terminated strings `S000` through `S039`, an external one-shot scan returned only 34 and omitted `S018` through `S023`, again with `coverage.complete=true`. The required 12-string and `ALPHA`/`BETA` fixtures pass, but the fixed cache size makes completeness data-dependent.

### 3. P1 blocking: emitted budget cursors can exceed their limit and cannot resume

**Design:** F-12 requires bounded, resumable continuation metadata. Search and strings schemas cap cursors at 16384 characters.

**Code:** `mcp-server/agent_tools/common.py:391-403` emits an unbounded serialized extractor, while `common.py:402-404` rejects cursors longer than 16384. Candidate previews serialized at `common.py:1497-1521` can make these rules contradict.

A 200000-byte repeated-CJK search reached the normal 64-read budget and returned a 42863-character cursor. Passing that exact cursor to the next identical page returned `INVALID_CURSOR`; an MCP client would reject it earlier by input schema. The cursor warning is clear, and normal dense byte/string reads are non-overlapping and O(scope), but worst-case continuation is not usable.

### 4. P1 blocking: LEA can still produce a static string signal through `immediate`

**Design:** `docs/architecture/mcp-result-contract.md` (Evidence Classes) and F-09/F-11 forbid promoting LEA or register-derived effective-address snapshots to reproducible static references.

**Code:** `mcp-server/agent_tools/common.py:2903-2919` suppresses memory effective addresses but promotes `immediate` for every decoded mnemonic. `mcp-server/agent_tools/analysis.py:385-406` then dereferences and classifies it.

An external structured `lea [rax+0x300000]` carrying both memory displacement metadata and `immediate.value=0x300000` produced a URL `string_ref` and `network_indicator` with `partial=false`. Register-only snapshots remain suppressed, and ordinary immediate/direct-call controls remain accepted, but LEA needs an explicit gate so the alternate field cannot bypass the dynamic-address rule.

### 5. P2 blocking: unavailable direct-target facts may retain `branch_dest`

**Design:** the result contract and F-09 require contradictory structured facts to fail with `INVALID_RESPONSE`.

**Code:** `mcp-server/agent_tools/common.py:2810-2819` rejects `branch_target` when `has_branch_target=false` but does not reject a residual `branch_dest`.

An external CALL with `has_branch_target=false`, no `branch_target`, and `branch_dest=0x200100` was accepted as a complete indirect call with no target. This silently discards a contradictory direct fact instead of rejecting the source.

### 6. P2 blocking: successful memory reads accept a failure limitation

**Design:** F-09 and the contract-discipline typed-error rules require internally consistent availability evidence.

**Code:** `mcp-server/agent_tools/common.py:2729-2755` requires `limitation` for unavailable reads but does not forbid it for `available=true`.

A read with complete little-endian bytes, matching scalar, `available=true`, and `limitation="read failed despite available=true"` was accepted and its scalar authorized an indirect CALL target. Other tested bytes/width/scalar availability/value/order contradictions correctly returned `INVALID_RESPONSE`; valid direct and indirect controls were not rejected.

## Round 1 Regression

| Round 1 item | Round 3 status |
|---|---|
| Paused target/event coherence | Closed; event/state/image changes reject collection. |
| `decoded=false` control behavior | Closed; no call/return/trap fact is inferred. |
| Operand target/reference semantics | Blocked by Finding 4; register snapshots are otherwise closed. |
| Readable plan and gaps | Closed; label boundaries stream, execute-only pages are excluded. |
| Partial cursor loss | Closed; partial evidence has `retry_required=true` and no cursor. |
| UTF-16LE completeness | Blocked by Findings 1-2. |
| Structured validation/source failures | Blocked by Findings 5-6; little-endian scalar checks otherwise pass. |
| String signal address | Closed; instruction and string addresses remain distinct. |
| Resource bounds/resume | Blocked by Finding 3; map/scope/read bounds otherwise pass. |

## Verification Run

- `python -m unittest discover -s mcp-server\tests`: 80/80 passed.
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Independent `jsonschema` meta-validation: 25/25 input/output schema pairs passed.
- `git diff --check f3bade6^ f3bade6`: passed.
- Static audit found no deterministic parsing of instruction display text.
- External fixtures covered both UTF-16 alignments, CJK/U+0100/surrogates/chunks, 12/40 dense strings, dense byte and string pagination, budget cursors, little-endian fact combinations, LEA/immediate semantics, partial reads, context changes, and map limits.

No live x64dbg operation or mutation was performed.

## Conclusion

`blocked`

Findings 1-6 violate F-09/F-11/F-12 delivery contracts and require another implementation and independent review round.
