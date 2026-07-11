# agent-analysis-001 Review Round 11

- Previous review: `docs/plan/reviews/agent-analysis-001-10.md`
- Fix commit: `1f3347d9bb9889e44f40548c3a6ff18d5f1d6cc1`
- Scope: Round 10 context-coherence and function-coverage closure

## Findings

### 1. P2 blocking: fallback function scopes still publish whole-function counts after incomplete decoding

**Design:** `docs/architecture/mcp-result-contract.md:32-37` requires function completion to follow decoded byte coverage. A count cap, zero-size decoder stop, or uncovered suffix must be partial/truncated and cannot authorize complete whole-function counts.

**Native producer:** `bridge-plugin/src/commands/disasm.cpp:275-277,385-388` emits a valid terminal fact with `decoded=false` and `size="0x0"`, then stops. This is an incomplete observation window rather than proof that the remaining range contains no calls, branches, returns, or string references.

**Code:** `mcp-server/agent_tools/analysis.py:344-359,454-475` enables `_inclusive_function_coverage` only when `function.source == "x64dbg"`. Consequently, fallback `symbols` and `forward_window` scopes bypass byte/decode coverage. Their observations take the complete-looking `count` branch at `analysis.py:493-511`; truncation falls back to result cardinality at `analysis.py:549-552`; and the summary reports unqualified function totals at `analysis.py:553-562`. A symbol-derived range can therefore remain `partial=false`, while a forward window is nominally partial but still exposes whole-function count semantics.

Producer-faithful directed fixtures reproduced the issue after a normalized `get_function_info` miss:

- A forward window containing a valid five-byte CALL at `0x100000`, followed by an undecoded zero-size fact at `0x100005`, returned `truncated=false`, no `DECODE_UNAVAILABLE` failure, `count` fields, and a whole-function-style summary.
- A derived symbol range `0x100000-0x100010` stopped at the same undecoded fact yet returned `partial=false`, `truncated=false`, empty `failed_sources`, and zero/observed facts as complete `count` values.
- Cap-limited fallback windows likewise retain whole-function count labels even though only the requested prefix was inspected.

These outputs can make a user or LLM treat an observed prefix as evidence that the rest of a derived function has no relevant instructions.

**Acceptance:** apply coverage semantics to every scope. Fallback windows must use `observed_count` with `whole_function_count_available=false`; a zero-size/decode stop must record `DECODE_UNAVAILABLE`; and a stopped requested or derived range must be partial and truncated. Summaries must say "observed prefix/window," not claim whole-function totals. Exact signals from decoded facts may remain only with the incomplete-window limitation. Add normalized `get_function_info` miss fixtures, including symbol-range, forward-window cap, and decoder-stop cases.

## Round 10 Closure Matrix

| Round 10 finding | Round 11 status | Independent result |
|---|---|---|
| 1. Debugger context, register state, and current-thread facts are unbound | Closed | Start/final keys include `thread_id`, `last_event`, and `current`; event mappings, RIP/current IP, and selected thread ID are bound. Explicit module/address scopes do not require current registers, and legal null/sentinel producer states retain typed partial behavior. |
| 2. Function completeness ignores inclusive scope and decoder stop | Partially closed | Exact native inclusive ranges now pass single-byte, terminal, multibyte, cap, zero-size, and `UINT64_MAX` coverage cases. Finding 1 remains for symbol-derived and forward-window scopes. |

## Verification

- `python -m unittest discover -s mcp-server\tests -v`: 127/127 passed (89 analysis-contract and 38 core tests).
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Draft 2020-12 meta-validation: 25/25 tools and all 50 input/output schemas passed.
- Static display-text parsing audit found no deterministic-fact parsing regressions.
- An independent 141-assertion matrix covered 33 context-field drift pairs across 11 guarded tools, valid/invalid event mappings, register/current and thread binding, explicit scopes, nullable producer facts, and native inclusive coverage edges.
- Separate coherence and fallback-coverage audits independently confirmed the closure and blocker above. `git diff --check 60f161a..1f3347d` and `git show --check 1f3347d` passed.

No live x64dbg connection, execution, breakpoint, stepping, or Notepad mutation was performed.

## Conclusion

`blocked`

Round 10's source-coherence blocker and exact native-range coverage defect are closed. Fallback scope coverage still permits complete-looking function counts from incomplete decoded windows and requires another implementation/review round before merge.
