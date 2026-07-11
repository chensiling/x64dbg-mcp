# agent-analysis-001 Review Round 10

- Previous review: `docs/plan/reviews/agent-analysis-001-9.md`
- Fix commit: `6760956cc9becf670158c0e38286c23b80be4b7b`
- Scope: F-09 through F-12; Round 9 closure and systematic producer/source-binding regression review

## Findings

### 1. P1 blocking: debugger context, register state, and current-thread facts remain mutually unbound

**Design:** `docs/architecture/README.md:26-40,47-51`, `docs/architecture/mcp-result-contract.md:32-50,69-90`, and F-10 require one stable target/event context and validated direct facts. Required source mismatches must be typed failures; they cannot authorize observations, derivations, or signals.

**Native producer:** `bridge-plugin/src/commands/debug.cpp:83-105` guards generation, identity revision, event sequence, and target activity, while `debug.cpp:246-270` samples the engine thread and current IP separately. A manual current-thread/register selection can therefore change without changing the guarded event sequence; in particular, `set_register` at `bridge-plugin/src/commands/registers.cpp:152-188` does not advance that sequence. Full registers are sampled by another command at `registers.cpp:33-149`; the thread producer returns an independent `CurrentThread` index at `bridge-plugin/src/commands/threads.cpp:120-144`.

**Code:** `_analysis_context_key` at `mcp-server/agent_tools/common.py:356-366` excludes `thread_id`, `last_event`, and `current`, so `_ensure_analysis_context` accepts their start/final drift. `_registers_response_checked` at `common.py:999-1061` now correctly requires the complete dp64 shape, but no caller binds `rip` to a non-null context `current.ip`. The unbound value selects the default module at `common.py:3045-3061`, drives current-call analysis at `common.py:4353-4442`, and supplies state/analyze-function IPs at `mcp-server/agent_tools/state.py:238-272` and `mcp-server/agent_tools/analysis.py:272-318`. `_threads_response_checked` at `common.py:1098-1132` binds the index to list cardinality but not the selected entry's `thread_id` to the debug context. The context validator also accepts impossible known `last_event.name`/`debug_event_code` pairs at `common.py:635-647`.

Producer-shaped counterexamples returned complete success:

- A full valid x64 dump with `rip="0x100000"` against `context.current.ip="0x700123"` made `current_call_args` return `ok=true`, `partial=false`, a CALL observation at `0x100000`, a Win64 ABI derivation, and `api.network.socket` from an exact `ws2_32.send` label.
- With plugin ID, PID, image, generation, event sequence, and paused state unchanged, changing final `thread_id` from `9` to `10`, `current.ip` from `0x700123` to `0x700124`, and `last_event` still returned the old CALL observation/signal under the new public context with no limitation.
- A valid `current_thread="0x0"` selecting entry `thread_id="0xA"` while context `thread_id="9"` was published by `state` with `partial=false`. `ThreadNumber` was independently different, as the SDK permits.
- `status` accepted `last_event.name="exception"` with `debug_event_code="6"` and published it as complete event metadata, although the C++ producer maps code 6 to `load_dll`.

The same foreign full-register fixture redirected default `module_summary` from the context's `ntdll.dll` to `notepad.exe` and emitted a network signal; default `analyze_function` likewise analyzed `0x100000` while the public paused location remained `0x700123`.

**Acceptance:** add producer-faithful tests proving (1) stable identity/event with any `thread_id`, `last_event`, or `current` drift is rejected before evidence is retained; (2) a full register RIP must equal non-null context `current.ip` for current-location consumers; (3) when context `thread_id` is non-null, a non-empty thread list's selected entry must match it numerically, without comparing `ThreadNumber`; (4) impossible known event name/code pairs fail; and (5) legal null image/thread/current and the empty-thread sentinel retain the documented partial behavior.

### 2. P2 blocking: function completeness is inferred from result count instead of the inclusive scope and decoder stop

**Design:** `docs/architecture/mcp-result-contract.md:29,69-90`, the task structured-disassembly objective, and F-09 require honest coverage and limitations. A complete result must cover its required scope; unavailable decode facts cannot turn the unvisited remainder into zero calls or returns.

**Native producer:** the disassembler loops while the next address is below the exclusive bound at `bridge-plugin/src/commands/disasm.cpp:237-240`, emits `decoded=false` and `size="0x0"` when no instruction is available at `disasm.cpp:241-277`, then stops on that zero size at `disasm.cpp:383-388`. This is a valid producer shape, not a transport failure.

**Code:** `mcp-server/agent_tools/analysis.py:476-501` sets `truncated` solely from `len(instructions) >= max_instr`. It does not test whether the last decoded instruction covers the inclusive function end or whether disassembly stopped early. `_instruction_fact_error` intentionally accepts an undecoded zero-size terminal fact at `mcp-server/agent_tools/common.py:3500-3504`.

Two minimal fixtures with a non-empty valid xref source isolated the result:

- A complete one-byte function (`start == end == 0x100000`) with `count="1"` returned `partial=false` but `truncated=true`.
- A two-byte inclusive function (`0x100000-0x100001`) whose first producer fact was undecoded with size zero returned `partial=false`, `truncated=false`, and direct counts of zero calls/returns even though the second byte was never visited. The only limitation was a decode warning.

**Acceptance:** derive completion from the validated instruction byte range and native inclusive end. Single-byte, terminal-byte, and `UINT64_MAX` functions that reach their end must report `truncated=false` even when result count equals the limit. A count cap before the end, zero-size decode stop before the end, or any other uncovered suffix must be explicitly incomplete/partial and must not publish whole-function zero counts as complete. Cover multibyte terminal instructions and no-bound forward windows as separate cases.

## Round 9 Closure Matrix

| Round 9 finding | Round 10 status | Independent result |
|---|---|---|
| 1. Unknown collection aliases inject API evidence | Closed | Exact envelope/item/nested allowlists reject the forged import alias and all tested unknown keys before signal generation. |
| 2. Inclusive function boundary mismatch | Partially closed | Inclusive conversion, `start == end`, terminal RET, and overflow-safe `UINT64_MAX` handling pass; Finding 2 shows completion metadata is still not bound to that range. |
| 3. Malformed debugger context is accepted | Partially closed | Shape, canonical decimal fields, active/state combinations, and null producer variants pass; cross-time and cross-source coherence remains Finding 1. |
| 4. RIP-only dump authorizes Win64 derivation | Shape closed | RIP-only and incomplete dumps fail; the complete dump is not bound to current context, as shown in Finding 1. |
| 5. `current_thread` is not a list index | Index semantics closed | Range checks, independent `ThreadNumber`, and empty sentinel handling pass; selected-thread/context binding remains Finding 1. |

## Verification

- `python -m unittest discover -s mcp-server\tests -v`: 121/121 passed (83 analysis-contract and 38 core tests).
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Draft 2020-12 meta-validation: 25/25 tools and all 50 input/output schemas passed.
- Static audit found no Agent Tool parsing instruction display text for deterministic facts.
- Independent producer comparisons covered module/import/export/symbol, debug context, dp64 registers, threads, function/disassembly, memory, metadata, call-stack, xref, map, and breakpoint shapes. A separate producer audit independently reproduced the stable-event current/thread drift and found no other task-scope producer blocker.
- Directed counterexamples covered cross-time context drift, register/current mismatch with signal generation, selected-thread mismatch, event name/code mismatch, exact-bound truncation, and early zero-size decoder stop.
- Scanner/cursor, ambiguity suppression, source-failure, empty-xref uncertainty, and unknown-key regressions remained green. `git diff --check ccb9e7d..6760956` passed.

No live x64dbg connection, execution, or mutation was performed.

## Conclusion

`blocked`

Round 9 substantially closes producer shape validation and the native inclusive-bound conversion, but two source-coherence/coverage gaps still allow complete-looking results and signals for a different current location or an incompletely visited function. Both findings require fixes and independent re-review before merge.
