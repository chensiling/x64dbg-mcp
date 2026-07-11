# agent-analysis-001 Review Round 9

- Previous review: `docs/plan/reviews/agent-analysis-001-8.md`
- Fix commit: `ccb9e7d4c100b2b9e85f113a88f2a7d6909620d7`
- Scope: F-09 through F-12; full source-binding and regression review

## Findings

### 1. P1 blocking: module collections accept non-producer aliases as API evidence

**Design:** `docs/architecture/README.md:26-33,49-51`, `docs/architecture/mcp-result-contract.md:69-83`, and F-11 require observations and signals to come from validated direct facts.

**Code:** `mcp-server/agent_tools/common.py:735-796` validates required import/export fields but does not reject unknown item keys. `_pick_name` at `common.py:3080-3081` then consumes the producer-incompatible aliases `undecorated` and `decorated`, and `mcp-server/agent_tools/analysis.py:100-112` can turn them into API signals.

An independent bound import used valid producer fields with `name="MessageBoxW"` and an empty `undecorated_name`, plus an extra `undecorated="send"`. `module_summary` returned `ok=true`, `partial=false`, reported the import as `send`, and emitted `api.network.socket`. Add exact allowlists for import/export envelopes and items before any field reaches a consumer; apply the same producer-shape discipline systematically to the new validators.

### 2. P1 blocking: function boundaries use the opposite end convention from x64dbg

**Design:** `docs/architecture/README.md:26-33,47-50`, the task structured-instruction objective, and F-09 require Agent Tools to preserve valid x64dbg facts and analyze the complete bound function.

**Code:** x64dbg function ranges have an inclusive end and permit `start == end`. The plugin forwards those values and reports `size=end-start` at `bridge-plugin/src/commands/symbols.cpp:75-84`. `_function_info_response_checked` instead requires `start < end` and `start <= requested < end` at `mcp-server/agent_tools/common.py:3354-3364`. `analysis.py:301-305` passes that inclusive end to a disassembler whose loop stops at `cur < end` (`bridge-plugin/src/commands/disasm.cpp:237-240`).

Against a producer-faithful two-byte `NOP; RET` function with `start=0x100000` and inclusive `end=0x100001`, analysis silently omitted the terminal RET and returned `truncated=false`. A valid one-byte function (`start == end`, size `0x0`) was rejected as `INVALID_RESPONSE` and downgraded to a forward window. Align the plugin and Python boundary contract explicitly, including size and disassembly termination, and test single-byte and terminal-one-byte functions. The upstream x64dbg `development` source at `18438f7` independently confirmed the inclusive range semantics.

### 3. P1 blocking: debugger context accepts contradictory and malformed target identity

**Design:** `docs/architecture/README.md:35-41`, `docs/architecture/mcp-result-contract.md:32-50`, and F-10 require stable single-target and event identity around every collection.

**Code:** `_require_debug_state_payload` at `mcp-server/agent_tools/common.py:575-599` validates only `state` and part of `current`. `_read_analysis_context` at `common.py:327-351` requires selected fields to be non-empty strings, but does not validate `target_active`, canonical decimal PID/generation/event values, plugin identity, thread/event fields, or their consistency with debugger state. Dispatch then publishes the unvalidated payload as public context.

Independent `status` and `strings` fixtures both returned `ok=true`, `partial=false` for a paused context with `target_active=false`. They also accepted and published leading-zero identity values and `event_seq="not-a-sequence"`, an object-valued `thread_id`, and a string-valued `last_event`. Validate the complete producer context before using it as a start/completion snapshot; contradictory active/state/current combinations must be typed failures.

### 4. P1 blocking: a full register dump can shrink to RIP without becoming partial

**Design:** `docs/architecture/mcp-result-contract.md:69-83` requires missing required data to fail, while `current_call_args` promises Windows x64 argument mapping from the debugger register snapshot.

**Code:** `_registers_response_checked` at `mcp-server/agent_tools/common.py:834-876` validates known fields only when present. It does not require the complete x64 producer shape or the consumer-specific fields. `_current_call_args_data` at `common.py:3881-3969` consequently treats missing RCX, RDX, R8, R9, and RSP as absent values rather than a failed required source.

A `get_registers` response containing only canonical `rip="0x100000"` produced `current_call_args` with `ok=true`, `partial=false`, empty `register_args`, and a successful Win64 ABI derivation that listed all four missing registers as inputs. Require the unfiltered register producer shape, or explicit required field sets per consumer, before publishing register-derived facts.

### 5. P2 blocking: current_thread is not bound to the returned thread list

**Design:** `docs/architecture/mcp-result-contract.md:69-83` requires direct observations to be internally valid and source-bound.

**Code:** `_threads_response_checked` at `mcp-server/agent_tools/common.py:904-924` checks that `current_thread` is canonical hex but not that it is a valid index in `threads`. `mcp-server/agent_tools/state.py:311-325` publishes it unchanged. The plugin maps x64dbg's zero-based `THREADLIST.CurrentThread` directly.

An independent one-thread response with `current_thread="0x2"` was accepted by `state` with `ok=true`, `partial=false`. Bind the index to the list cardinality and define the empty-list behavior so an invalid or unverifiable current thread cannot appear as a complete observation.

## Round 8 Closure And Matrix

- Finding A remains open through Finding 1: module identity/count/address checks work, but item shape is not closed against alias injection.
- Finding B is closed: foreign base/name/size/path metadata cannot redirect name, base, or current-IP module scans, and no memory read starts after rejection.
- Finding C rejects foreign function/disassembly addresses, bad counts, noncanonical fields, gaps, and a foreign current instruction. Finding 2 is a separate valid-producer boundary mismatch that still blocks complete analysis.
- The 27 primitive-to-consumer binding audit found the five gaps above. Other module, map, symbol, disassembly, xref, metadata, call-stack, read-memory, breakpoint, required/optional failure, and normal-miss paths reached checked helpers and preserved typed failure or partial semantics.
- Empty xrefs are correctly marked `get_xrefs:<addr>:EMPTY_UNVERIFIED` for `xrefs`, `analyze_function`, and `info`; non-empty bound xrefs remain complete.

## Verification

- `python -m unittest discover -s mcp-server\tests -v`: 113/113 passed.
- Analysis contract suite: 75/75 passed; scanner/cursor subset: 39/39 passed.
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Draft 2020-12 meta-validation: 25/25 tools and all 50 input/output schemas passed.
- Static audit found no Agent Tool parsing of instruction display text for deterministic facts.
- Ambiguity arbitration, scanner resource bounds, cursor binding/resume, structured facts, and source failure regressions passed.
- `git diff --check a919895..ccb9e7d`: passed; the worktree was clean before this review.

No live x64dbg connection, execution, or mutation was performed.

## Conclusion

`blocked`

The Round 8 identity checks substantially improve source binding, but Findings 1-5 still allow forged complete evidence, malformed target context, incomplete register derivations, or loss of valid x64dbg function facts. All blocking findings require fixes and independent re-review before merge.
