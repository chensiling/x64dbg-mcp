# agent-analysis-001 Review Round 7

- Previous review: `docs/plan/reviews/agent-analysis-001-6.md`
- Fix commit: `12313051b2dea42cbc472faba8b939fe9bba76f7`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: impossible SDK immediate widths can authorize string evidence

**Design:** `docs/architecture/README.md:26-33,47-51` assigns deterministic engine facts and their validation to the plugin/Agent layers. `docs/plan/tasks/agent-analysis-001.md` requires analysis to be driven by valid structured instruction fields. The SDK defines `VALUE_SIZE` as `MEMORY_SIZE`, whose only values are 1, 2, 4, 8, 16, 32, and 64 at `pluginsdk/bridgemain.h:465-474,583,1031-1035`.

**Code:** `mcp-server/agent_tools/common.py:2987-2992` accepts every canonical positive `immediate.size`. `common.py:3117-3120` then promotes the immediate value to a reference, and `mcp-server/agent_tools/analysis.py:383-406` can turn the referenced bytes into a string observation and signal.

External instructions with `immediate.size="0x3"` and `"0x5"` both returned `ok=true`, `partial=false`. Each impossible producer fact authorized a string reference at `0x110000` and a `string.url.scheme` signal. Producer enum membership must be validated before any immediate fact is published or used.

### 2. P1 blocking: exact target resolution trusts unbound and noncanonical producer data

**Design:** `docs/architecture/README.md:26-33,47-51` and `docs/architecture/mcp-result-contract.md:75-90` require observations/signals to be backed by valid direct facts and malformed optional sources to be reported as limitations. JSON addresses must be canonical (`mcp-result-contract.md:5-11`).

**Code:** `mcp-server/agent_tools/common.py:3198-3204` accepts any non-empty label before validating the returned address or the payload's inner `ok`. `common.py:3224-3231` accepts a parseable module base without validating canonical spelling, size, types, or containment of the requested target. `common.py:3250-3256` uses permissive numeric equality for symbol addresses and silently skips malformed entries. `mcp-server/agent_tools/analysis.py:349-359` treats the resulting name as exact API evidence.

An external `get_label` result containing `addr="0xDEADBEEF"`, `label="send"`, and `ok=false` was attached to target `0x200100` and produced a network signal with no limitation. Isolated module/symbol fixtures likewise accepted `base="0X200000"`, `size="0x010000"`, or symbol `address="0X200100"`, resolved `send`, and emitted the signal with `partial=false`. Resolver payloads must be request-bound, canonical, type/range coherent, and internally consistent before they can supply an exact name.

### 3. P1 blocking: memory reads are not bound to the requested address and size

**Design:** `docs/architecture/README.md:26-33,47-51` requires deterministic composition from bridge facts, while `docs/architecture/mcp-result-contract.md:75-90` distinguishes valid observations from failed or malformed sources. The bridge primitive explicitly returns `addr`, `size`, and `data` at `bridge-plugin/src/commands/memory.cpp:36-40`.

**Code:** `mcp-server/agent_tools/common.py:683-711` validates only returned byte length. Neither memory helper verifies that response `addr` and `size` are canonical and equal to the effective request. `_describe_value_checked` consequently treats those bytes as belonging to the requested address at `common.py:3270-3318`; the same checked helper backs search/string scanning.

An external read requested at `0x110000` returned 512 correctly sized bytes but declared `addr="0xDEADBEEF"`. Analysis returned `ok=true`, `partial=false`, published the bytes as a string at `0x110000`, and emitted `string.url.scheme`. Response identity must be verified before bytes can become observations, matches, or signals.

## Round 6 Closure Matrix

| Round 6 item | Round 7 status | Independent evidence |
|---|---|---|
| 1. Incomplete alternate lanes create false ambiguity | Closed | Six short-ASCII fixtures across both base parities and null/control/end boundaries remained unambiguous and paged identically. |
| 2. Late valid peer is not grouped | Closed | Both base parities grouped the late ASCII/UTF-16LE conflict, suppressed signals, and matched count-1/2/3 pagination. |
| 3. Noncanonical structured numeric facts are accepted | Partially closed | Twelve known instruction-field spelling mutations returned `INVALID_RESPONSE`, but Finding 2 shows noncanonical resolver facts still become exact evidence. |
| 4. Impossible SDK memory widths authorize targets | Closed | All 15 valid available/unavailable shapes for widths `{0,1,2,4,8,16,32,64}` passed; 12 invalid/contradictory shapes failed. Finding 1 covers the separate `VALUE_SIZE` producer enum. |

## Regression And Verification

- `python -m unittest discover -s mcp-server\tests -v`: 99/99 passed.
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Independent Draft 2020-12 validation: 25/25 tools and all 50 input/output schemas passed.
- `git diff --check 0eace7c..1231305`: passed; the worktree was otherwise clean.
- Eighty external randomized scans matched a finalized-span ambiguity oracle and count-1/3/11 pagination. A 320-record conflict stress fixture was lossless with monotonic reads and a 1196-character maximum cursor. `min_length=256`, three-stream conflicts, cross-encoding cases, memory-fact coherence, and cursor bounds passed.
- Static audit found no Agent Tool display-text parsing for deterministic instruction fields. Round 1-5 target/event, source/error, LEA/reference, memory coherence, read-gap, partial-read, scanner-budget, and cursor-binding regressions remain covered by the passing suite.

No live x64dbg operation or mutation was performed.

## Conclusion

`blocked`

Findings 1-3 can convert malformed producer data into direct observations or heuristic signals and must be fixed and independently re-reviewed before merge.
