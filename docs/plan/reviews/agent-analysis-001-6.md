# agent-analysis-001 Review Round 6

- Previous review: `docs/plan/reviews/agent-analysis-001-5.md`
- Fix commit: `80214d0d09696cf00374ee8866fb1602f6e56092`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: incomplete alternate lanes create false ambiguity

**Design:** `docs/architecture/mcp-result-contract.md:92-97` requires ambiguity only for conflicting valid decodings. A record without a valid overlapping peer is not ambiguous and must not carry an overlap limitation.

**Code:** `mcp-server/agent_tools/common.py:1272-1291` exposes every active ASCII/UTF span without requiring the run to reach `min_length`. `common.py:1307-1398` immediately marks a completed record ambiguous when it overlaps that provisional state.

An external `ABCD\0` range with `min_length=4` produced one ASCII record and no UTF-16 record, but the ASCII record had `ambiguous=true`, `overlap_group=string-overlap:0xE30000`, and the multiple-decoding limitation. This invents unavailable evidence and can suppress signals from otherwise unambiguous text.

### 2. P1 blocking: a valid late-starting UTF-16 peer is not grouped with ASCII

**Design:** `docs/architecture/mcp-result-contract.md:94-97` requires every conflicting ASCII/UTF-16LE observation to be preserved in one stable group and prohibits signals from unresolved ambiguous text.

**Code:** `mcp-server/agent_tools/common.py:1458-1466` queues and annotates an ASCII run before the current byte is consumed by the UTF-16 lanes. If that byte starts the first valid overlapping UTF run, the ASCII record is drained before the later peer can relate back to it.

An external range containing `@01$\x04B\x04C\x04D\x04\0\0` produced valid ASCII span `[0,4)` and UTF-16LE span `[3,11)`. Both records had `ambiguous=false` and `overlap_group=null`. Count-100 one-shot and concatenated count-1 pages were identical and bounded, so pagination is stable but the ambiguity evidence is wrong.

### 3. P1 blocking: noncanonical structured numeric facts are accepted and used

**Design:** `docs/architecture/README.md:30-32,49` makes structured plugin facts the deterministic source and requires canonical JSON addresses. Malformed required producer output must fail rather than be silently normalized.

**Code:** `mcp-server/agent_tools/common.py:2833`, `common.py:2915-2940`, and `common.py:3039-3053` parse scalar values, operand values, constants, and additional effective addresses without checking their source spelling against `_hex(parsed)`. `common.py:3112-3123` also preserves several raw fields in the public result.

Three external CALL fixtures used `0X...` plus leading zeros in a normal operand value, a primary memory scalar, and an additional memory effective address. All returned `ok=true`; the first two were normalized to `0x200100` and authorized as `operand_value` / `operand_memory_scalar` targets, while the malformed additional address was silently accepted. Structured address-bearing fields need canonical producer validation before any use.

### 4. P1 blocking: impossible SDK memory widths can authorize an indirect target

**Design:** `docs/architecture/mcp-result-contract.md:27-31` requires coherence with producer-defined structured memory facts. The x64dbg SDK defines memory widths as 1, 2, 4, 8, 16, 32, or 64 bytes at `pluginsdk/bridgemain.h:467-473`; the documented unknown-width state adds only `0`.

**Code:** `mcp-server/agent_tools/common.py:2802-2827` accepts every integer width from 0 through 64 and publishes a scalar for every width from 1 through 8. The primary/top equality gate at `common.py:2988-2997` only checks that the two copies share the same unsupported value.

External width-3 and width-5 primary/top CALL fixtures carried internally matching little-endian bytes and scalar `0x200100`. Both returned `ok=true` and authorized `0x200100` as `operand_memory_scalar`. Widths outside `{0,1,2,4,8,16,32,64}` are not producer facts and must return `INVALID_RESPONSE`.

## Round 5 Closure Matrix

| Round 5 item | Round 6 status | Independent evidence |
|---|---|---|
| 1. ASCII/UTF-16 conflicts | Partially closed | The prior URL fixture now puts all five records in one group with no signal, but Findings 1-2 show provisional and late-start boundary failures. |
| 2. Valid bridge memory shapes | Closed | Top-only width-zero/nonzero unavailable facts, matched width-zero primary/top, and a normal available primary/top fact all passed. |
| 3. Later operand target forgery | Closed | A valid later width-zero unavailable operand never became the target; nonzero/scalar evidence on that operand returned `INVALID_RESPONSE`. Findings 3-4 cover additional producer-shape gaps. |

## Regression And Verification

- `python -m unittest discover -s mcp-server\tests -v`: 95/95 passed.
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Independent Draft 2020-12 validation: 25/25 tool definitions and all 50 input/output schemas passed.
- `git diff --check 8998c325640dc8e701ae1f74b3dcf1d5d478a7c1..80214d0d09696cf00374ee8866fb1602f6e56092`: passed.
- External structured-memory controls accepted valid top-only, width-zero, and available-scalar facts; missing top plus effective-address, size, read-width, scalar, and availability contradictions all returned `INVALID_RESPONSE`.
- An external 2000-string scan preserved all 2000 ASCII records, read exactly 12000 bytes in four monotonic reads, and used a 1900-character maximum cursor. A 200000-byte adversarial search returned 33333 matches, read exactly 200000 bytes in 67 monotonic reads, used a 1260-character maximum cursor, and peaked at about 24.8 MiB traced memory.
- Canonical cursor decode, HMAC damage rejection, alternate zlib stream rejection, concatenated-stream rejection, overlength rejection, and compressed expansion beyond 1 MiB all passed.
- Static audit found no Agent Tool display-text parsing for deterministic instruction facts. Round 1-4 decoded gating, target/event checks, source/error distinctions, LEA/reference controls, scalar byte order, readable-plan gaps, partial-read behavior, and cursor binding remain covered by the passing suite.

No live x64dbg operation or mutation was performed.

## Conclusion

`blocked`

Findings 1-4 violate F-09/F-12 and must be fixed and independently re-reviewed before merge.
