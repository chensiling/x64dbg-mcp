# agent-analysis-001 Review Round 4

- Previous review: `docs/plan/reviews/agent-analysis-001-3.md`
- Fix commit: `dffe7ab84c889be8332f558be6ffe0179c6529a5`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: terminated dual-alignment candidates can still delete the real UTF-16LE string

**Design:** `docs/plan/tasks/agent-analysis-001.md:32`, F-12, and `docs/architecture/mcp-result-contract.md:78-84` require complete UTF-16 coverage, honest overlap handling, and no successful result that silently loses required evidence.

**Code:** `mcp-server/agent_tools/common.py:1262-1318` assigns one scalar weight to each candidate and selects one maximum-weight non-overlapping set. `common.py:1351-1389` emits only those winners and discards the alternatives.

The Round 3 fixture passes when the odd-aligned string has exactly its two-byte terminator. A normal padded variant does not: at base `0x645000`, scanning `b"\x00" + text.encode("utf-16-le") + b"\x00" * 3`, where `text` is `\u4E2D\u6587\u6D4B\u8BD5\u5B57\u7B26\u4E32\u7532\u4E59`, makes both lanes terminated. The result contains only the wrong even-lane record at `0x645000`, omits the real text at `0x645001`, and reports `coverage.complete=true`. Tail padding from three through eight zero bytes reproduced the loss.

When byte evidence permits two valid terminated interpretations, the MCP layer cannot silently turn its heuristic preference into a fact. Preserve structured ambiguous alternatives (with their spans/alignment limitation), or apply a deterministic rule that does not delete the real candidate.

### 2. P1 blocking: candidate state is unbounded and legitimate scans fail instead of returning a continuation

**Design:** the `agent-analysis-001` objective, F-12, and `docs/architecture/mcp-result-contract.md:78-84` require bounded scans, resumable continuation, and explicit complete/partial coverage.

**Code:** `mcp-server/agent_tools/common.py:1320-1336` appends candidates without a bound. `common.py:1351-1389` retains every overlapping component while an active run blocks arbitration, `common.py:1424-1475` carries and serializes the full list, and `common.py:401-409` rejects payloads over 1 MiB or cursors over 16384 characters. `mcp-server/agent_tools/discover.py:397-403` then converts the already-computed page into a terminal `RESOURCE_LIMIT` error with no results or cursor.

An ordinary range containing 1000 adjacent null-terminated strings `S0000` through `S0999`, requested with `count=1`, returns `ok=false`, `RESOURCE_LIMIT`, zero records, and `cursor=null` on its first page. The same occurs for 2000 strings with `count=500`; the required 40/100 cases pass only because their serialized state remains small.

A budget-bound stress fixture makes the missing resource boundary explicit. Searching 200000 bytes of repeated `ANAN* ` for the UTF-16 text `\u4E41` accumulates 32085 blocked candidates. After 64 reads, the resume JSON is 7,767,561 bytes; the call uses about 70 MiB peak traced memory and 6.7 seconds before returning `RESOURCE_LIMIT`, zero matches, and no cursor. Candidate arbitration and cursor state must be incremental and bounded before this work is accumulated; budget exhaustion must retain usable results and continuation.

### 3. P1 blocking: duplicated primary-memory facts can contradict each other in one successful result

**Design:** F-09, `docs/architecture/README.md` (Ownership), and `docs/architecture/mcp-result-contract.md:69-76` require deterministic structured engine facts. A malformed or internally contradictory required source must return `INVALID_RESPONSE` rather than authorize a target.

**Code:** `mcp-server/agent_tools/common.py:2791-2807` validates memory operands independently, while `common.py:2814-2825` separately validates the top-level `memory` object. It never verifies that the primary operand and top-level object have the same effective address, size/read width, availability, bytes, or scalar. `common.py:2844-2852` resolves an indirect call from the operand scalar, but `common.py:2895-2919` displays the top-level read.

An external CALL fixture with operand scalar `0x200100` and top-level scalar `0x200200` returns `ok=true`: `data.calls[0].target.address` is `0x200100`, while the same instruction's displayed `memory.read.scalar_value` is `0x200200`. Four more contradictions also return success: available versus unavailable reads, effective addresses `0x101000` versus `0x102000`, `memory.size=0x8` versus `read.width=0x4`, and a memory operand with no top-level `memory` object (reported with `size=null`).

The bridge publishes one primary fact: `bridge-plugin/src/commands/disasm.cpp:293-315` creates the first memory operand/read, and lines 330-345 reuse that read and SDK size in the top-level object. Agent Tools must enforce that producer contract before using either copy.

## Round 3 Closure Matrix

| Round 3 item | Round 4 status | Independent evidence |
|---|---|---|
| 1. Odd-aligned CJK arbitration | Blocked | The exact two-byte terminator passes, but one ordinary padding byte makes both lanes terminated and deletes the real string (Finding 1). |
| 2. Sixteen-candidate pruning loss | Partially closed | 40 and 100 adjacent strings are lossless in one-shot and paged scans, but removing the cap created unbounded continuation state (Finding 2). |
| 3. Oversized, unusable budget cursor | Partially closed | Canonical zlib cursors, HMAC, decompression limits, and normal budget resume pass; legitimate larger state still becomes terminal `RESOURCE_LIMIT` (Finding 2). |
| 4. LEA immediate static evidence | Closed | `lea`/`LEA` with immediate, displacement, runtime address, and a real URL produces no reference, read, or URL signal. |
| 5. Residual branch destination | Closed | Missing, residual, unequal, and noncanonical target/destination fields return `INVALID_RESPONSE`; valid direct CALL/branch controls pass. |
| 6. Available read with limitation | Closed | Available-plus-limitation and all tested bytes/scalar/width/order contradictions return `INVALID_RESPONSE`; valid and unavailable controls pass. |

## Regression And Verification

- `python -m unittest discover -s mcp-server\tests -v`: 87/87 passed.
- `python -m compileall -q mcp-server` and targeted `python -m py_compile`: passed.
- `python -m pip check`: no broken requirements.
- Independent Draft 2020-12 meta-validation: 25/25 input/output schema pairs passed.
- `git diff --check f3bade6d0e4c8e19a4b1caa503962c0fed9f3106..dffe7ab84c889be8332f558be6ffe0179c6529a5`: passed; the worktree was clean before this review.
- Static audit found no Agent Tool parsing of instruction display text for deterministic facts.
- External 40/100 adjacent-string pagination is lossless, terminates, self-decodes every cursor, and reads each byte once. A 500000-byte normal budget fixture terminates in three pages with monotonic reads.
- Canonical zlib encoding, HMAC tamper rejection, alternate/noncanonical streams, concatenated streams, the 1 MiB decompression cap, and a compressed zip-bomb fixture behaved as intended. Unrepresentable continuation returns the compatible typed `RESOURCE_LIMIT` envelope, but Finding 2 shows the implementation reaches it for valid default workloads.
- Round 1/2 decoded gating, context changes, resolver failures, limited API signals, readable-plan gaps, partial-read retry behavior, and scalar byte-order checks remain closed. Finding 3 is an uncovered cross-copy variant of the structured-source consistency requirement.

No live x64dbg operation or mutation was performed.

## Conclusion

`blocked`

Findings 1-3 violate F-09/F-12 and must be fixed and independently re-reviewed before merge.
