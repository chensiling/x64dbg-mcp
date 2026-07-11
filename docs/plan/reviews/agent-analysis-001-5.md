# agent-analysis-001 Review Round 5

- Previous review: `docs/plan/reviews/agent-analysis-001-4.md`
- Fix commit: `8998c325640dc8e701ae1f74b3dcf1d5d478a7c1`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: ASCII/UTF-16 conflicts are not grouped and can emit a semantic signal

**Design:** `docs/architecture/mcp-result-contract.md:86-91` and `docs/plan/tasks/agent-analysis-001.md:35` require every conflicting valid ASCII/UTF-16LE decoding to be preserved in one stable ambiguity group, and prohibit signals from unresolved ambiguous text.

**Code:** `mcp-server/agent_tools/common.py:1272-1344` tracks only UTF-16 lane spans and groups only UTF-16 records. `common.py:1358-1374` leaves every ASCII record unambiguous because overlap annotation runs only when `alignment` is not `None`. `common.py:2719-2726` therefore permits a URL signal from that ASCII record.

An external range at `0xE10000` containing `https://ascii-utf-conflict.invalid/path\0` produced five overlapping records. Four UTF-16 records shared `utf16-overlap:0xE10000` with `ambiguous=true`; the byte-identical ASCII URL had `ambiguous=false`, `overlap_group=null`, and emitted `string.url.scheme`. Count-100 one-shot output and concatenated count-1 pages were identical, so paging is stable but the evidence classification is not.

### 2. P1 blocking: valid bridge memory shapes are rejected

**Design:** F-09, `docs/architecture/README.md:26-33`, and `docs/plan/tasks/agent-analysis-001.md:34` make structured plugin output the deterministic source. Validation must reject contradictions without rejecting producer-defined limited facts.

**Code:** `mcp-server/agent_tools/common.py:2923-2930` requires top-level `memory` and an `arg_memory` operand in both directions. The producer intentionally emits a top-level-only fact when `TYPE_MEMORY` is available but `DbgDisasmAt` has no memory operand (`bridge-plugin/src/commands/disasm.cpp:330-344`). `common.py:2949-2957` also rejects size/width zero, although `bridge-plugin/include/memory_width.h:16` defines zero as the valid unknown-width state and the producer emits an unavailable read for it.

Independent full-tool fixtures reproduced both false rejects. A top-level-only memory fact with no effective address and an explicit unavailable-read limitation returned `INVALID_RESPONSE`. A primary/top pair with identical `size=width=0`, `available=false`, and no scalar also returned `INVALID_RESPONSE`. In contrast, the valid nonzero primary/top control passed, and effective-address, size, read-width, scalar, and availability contradictions all correctly returned `INVALID_RESPONSE`.

### 3. P1 blocking: a later operand can forge an indirect control target

**Design:** F-09 and `docs/architecture/README.md:26-33` require deterministic engine facts; a malformed required source must fail rather than authorize a target.

**Code:** `mcp-server/agent_tools/common.py:2887-2903` validates later memory operands independently but does not enforce the producer rule that only the first memory operand receives the SDK width (`bridge-plugin/include/memory_width.h:6-18`). `common.py:2976-2994` then scans every operand and accepts the first available scalar/value as the CALL or branch target.

An external CALL fixture used a matching unavailable primary/top read, followed by a second memory operand with an otherwise self-consistent width-8 scalar. The malformed response returned `ok=true` and `data.calls[0].target={"address":"0xDEADBEEF","method":"operand_memory_scalar"}`. Target resolution must use only the control operand, and later memory reads must match the producer's width-zero, unavailable, no-scalar shape.

## Round 4 Closure Matrix

| Round 4 item | Round 5 status | Independent evidence |
|---|---|---|
| 1. Dual UTF-16 alignment loss | Closed for both UTF-16 lanes | Odd-aligned CJK candidates with ordinary padding are preserved, grouped, signal-free, and page-equivalent. Finding 1 is the uncovered ASCII/UTF-16 conflict class required by the current contract. |
| 2. Unbounded candidate state | Closed | Independent 1000/2000-string scans and a 200000-byte adversarial search completed without `RESOURCE_LIMIT`; every cursor decoded and stayed below 16384 characters; reads were monotonic and totaled exactly the scope size. |
| 3. Primary/top contradictions | Partially closed | Five contradiction classes now return `INVALID_RESPONSE` and a valid matched pair passes. Findings 2-3 cover legitimate producer shapes and non-primary target authorization that the new gate mishandles. |

## Regression And Verification

- `python -m unittest discover -s mcp-server\tests -v`: 92/92 passed.
- `python -m compileall -q mcp-server`: passed.
- `python -m pip check`: no broken requirements.
- Independent Draft 2020-12 validation: 25/25 tool definitions and all 50 input/output schemas passed.
- `git diff --check 02f35abb086e81e683c6b01cff2a719f674a3342..8998c325640dc8e701ae1f74b3dcf1d5d478a7c1`: passed.
- External 1000/2000-string fixtures returned 1121/2141 total records, used 3/5 reads for 7000/14000 bytes, and had maximum cursors of 3063/3152 characters.
- The external 200000-byte fixture returned 33333 matches, read exactly 200000 bytes in 68 monotonic reads, had a 1215-character maximum cursor, and used about 25.9 MiB peak traced memory.
- Canonical cursor decode, HMAC damage rejection, alternate zlib stream rejection, concatenated-stream rejection, overlength rejection, and a compressed over-1-MiB payload all passed.
- Static audit found no Agent Tool display-text parsing for deterministic instruction facts. Round 1-3 decoded gating, source/error distinctions, context checks, LEA/reference controls, branch-field consistency, scalar byte order, and partial-read behavior remain covered by the passing suite.

No live x64dbg operation or mutation was performed.

## Conclusion

`blocked`

Findings 1-3 violate F-09/F-12 and must be fixed and independently re-reviewed before merge.
