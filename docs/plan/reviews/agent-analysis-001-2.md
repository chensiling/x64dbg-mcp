# agent-analysis-001 Review Round 2

- Previous review: `docs/plan/reviews/agent-analysis-001-1.md`
- Fix commit: `438058074f9980d0c425151e0ac52ad1c5ad646d`
- Scope: F-09 through F-12

## Findings

### 1. P1 blocking: valid UTF-16LE still becomes complete empty output

**Design:** `docs/plan/tasks/agent-analysis-001.md` (Verification), `docs/architecture/mcp-result-contract.md` (Errors And Empty Results), and F-12 require complete UTF-16LE scanning with honest coverage.

**Code:** `mcp-server/agent_tools/common.py:1186-1191` rejects runs based on whether the encoded bytes resemble ASCII, and `common.py:1253-1258` forms UTF-16 code units only at absolute even addresses.

Independent fixtures reproduced two silent omissions with `coverage.complete=true`: six valid U+0100 characters at an even address returned no UTF-16 record, and `WIDEODD` starting at `0x620001` returned an empty collection. The scanner specialist also reproduced a valid Chinese string being replaced by ASCII byte fragments. Surrogate pairs are fixed, but byte-value heuristics and an undocumented alignment restriction still violate the UTF-16 contract. Decode both alignments as UTF-16LE streams and deduplicate by byte span/quality; do not discard valid code points based on their encoded byte values.

### 2. P1 blocking: contradictory memory bytes can authorize a wrong call target

**Design:** `docs/architecture/README.md` (Ownership), `docs/architecture/mcp-result-contract.md` (Evidence Classes), and F-09 require target facts to be deterministic and internally consistent.

**Code:** `mcp-server/agent_tools/common.py:2385-2412` checks field presence and widths but does not compare `scalar_value` with the little-endian `bytes`. It also permits `available=true`, width 1-8, complete bytes, and `scalar_available=false`.

An external CALL fixture supplied bytes `0001020000000000` but scalar `0x200100`; validation returned no error and `_structured_instruction_target` accepted `0x200100`, although the bytes encode `0x20100`. A second fixture supplied a complete 8-byte read with `scalar_available=false`; it also passed and silently lost the target. Require `scalar_value == int.from_bytes(bytes, "little")` and `scalar_available == (available and 0 < width <= pointer_width)`.

### 3. P1 blocking: dynamic LEA effective addresses are still static string references

**Design:** `docs/architecture/mcp-result-contract.md` (Evidence Classes) and F-09/F-11 require reproducible references and signals backed by the correct address semantics.

**Code:** `mcp-server/agent_tools/common.py:2559-2584` emits every memory `effective_address` as a reference. `common.py:2600-2605` suppresses LEA read display but does not suppress that dynamic reference. `mcp-server/agent_tools/analysis.py:385-405` dereferences it and can emit a string signal.

For structured `lea [rax]` with snapshot effective address `0x110000`, a fixture placed a URL at that address. The result reported a string reference and `network_indicator` with `partial=false`, even though the register-derived address is not a static code reference and may be unrelated when analyzing a non-current instruction. MOV register snapshots are now correctly excluded and LEA is no longer a control-flow target, but reference classification still needs bridge addressing metadata such as RIP-relative/static versus register-derived. Until that exists, dynamic effective addresses must not be promoted to static references/signals.

### 4. P2 blocking: dense result pagination re-reads one chunk quadratically

**Design:** the `agent-analysis-001` continuation objective and F-12 require bounded scans whose cursor resumes work instead of repeating it.

**Code:** the byte scanner reads a full chunk at `mcp-server/agent_tools/common.py:1093-1126`, then `mcp-server/agent_tools/discover.py:106-125` rebuilds result-limit resume state from the last returned address. The string path behaves similarly at `common.py:1601-1628` and `discover.py:387-402`.

With 64 bytes of `A`, byte pattern `41`, and `count=1`, the first three pages issued reads `(0xD00000,64)`, `(0xD00001,63)`, and `(0xD00002,62)`. Twelve short strings with `count=1` read `(base,64)`, `(base+0xA,54)`, then `(base+0xF,49)`. A dense 64 KiB byte page therefore causes roughly 2 GiB of bridge reads across pagination despite the per-call budget. Preserve the unread portion/results of an already fetched chunk in bounded continuation state, or cap each read to a consumable window so every byte is fetched only a bounded number of times.

## Round 1 Closure Matrix

| Round 1 item | Round 2 status | Independent evidence |
|---|---|---|
| 1. Full paused target/event guard | Closed | Paused-to-running and target-image replacement now return `CONTEXT_CHANGED`; status completion restores one coherent top-level/data snapshot. |
| 2. `decoded=false` control behavior | Closed | Undecoded RET predicate is false, undecoded CALL is not a call site, undecoded INT3 is not a trap, and step-out does not issue the extra step. |
| 3. Operand target/reference semantics | Partially closed | MOV snapshot target/reference and LEA target are removed; dynamic LEA reference remains Finding 3. |
| 4. Strict readable plan | Closed | Different-label contiguous pages preserve byte/string state, PAGE_EXECUTE is excluded, and readable/no-access/readable scopes retain both readable sides with explicit excluded bytes. |
| 5. Partial cursor loss | Closed | A later read failure returns prior evidence with `partial=true`, `retry_required=true`, and no cursor; an initial failure returns typed `READ_FAILED`. |
| 6. UTF-16LE completeness | Blocked | Surrogate state works, but valid Unicode/alignment cases remain Finding 1. |
| 7. Structured validation/source failures | Partially closed | Xrefs use one payload and optional failures remain visible; scalar consistency remains Finding 2. |
| 8. String signal addresses | Closed | Signal evidence now separates `instruction_address=0x1000` and `string_address=0x9000`. |
| 9. Resource bounds/no rescan | Partially closed | Pattern/map/scope/read budgets and monotonic budget cursors work; dense result pagination remains Finding 4. |
| 10. `widget.send` precision | Closed | Arbitrary dotted prefix no longer normalizes to the network API `send`; `SendMessageW` remains a limited UI signal. |

## Verification Run

- `python -m unittest discover -s mcp-server\tests -v`: 72/72 passed.
- `python -m py_compile` over every Python file under `mcp-server`: passed.
- `pip check`: no broken requirements.
- Independent `jsonschema` meta-validation: 25/25 input/output schema pairs passed.
- Static `rg` audit found no Agent Tool parsing of instruction display text for deterministic facts.
- `git diff --check 8b826551591468b36339cc8817036bdd65dcc30e 438058074f9980d0c425151e0ac52ad1c5ad646d`: passed.
- External fixtures replayed all Round 1 failures plus odd/low-zero UTF-16, scalar/bytes disagreement, missing scalar availability, dynamic LEA references, and dense multi-page read sequences.

No live x64dbg operation or mutation was performed. Plugin timing and packaged-server behavior remain for the final unified deployment test.

## Conclusion

`blocked`

Findings 1-4 must be fixed and independently re-reviewed before merge. All other Round 1 findings are closed as shown above.
