# integration-001 Review Round 3

- Previous review: `docs/plan/reviews/integration-001-2.md`
- Fix commit: `7205fd482ba8962a01d26a7ac4224f58895b73f1`
- Scope: strict JSON resource bounds, response-ID diagnostic binding, and final integration/package regression

## Findings

No P1 or P2 findings.

### 1. P3 non-blocking: README test baseline was not advanced with the six new tests

**Task:** `docs/plan/tasks/integration-001.md` requires aligned user-facing documentation, and tracker F-14 requires a current README.

**Documentation:** `README.md:311` still states a 156-test discovery baseline. The resource-bound and mismatch regression additions at `mcp-server/tests/test_bridge_response_id.py:220-485` raise the fixed-commit baseline to 162 tests.

**Impact:** the documented test command remains correct and all behavior/package acceptance passes; only the expected count is stale.

**Acceptance:** update `156` to `162` when recording merge completion and run a documentation diff check. This does not block the Round 3 implementation verdict.

## Round 2 Closure

| Round 2 finding | Round 3 result |
|---|---|
| Oversized/deep valid JSON escapes typed boundaries | Closed. `bridge_client.py:28-30,62-120` sets explicit 1024-digit, 64-container-depth, and 65,536-item limits; integer conversion is independent of Python's string-to-int policy, resource walking is iterative, and decoder `ValueError`, `RecursionError`, and `OverflowError` become generic `StrictJsonError`. |
| Wrong-ID diagnostics expose an unbound producer value | Closed. `_normalize_rpc_response` at `bridge_client.py:211-235` returns only locally bound expected metadata and the generic received type. String, list, object, boolean, and null IDs expose no received value or sibling response member. |

## Round 1 Regression

| Round 1 area | Round 3 result |
|---|---|
| Public schema gate for `patch` and breakpoint mutation | Passed; invalid direct/broker/stdio requests remain structured and perform zero bridge I/O. |
| Strict duplicate-member decoding and exact response binding | Passed across direct, broker MCP, and raw routes. |
| Malformed response versus address/transport classification | Passed; producer decode failures are `INVALID_RESPONSE`, caller addresses remain `INVALID_ADDRESS`, and socket failures remain `TRANSPORT_ERROR`. |
| Raw broker ID and typed session/transport errors | Passed for request, upstream response, ASGI, and legacy routes. |
| `strings` scope and `search` pattern schema/runtime agreement | Passed with invalid zero-I/O cases and valid controls. |

## Verification

- The Round 3 fix changes only the result contract, `bridge_client.py`, and `test_bridge_response_id.py` (300 insertions, 11 deletions). The full integration branch spans 15 reviewed files. Commit and branch `git diff --check` passed; the tracked worktree was clean.
- `python -m unittest discover -s mcp-server\tests -p "test_*.py" -v`: 162/162 passed on Python 3.14.6 and independently on Python 3.13.13. The transport module passed 22/22.
- Strict helper boundaries passed on Python 3.10.5, 3.13.13, and 3.14.6: signed 1024-digit integers, depth 64, and 65,536 aggregate items are accepted; each limit plus one, signed 5000-digit integers, and 20,000-level parser recursion are rejected generically.
- An independent 14-case by eight-path matrix passed 112/112 across actual direct, broker MCP, raw request/upstream, ASGI request/upstream, and legacy request/upstream paths. Invalid raw requests omitted IDs and made zero upstream calls; invalid upstream responses echoed only the bound string ID. No resource sibling sentinel was exposed.
- Wrong-ID string/list/object/boolean/null cases passed 15/15 across actual direct, broker, and raw paths. Normalized, `structuredContent`, and text renderings contained no received-ID member/value or result/data/context/error sentinel. Details were limited to `expected_id`, `expected_type`, and `received_type`.
- Python 3.10 lacked the MCP dependency for the full suite, but its stdlib transport run passed 32 resource-path and 10 wrong-ID assertions, including zero-I/O and ID-binding behavior.
- Round 1 runtime regression remained green: direct 298/298; broker and stdio each rejected 27 invalid requests with zero I/O and accepted five valid controls. All 25 cached validator identities remained stable across 120 calls, and 120/120 validation detail payloads were JSON-serializable.
- `python -m compileall -q -f mcp-server`, explicit `py_compile` for all 19 Python files, and `python -m pip check` passed.
- Draft 2020-12 validation passed for 25 tools and 50 schemas. All 25 handlers, cached validators, annotations, and server instructions aligned. Static deterministic-fact audit found zero display/address-text inference paths.

## Build And Package

- A single clean VS2022 17.14.31 `vcvars64` build used compiler 14.44.35207 `Hostx64\x64`; all 16 C++ sources compiled, linked, and packaged on the first actual attempt.
- The three vendored SDK libraries were byte-identical to the main workspace and contained only x64 (`0x8664`) members.
- `mcp_bridge.dp64` is an 81,408-byte PE32+ x64 (`0x8664`) image with five sections and SHA-256 `9A49FAEEE86A91E018F44FF7B57CCC729982F4CD795BEE43E53D2A8355355D1B`.
- Package audit found 17/17 expected files, zero missing/extra/source mismatches, and zero deprecated, cache, bytecode, or intermediate files. Canonical manifest SHA-256 is `0AA0A2C44C324D49AA24505E42DEA8F4E52CE876E5B41F1C3EB3B9B5635AB280`.
- Package-only in-memory MCP smoke loaded modules exclusively from the package, exposed 25 tools/50 schemas/25 annotations, preserved structured/text success and error output, rejected invalid patch requests before connect/call, and repeated strict-resource and ID-redaction checks. Socket creation was disabled and observed zero calls; the package remained clean afterward.

## Residual Risk

Multi-session selection remains explicitly deferred. Real x64dbg event timing, SDK facts, protected/cross-page memory behavior, empty-xref behavior, and execution/mutation verification remain live-only checks for the user's unified deployment. The user-protected workspace `AGENTS.md` was not modified.

No connection to port 21463 or live x64dbg was made, and no execution, stepping, breakpoint, or Notepad mutation was performed during this review.

## Conclusion

`pass`

Both Round 2 blockers are closed, all Round 1 integration behavior remains green, and the clean x64 package passes package-only smoke verification. The README count correction is documentation-only and may be completed during merge bookkeeping without another implementation round.
