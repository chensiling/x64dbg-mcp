# integration-001 Review Round 2

- Previous review: `docs/plan/reviews/integration-001-1.md`
- Fix commit: `174e45422fc0886242362498926fff49d2ff101d`
- Scope: Round 1 schema/runtime, strict JSON, response binding, raw broker, documentation, and package closure

## Findings

### 1. P2 blocking: valid oversized or deeply nested JSON escapes typed transport boundaries

**Design:** `docs/architecture/mcp-result-contract.md:134-144` requires strict bridge decoding, no consumption of invalid producer data, and typed MCP errors. The documented runtime minimum is Python 3.10, so decoder limits must not depend on one interpreter's default integer policy.

**Code:** `_strict_json_loads` configures `parse_float` and `parse_constant` but leaves `parse_int` and nesting/container limits at the Python defaults at `mcp-server/bridge_client.py:47-66`. Python 3.14 raises a plain `ValueError` for a 5000-digit integer, while sufficiently deep or large nested arrays raise `RecursionError`. The decoder catch sites at `bridge_client.py:352-359` and `mcp-server/server.py:133-157,222-229` do not consistently contain either failure; direct `BridgeClient` additionally catches `RecursionError` through its `RuntimeError` transport branch and misclassifies producer data as `TRANSPORT_ERROR`.

**Reproduction:** a syntactically valid nested `+/-` 5000-digit JSON integer raises an uncaught `ValueError` through all six independently exercised paths: direct `BridgeClient` response, broker MCP response, raw broker request, raw upstream response, ASGI raw route, and legacy raw route. The invalid raw request correctly performs zero upstream I/O, but no typed response is returned. Roughly 15,000 levels of nesting or 20,000 nested arrays also trigger `RecursionError`: the direct path returns the wrong `TRANSPORT_ERROR`, while broker, raw, ASGI, and legacy boundaries can raise instead of returning a typed error.

**Acceptance:** use a bounded `parse_int` that behaves consistently on Python 3.10+ and either enforce a bounded nesting/container policy or completely convert decoder depth/container failures to `StrictJsonError`. No valid-JSON resource-limit case may escape or be classified as transport failure. Direct and broker MCP paths must return `ok=false`, `data=null`, and `INVALID_RESPONSE`; raw invalid requests must omit an ID and perform zero upstream I/O; raw invalid upstream responses must echo the originating string ID with `INVALID_RESPONSE`. Add positive and negative 5000-digit integers plus deeply nested/container-heavy cases to every path, and assert that no sibling payload value is exposed.

### 2. P2 blocking: wrong-ID diagnostics disclose an unbound producer value

**Design:** response data is not trusted until its ID matches the originating request (`mcp-result-contract.md:136-140`). An error may explain that binding failed, but it must not return values from the unbound response.

**Code:** `_normalize_rpc_response` correctly rejects a mismatch before `_normalize_response`, but includes the attacker-controlled `response_id` as `error.details.received_id` at `mcp-server/bridge_client.py:171-182`. The raw broker validator already emits a generic mismatch error without this value.

**Reproduction:** a direct response with `id="LEAK_VALUE"` returns `ok=false` and no result data, but serialized output still contains `"received_id":"LEAK_VALUE"`. Direct and broker normalization also expose sentinels embedded in string, list, and object IDs such as `"LEAK_STRING"`, `["LEAK_LIST"]`, and `{"member":"LEAK_MEMBER"}`. Sibling result secrets are suppressed, but these unbound ID values are still serialized.

**Acceptance:** do not include the received ID value, result, data, context, or any other unbound member in mismatch diagnostics. Locally generated expected metadata and a generic received type may remain. Add direct and broker-normalizer cases with sentinel string, list, and object IDs, and assert every sentinel, nested member/value, and sibling value is absent from the complete structured/text result.

## Round 1 Closure

| Round 1 finding | Round 2 result |
|---|---|
| Schema-invalid `patch` can mutate | Closed: Draft 2020-12 validation runs before bridge creation; empty, conflicting, missing, bytes, and NOP alternatives agree with the schema and perform zero I/O when invalid. |
| Schema-invalid breakpoint can mutate | Closed: all six actions and condition/conditions shapes are gated before state, expression, enumeration, or mutation calls. |
| Duplicate JSON IDs bypass binding | Closed: duplicate root, non-ID, identical, both-order, and arbitrary nested members are rejected before payload use. |
| Direct malformed response classification | Closed for empty, bad UTF-8/JSON, `NaN`, `+/-Infinity`, and `+/-1e999`; address and transport classifications remain distinct. Finding 1 is a newly exposed integer-limit case. |
| Raw broker errors lose ID/type | Closed: no session, multiple sessions, missing alias, URL, timeout, OS, and invalid control URL paths retain distinct typed codes and valid string IDs. |
| `strings` scope presence drift | Closed: empty, mixed, partial, zero-size, module, and explicit-range cases agree before bridge I/O. |
| `search` schema/runtime drift | Closed: empty/punctuation-only, 256/257 text, decoded byte limits, and valid Unicode/hex controls agree before bridge I/O. |

## Verification

- `python -m unittest discover -s mcp-server\tests -p "test_*.py" -v`: 156/156 passed.
- `python -m compileall -q -f mcp-server` and explicit `py_compile` over all 19 Python files passed.
- `python -m pip check`: no broken requirements. Python was 3.14.6, MCP 1.28.0, and jsonschema 4.26.0; both dependency pins are satisfied.
- Draft 2020-12 meta-validation passed for 25 tools and 50 schemas. Names, 25 cached runtime validators, annotations, and server instructions are aligned.
- An independent all-tool gate matrix ran 25 invalid calls on each of direct, broker MCP, and stdio MCP paths: 75/75 returned schema-valid structured errors with zero bridge/connect calls.
- A separate request matrix passed 25 invalid and 15 valid controls for `patch`, `breakpoint`, `strings`, and `search`.
- The covered strict matrix passed 12 response bodies across direct/broker/raw, nine malformed raw requests, six session/transport errors, and address/transport classification. Oversized-integer and deep-container matrices then exposed Finding 1 across the typed boundaries.
- Static review found no display-text inference regression; deterministic decisions use validated structured instruction fields. Full diff and commit whitespace checks passed.

## Build And Package

- After safely deleting only this worktree's `build`, VS2022 17.14.31 `Hostx64\x64` compiled all 16 C++ sources, linked, and packaged successfully on the first attempt.
- The three ignored SDK libraries were present and byte-identical to the main workspace. Their SHA-256 values remain `6DCAEE3...254D8`, `3583137E...0F251`, and `3763A701...8C1F`.
- `mcp_bridge.dp64` is an 81,408-byte PE32+ x64 (`0x8664`) image, SHA-256 `F06055303D8E1E7758399DDE79DD199FAEE795326F2FC8458F8C4973069D8FB6`.
- Package audit found 17/17 expected files, zero missing/extra/source-hash mismatches, zero forbidden/cache/intermediate artifacts, and canonical lowercase-hash/LF manifest SHA-256 `C9E34236F9BB704D5654D2689AAF16D5EA248B8340CBE2955EAB5321B43A8307`.
- Package-only in-memory smoke loaded modules from `build/x64dbg-mcp`, listed 25 schema/annotation-complete tools, validated evaluate success/error structured content and `isError`, proved broker/stdio invalid patch zero-I/O behavior, and passed the covered nine-case strict decoder smoke. No socket or server process was started; the post-smoke package remained 17 files with zero forbidden artifacts.

## Residual Risk

The user-protected existing `AGENTS.md` was not modified. Real x64dbg event timing, SDK facts, protected/cross-page memory behavior, empty-xref behavior, and execution/mutation verification remain live-only checks for the final unified deployment. Python 3.10 was not available for execution; Finding 1 must be closed with an explicit parser bound rather than relying on the Python 3.14 digit guard.

No connection to 21463 or live x64dbg was made, and no execution, stepping, breakpoint, or Notepad mutation was performed.

## Conclusion

`blocked`

All seven Round 1 blockers are closed and the clean package passes its covered smoke tests. The strict JSON boundary still has uncaught or misclassified valid-document resource-limit cases and leaks a mismatched producer ID in diagnostics, so `integration-001` requires another fix and independent review round.
