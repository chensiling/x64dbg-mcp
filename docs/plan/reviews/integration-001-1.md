# integration-001 Review Round 1

- Development commit: `fa2a36f75e51a80da9e36932b04c1ad549752a05`
- Scope: transport/request binding, MCP metadata and schemas, documentation, package assembly, and delivery verification

## Findings

### 1. P1 blocking: contradictory `patch` inputs bypass the advertised schema and still mutate memory

**Design:** `docs/architecture/mcp-result-contract.md:122-128` requires validation before mutation, while `docs/plan/tasks/integration-001.md:30-36` requires the exposed schemas and native MCP behavior to agree.

**Code:** the schema at `mcp-server/agent_tools/definitions.py:418-450` uses property presence to require exactly one patch source. Both server registrations disable SDK validation at `mcp-server/server.py:514-517,591-600`, and `_patch` instead counts truthy values at `mcp-server/agent_tools/modify.py:211-223`. An explicitly present empty alternative is therefore ignored by the handler even though it makes the schema invalid.

**Reproduction:** both `{"addr":"0x1000","instruction":"","bytes":"90"}` and the inverse with `instruction="nop",bytes=""` fail `jsonschema.validate`, but `execute_agent_tool` returns `ok=true` and the fake bridge records `write_memory`.

**Acceptance:** enforce every public input-schema constraint inside the structured Agent Tool path rather than relying on clients; preserve the typed `ok/data/error`, `structuredContent`, and `isError` contract for validation failures. Reject every zero-, multi-, or empty-alternative patch request before any debugger call. Add handler and real MCP tests for both conflicting orders; no assemble/read/write call may occur.

### 2. P1 blocking: schema-invalid breakpoint requests can still create or change breakpoints

**Design:** the same validate-before-mutate rule applies to breakpoint lifecycle operations, and tool annotations cannot compensate for accepting a request excluded by the advertised schema.

**Code:** `mcp-server/agent_tools/definitions.py:468-533` applies `minLength`, `minItems`, and conditional requirements. The handler at `mcp-server/agent_tools/modify.py:561-592` treats empty `condition`/`conditions` as absent and proceeds after SDK validation was disabled.

**Reproduction:** `action=set,addr=0x3000,condition=""` and the equivalent with `conditions=[]` both fail schema validation but return `ok=true` and call `set_breakpoint`. With an existing breakpoint, `action=condition,condition="",conditions=["rax==1"]` is also schema-invalid but can change the condition.

**Acceptance:** the common public validator must reject all schema-invalid breakpoint combinations before `get_debug_state`, expression evaluation, enumeration, or mutation. Add set/condition fixtures for empty, conflicting, and missing condition alternatives, plus valid single and combined conditions; schema and runtime acceptance must be identical.

### 3. P1 blocking: duplicate JSON response IDs can pass exact request binding

**Design:** `docs/architecture/README.md:16-19` calls the bridge protocol strict, and `docs/architecture/mcp-result-contract.md:134-141` requires an exact response ID match before payload consumption.

**Code:** `BridgeClient._http_json` uses ordinary `json.loads` at `mcp-server/bridge_client.py:199-217`, and the broker MCP path does the same at `mcp-server/server.py:170-178`. Python keeps the last duplicate member before `_normalize_rpc_response` can inspect it.

**Reproduction:** with request ID `"1000000"`, a response containing `{"id":"wrong","id":"1000000","result":...}` returns `ok=true` and consumes `result` through both `BridgeClient.call` and `_call_bridge_tool`.

**Acceptance:** strict-decode bridge responses and reject any duplicate `id` member as `INVALID_RESPONSE` before normalization, with `data=null`. Cover both member orders, identical duplicate values, both consumption paths, and prove that no duplicate response payload is returned.

### 4. P2 blocking: malformed direct responses are misclassified or escape the structured contract

**Design:** malformed producer data is `INVALID_RESPONSE`; transport failures and caller address failures remain independently actionable typed errors (`mcp-result-contract.md:107-110,134-139`).

**Code:** `_http_json` decodes and parses at `mcp-server/bridge_client.py:213-217`. `BridgeClient.call` catches `JSONDecodeError` as `TRANSPORT_ERROR` and omits `UnicodeDecodeError` at lines 312-317. The broker MCP path correctly maps both to `INVALID_RESPONSE` at `mcp-server/server.py:170-177`, so stdio and HTTP MCP disagree.

**Reproduction:** injected malformed JSON returns `TRANSPORT_ERROR`; invalid UTF-8 raises `UnicodeDecodeError` out of `BridgeClient.call`.

**Acceptance:** on both direct and broker paths, malformed JSON and UTF-8 must return `ok=false`, `data=null`, and `error.code=INVALID_RESPONSE` without raising. Invalid caller addresses must remain `INVALID_ADDRESS` before I/O, and socket/time-out failures must remain `TRANSPORT_ERROR`. Add all categories to `test_bridge_response_id.py`.

### 5. P2 blocking: raw broker transport errors lose the request ID and typed code

**Design:** the documented raw `/<alias>/rpc` compatibility route must preserve correlation and typed bridge errors; self-generated errors for a valid request must echo its ID.

**Code:** the no-session helper already returns `{id,error:{code,message}}` at `mcp-server/server.py:118-139`. In contrast, `_rpc_proxy_route` catches an upstream failure at lines 478-488 and emits HTTP 502 as `{"ok":false,"error":"..."}`.

**Reproduction:** forwarding `id="req-42"` while `_forward_rpc_bytes` raises `OSError("upstream down")` yields `502 {"ok":false,"error":"upstream down"}`: there is no `req-42` and no error code.

**Acceptance:** every broker-generated error for a syntactically valid RPC request returns the original string ID plus an error object with a stable typed code, including no/multiple session, missing alias, upstream connection failure, timeout, and OS error. Invalid JSON/UTF-8 or invalid/missing IDs remain typed request failures and must not invent an ID.

### 6. P2 blocking: `strings` scope selection also disagrees on property presence

**Design:** tool descriptions, schemas, and handler behavior must describe the same request language (`docs/plan/analysis/mcp-correctness.md:21-22`).

**Code:** the schema at `mcp-server/agent_tools/definitions.py:600-640` requires exactly one non-empty module or `addr+size` scope and rejects the other scope's properties. `_strings` uses truthiness at `mcp-server/agent_tools/discover.py:304-316`, so an empty `module` key is treated as absent.

**Reproduction:** `{"module":"","addr":"0x1000","size":"1"}` is schema-invalid, but the handler proceeds through debugger context and `get_memory_map`, eventually returning `NO_READABLE_RANGES` rather than rejecting the request.

**Acceptance:** enforce schema-equivalent scope presence and non-empty values before the first bridge call. Add cases for empty module/address, both scope property sets, partial explicit ranges, and a valid request for each scope; schema acceptance and handler acceptance must agree.

### 7. P2 blocking: `search` schema accepts values that its handler rejects after debugger access

**Design:** public schemas and descriptions must be usable as the actual request contract, and invalid inputs should fail before collecting debugger state.

**Code:** `mcp-server/agent_tools/definitions.py:549-571` allows an empty pattern and up to 1024 characters while describing a 256-character text limit. `_search` rejects empty and 257-character text at `mcp-server/agent_tools/discover.py:11-50`, but only after `_require_paused` has called the bridge.

**Reproduction:** JSON Schema accepts both `find=string,pattern=""` and a 257-character string. The handler returns `MISSING_PARAM` and `RESOURCE_LIMIT`, respectively, after recording `get_debug_state`.

**Acceptance:** encode the find-specific limits in `inputSchema` and enforce the same constraints in the common runtime validator before bridge access. Directed tests must compare schema/runtime acceptance for empty, 256/257-character text, valid/oversized decoded byte patterns, and unknown find modes.

## Verification

- `python -m unittest discover -s mcp-server\tests -p "test_*.py" -v`: 136/136 passed.
- `python -m compileall -q mcp-server` and explicit `python -m py_compile` over every Python source passed.
- `python -m pip check`: no broken requirements; installed MCP SDK is `1.28.0` within `mcp>=1.28.0,<1.29.0`.
- Draft 2020-12 meta-validation passed for 25 unique tools and all 50 input/output schemas. Annotation enumeration covered every tool.
- Static audit found no display-text regex/split inference for deterministic instruction facts; decision paths use validated structured mnemonic/operand fields.
- `git diff --check fa2a36f^..fa2a36f` passed, and the fixed development worktree was clean before this review file.

## Package And Residual Risk

The first plugin link attempt reported `LNK1181` because ignored vendored SDK libraries had not been materialized in the integration worktree. After byte-for-byte materialization from the main workspace (matching SHA-256 and x64 `8664` machine type), a clean VS2022 x64 rebuild passed. This was a worktree dependency issue, not a source compile defect.

- `mcp_bridge.dp64` is an x64 PE32+ image, 81,408 bytes, SHA-256 `0A8745580D36B0907C5CAA2A9DB863BBF84FFAEC1EA5D1B937AA75874C0FB9A0`.
- Package audit found 17/17 expected files, zero source-hash mismatches, and no deprecated files, Python caches, or intermediate artifacts. Manifest SHA-256: `ee14193579b0bdc715f601a83045f92429121bd676eea0f5fa604bb848d8947e`.
- Package-only in-memory MCP smoke exposed 25 tools with 25 input schemas, 25 output schemas, and 25 annotations. Evaluate success returned non-null schema-valid `structuredContent`, matching JSON text, and `isError=false`; `INVALID_EXPRESSION` returned schema-valid `ok=false` content with `isError=true`.

These package checks pass but do not close the seven source blockers above.

The existing workspace `AGENTS.md:18` still says there is no automated test suite, while `README.md:299-310` documents the 136-test baseline. The user explicitly protected an existing `AGENTS.md` from modification, and that file is outside `integration-001`'s task path/acceptance, so this is recorded as a non-blocking, out-of-scope contributor-guide risk rather than an implementation requirement.

`README.md:27` says all values are hexadecimal strings even though target counters/PIDs are canonical decimal strings, and line 439 says "C plugin" instead of "C++ plugin". These are P3 non-blocking wording defects; the more specific contract text is correct.

Real x64dbg event timing, native SDK facts, protected/cross-page memory behavior, empty-xref semantics, and mutation/execution behavior remain live-only risks for the user's unified deployment test. Python verification used 3.14.6; the documented minimum Python 3.10 was not independently exercised. No package smoke opened a socket or left a server process, and no x64dbg/21463 connection, execution, stepping, breakpoint change, or Notepad mutation was performed in this review.

## Conclusion

`blocked`

The green baseline verifies existing covered behavior, but runtime input handling and response decoding still violate the published MCP/bridge contract. `integration-001` requires another implementation and independent review round.
