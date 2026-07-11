# Review: agent-core-001, Round 1

- Baseline: `46d4570baf782661e881d14d4e9559f23dba6fec`
- Reviewed commit: `d1b393907444f3e42c066c0fee46921672d7ca5e`
- Scope: committed `agent-core-001` output only; no live debugger mutation was performed.

## Findings

### 1. P1, blocking: undo entries are not bound to the debugger target

**Design:** `docs/architecture/README.md:37-41` requires plugin/PID/image/generation identity and says single-session target identity remains required. `docs/architecture/mcp-result-contract.md:89-92` requires transactional undo retention/removal.

**Code:** `mcp-server/agent_tools/common.py:1311-1336` stores only `addr` and `bytes`; `mcp-server/agent_tools/modify.py:173`, `:193`, and `:273-303` save and consume those global entries without checking target identity.

An entry captured from target A can therefore be applied to target B after a restart or new debuggee load at the same address. A failure harness seeded an A entry, reported target B/generation 2 from `get_debug_state`, and `undo` returned `ok=true` after writing A's bytes into B. This is separate from deferred multi-session switching. Store the full target key/generation with every undo entry, refuse or quarantine stale entries, and add a target-change regression test.

### 2. P1, blocking: required-source failures still become successful empty or complete results

**Design:** `docs/architecture/mcp-result-contract.md:80-83`, `docs/architecture/README.md:49-52`, and tracker F-05 require failed, empty, and partial results to remain distinct.

**Code:** `mcp-server/agent_tools/examine.py:77-95` returns empty hex data when both memory reads fail; `:102-127` returns a zero-frame stack when `get_call_stack` fails; `:137-166` does the same for xrefs. `mcp-server/agent_tools/discover.py:57-94` turns failed module/symbol sources into zero symbols. `mcp-server/agent_tools/state.py:135-151` masks a failed register source. `mcp-server/agent_tools/common.py:1202-1223` and `movement.py:123-130` similarly hide requested watch/post-step read failures.

External failure injection reproduced `examine ok=true` with empty `hex`, `stack ok=true` with zero frames, and `step_into ok=true` with `to=null`, all with `limitations.partial=false` and no `failed_sources`. Required source failure must return a typed error; optional/enrichment failures must mark a partial result and name every failed source. Add negative tests for every collection and movement source.

### 3. P1, blocking: breakpoint verification and rollback are not state-complete

**Design:** `docs/architecture/mcp-result-contract.md:89-92` and tracker F-07 require snapshot, independent readback, comparison, verified restoration, and explicit partial state.

**Code:** `mcp-server/agent_tools/modify.py:362-371` drops hardware size/type and other breakpoint attributes from the comparison view. Set verification at `:506-525` omits requested `hw_type`/`hw_size`. Rollback at `:389-412` recreates only type, enabled state, and non-empty break condition, yet may report `matched=true`. In addition, `mcp-server/agent_tools/movement.py:400-410` returns immediately when enabling/setting the `go_to` breakpoint reports failure, without readback or cleanup.

Two harnesses demonstrated the impact: a requested write/qword hardware breakpoint was silently created as a different hardware configuration and accepted with `verification.matched=true`; a lossy rollback discarded `hw_size`, `type_ex`, name, and fast-resume state but also reported matched. A third harness made `set_breakpoint` mutate then return failure, and `go_to` left the new breakpoint behind without partial-state metadata. Compare every requested/snapshotted attribute the bridge exposes, preserve or explicitly report unsupported restoration fields, and read back even after command failure.

### 4. P2, blocking: MCP safety annotations contradict execution behavior

**Design:** `docs/architecture/mcp-result-contract.md:98-104` requires annotations to describe real read-only, destructive, idempotent, and open-world behavior.

**Code:** `mcp-server/agent_tools/definitions.py:625-641` marks all tools closed-world and marks `step_*`, `go_to`, and `run` non-destructive. It also marks `set` idempotent even though a valid value such as `rax+1` has an additional effect on every identical call. Tests at `mcp-server/tests/test_contract_core.py:399-411` assert only `status.readOnlyHint` and `patch.destructiveHint`.

In installed `mcp==1.28.0`, `ToolAnnotations` defines `destructiveHint=false` as additive-only, `idempotentHint=true` as no additional effect for identical calls, and `openWorldHint=false` as a closed interaction domain. Executing arbitrary debuggee instructions can write files, use the network, or start processes, so execution tools need conservative destructive/open-world hints; `set` must not claim idempotence for expression values. Add an explicit expected annotation matrix test for all mutating/executing tools.

### 5. P2, blocking: strict input handling has two silent coercion paths

**Design:** task objective `docs/plan/tasks/agent-core-001.md:8-10`, address rules at `docs/architecture/mcp-result-contract.md:7-10`, and quantity rules at `:15-18` require strict public inputs and no silent defaulting.

**Code:** `mcp-server/agent_tools/dispatch.py:64-67` accepts unknown properties, while both MCP registrations use `validate_input=False` (`mcp-server/server.py:479` and `:556`). A typo such as `run {"timeuot_ms":"1"}` is retained but ignored, so execution uses the 30-second default. Separately, `mcp-server/bridge_client.py:44-52` treats Python booleans and integers as addresses; `True` becomes the valid address `0x1` because `bool` is an `int` subclass.

Reject unknown MCP arguments with `INVALID_PARAM` (and align schemas with `additionalProperties: false`), and reject non-string bridge address values instead of repairing them. Extend tests across every declared parameter and the bridge JSON boundary, including booleans, integers, signed values, and overflow.

### 6. P2, blocking: register-expression validation misclassifies bridge failures

**Design:** `docs/architecture/mcp-result-contract.md:20-25` reserves `INVALID_EXPRESSION` for invalid x64dbg expressions; `:80-81` requires typed errors that preserve bridge failure meaning.

**Code:** `mcp-server/agent_tools/modify.py:40-50` converts every failed `evaluate` call into `INVALID_EXPRESSION`, including transport, timeout, and debugger-state errors.

A harness returning `TRANSPORT_ERROR` from `evaluate` produced outer `error.code=INVALID_EXPRESSION`. Preserve actionable non-expression codes and map only a confirmed expression-domain failure to `INVALID_EXPRESSION`. Add transport and timeout cases alongside the existing invalid-expression test.

## Verification Performed

- `python -m unittest discover -s mcp-server/tests -v`: 17 tests passed.
- `python -m py_compile` over all changed Python files: passed.
- `git diff --check 46d4570... d1b3939...`: passed.
- `python -m pip check`: no broken requirements; runtime MCP version is `1.28.0`.
- JSON Schema meta-validation: all 25 input/output schema pairs passed.
- MCP 1.28 in-memory client/server session: instructions and tool annotations were advertised; `outputSchema` was present; success and domain-error calls returned non-null `structuredContent`, JSON `TextContent`, and correct `isError` values.
- Normalized `get_debug_state` data-object harness: plugin ID, PID, image, generation, event sequence, and before/after state were retained in public context.
- Failure-injection harnesses: reproduced every blocking behavior above without a live debugger.

Basic strict address/quantity/boolean checks, `success=false` normalization, `error:null`, patch/set readback, failed undo retention, and stable movement envelopes on breakpoint hits passed the committed tests.

## Remaining Live Validation

After blocking fixes pass re-review, user deployment should verify target-generation changes, software/hardware/memory breakpoint lifecycle and restoration, patch/set/undo readback, breakpoint-hit movement shape, invalid expressions without mutation, and native structured MCP output against x64dbg. C++ build/package and end-to-end broker checks remain integration-task gates.

## Conclusion

**blocked**
