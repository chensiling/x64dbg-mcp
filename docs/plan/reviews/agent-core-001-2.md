# Review: agent-core-001, Round 2

- Reviewed fix: `f38f8b3a69d5ce7a2220c210cdca5911300207a0`
- Prior review: `docs/plan/reviews/agent-core-001-1.md`
- Scope: committed output only; no live debugger mutation was performed.

## Findings

### 1. P1, blocking: malformed successful required sources still become complete results

**Design:** `docs/architecture/mcp-result-contract.md:80-83` requires a successful empty collection to mean that every required source succeeded with complete coverage. `docs/architecture/README.md:49-50` prohibits masking failed required sources.

**Code:** `mcp-server/agent_tools/state.py:11-12` accepts a `get_debug_state` object without `state`, then `:75-88` returns `ok=true` and `partial=false`. `mcp-server/agent_tools/query.py:30-48` defaults missing `labels` or `comments` collections to `[]` whenever the bridge data is merely an object.

An external harness returned `ok=true, data={}` for each required primitive. `status` reported `state=null`, while `labels` and `comments` reported zero items; all three had empty `failed_sources` and `limitations.partial=false`. Treat a missing required field/list as `INVALID_RESPONSE`, and add malformed-success tests in addition to command-failure tests.

### 2. P1, blocking: go_to does not mark a missing post-run state as partial

**Design:** the errors/partial rules at `docs/architecture/mcp-result-contract.md:80-83` and stable movement contract at `:94-96` require execution results to retain their envelope while explicitly reporting unavailable post-state evidence.

**Code:** `_wait_while_running` in `mcp-server/agent_tools/common.py:747-758` returns an otherwise successful bridge response when its data lacks `state`. `mcp-server/agent_tools/movement.py:539-543` only records failure when outer `ok` is false, and `:613-640` can consequently publish `state="unknown"` with no failed source or partial flag.

An external failure-injection harness supplied valid pre-state/IP, executed `go_to`, then returned `ok=true, data={}` from the post-run state read. The result retained `data.kind="movement"` and `to="0x3000"`, but returned `state="unknown"`, `ok=true`, and `limitations.partial=false`. Validate the state field in `_wait_while_running` or `go_to`, append a named failed source for missing/unknown post-state, preserve existing limitations, and add this exact malformed-success regression case.

## Round 1 Closure Check

- Target-bound undo: closed. Entries carry plugin/PID/image/generation; a different generation returns `UNDO_TARGET_MISMATCH`, performs no write, and retains history.
- Required/optional source distinction: command-failure and most malformed payload paths are fixed, but Findings 1-2 keep this item open.
- Breakpoint transactions: closed for exposed fields. Hardware type/size are compared, lossy restoration is explicitly partial, and `go_to` reads back and cleans up mutate-then-fail breakpoint commands.
- Annotations: closed. Independent inspection of all 25 tools confirmed the expected read-only, destructive, idempotent, and open-world categories.
- Strict inputs: closed. Every input schema forbids additional properties; dispatcher rejects unknown arguments; bridge address conversion rejects booleans, integers, bare/signed/whitespace forms, and overflow.
- Expression error taxonomy: closed. Independent timeout injection retained `TOOL_TIMEOUT`; confirmed invalid expressions alone map to `INVALID_EXPRESSION`.

## Verification Performed

- `python -m unittest discover -s mcp-server/tests -v`: 35 tests passed.
- `python -m py_compile` over all changed Python modules: passed.
- JSON Schema meta-validation: all 25 input/output schema pairs passed.
- MCP `1.28.0` in-memory client/server: 25 tools listed with output schemas and instructions; success and domain-error calls returned JSON text, non-null structured content, and correct `isError`.
- `python -m pip check`: no broken requirements.
- `git diff --check 8c940f0... f38f8b3...`: passed.
- Independent failure injection covered target-change undo, timeout expression evaluation, lossy breakpoint restoration, strict bridge addresses, all annotation values, malformed required collections, and malformed post-execution state.

## Remaining Live Validation

After the two blocking malformed-response paths pass re-review, user deployment should validate target-generation undo isolation, software/hardware/memory breakpoint restoration, movement breakpoint envelopes, post-execution limitations, and structured MCP output in x64dbg. Build/package and broker end-to-end checks remain integration-task gates.

## Conclusion

**blocked**
