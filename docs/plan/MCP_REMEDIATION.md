# MCP Correctness Remediation Tracker

## Objective

Make debugger results deterministic, mutations verifiable, heuristic signals non-semantic, and MCP outputs structured enough for an LLM to give correct user-facing answers.

## Status Legend

| Status | Meaning |
|---|---|
| `pending` | Not implemented |
| `in-progress` | Assigned to a development task |
| `review` | Implemented; independent verification pending |
| `done` | Reviewed, merged, and acceptance checks passed |
| `deferred` | Explicitly outside the current delivery |

## Fixes And Acceptance

| ID | Status | Task | Required Fix | Acceptance |
|---|---|---|---|---|
| F-01 | done | bridge-001 / agent-core-001 | Strict address normalization and equality | Bare, signed, boolean, whitespace, and overflow addresses fail; equivalent canonical addresses compare equal |
| F-02 | done | agent-core-001 | Strict quantity and boolean parsing | Present invalid or out-of-range values return typed errors; no silent default or clamp |
| F-03 | done | bridge-001 / agent-core-001 | Expression and register validation | Invalid evaluate/set returns `INVALID_EXPRESSION`; register remains unchanged |
| F-04 | done | agent-core-001 | Uniform response normalization | `success=false` and domain failures set `ok=false` and MCP `isError=true`; `error:null` stays successful |
| F-05 | done | agent-core-001 | Empty, failed, and partial results are distinct | Required source failures cannot produce a successful empty result |
| F-06 | done | agent-core-001 | Transactional patch/set/undo | No live regression established: the reported prior RAX was compared across different pause points, so no behavior change is justified |
| F-07 | done | live-mcp-001 | Transactional breakpoint lifecycle | Documented enable/disable commands now implement toggle; deployed MCP acceptance verified set, disable, enable, delete, and independent readback |
| F-08 | done | agent-core-001 | Stable movement result | Step/run/go-to retain from/to/target/diffs/watch data when a breakpoint is hit |
| F-09 | done | bridge-001 / agent-analysis-001 | Structured disassembly and operands | Plugin returns structured instruction facts; Agent Tools do not regex-parse display text for deterministic fields |
| F-10 | done | bridge-001 / agent-analysis-001 | Stable single-target identity and event context | Status distinguishes target image/PID from current module and reports state/event metadata |
| F-11 | done | agent-analysis-001 | Evidence class separation | API/RWX/string classifiers emit rule-based signals with limitations, not behavior findings |
| F-12 | done | agent-analysis-001 | Complete search/string coverage contract | Module base scans module size; UTF-16 and dedup supported; coverage, truncation, and cursor are explicit |
| F-13 | done | agent-core-001 / integration-001 | Native MCP structured output | Non-null structured content, output schema, domain `isError`, server instructions, and tool annotations |
| F-14 | done | integration-001 | Dependency, docs, and descriptions align | Runtime dependency is pinned to a verified range; schemas/descriptions match behavior; README is current |
| F-15 | done | integration-001 | Automated regression and package verification | Contract tests, error tests, py_compile, C++ build, and packaged-server smoke checks pass |
| F-16 | deferred | backlog | Multi-session selection and switching | Deferred by user; no current implementation requirement |
| F-17 | done | broker-lifecycle-001 | Managed broker ownership, shutdown, and port conflict | Menu stop/restart reuses the owned PID; normal/forced x64dbg exit ends it; foreign listeners are reported and never changed |
| F-18 | done | live-mcp-001 | Bounded pause response | Pause returns its already-observed compact debugger state; deployed running-to-paused MCP acceptance completed in about 3.1 seconds |

## Task Completion Log

| Task | Status | Implementation And Review | Merge Verification | Remaining External Check |
|---|---|---|---|---|
| `bridge-001` | `done` | Implemented in `936a32d`, `96ad4dd`, and `3936869`; independent reviews blocked two rounds, then passed round 3 at `ac1cfdb` with no findings | VS2022 x64 compile, link, package assembly, four contract harnesses, and 38-command protocol alignment passed | Deploy the final package and validate event timing, structured disassembly, and invalid-expression non-mutation in x64dbg |
| `agent-core-001` | `done` | Implemented in `d1b3939`, `f38f8b3`, and `1bc9a39`; independent reviews blocked two rounds, then passed round 3 at `b0c4638` with no findings | 38 contract tests, full Python byte-compilation, 25 schema pairs, MCP 1.28 in-memory transport, and `pip check` passed after merge | Deploy the final package and validate mutation readback, target-bound undo, breakpoint rollback, and movement results in x64dbg |
| `agent-analysis-001` | `done` | Implemented through `8dbd967`; independent reviews blocked rounds 1-11, then passed round 12 at `24b6983` with no findings | Merged at `585eae0`; 128 tests, Python byte-compilation, dependency check, 25 tools/50 schemas, static structured-fact audit, and independent 15-case/417-assertion fallback matrix passed | Deploy the final package and validate real event timing, native disassembly/function bounds, cross-page reads, and xref empty-result limitations in x64dbg |
| `integration-001` | `done` | Implemented in `fa2a36f`, `174e454`, and `7205fd4`; independent reviews blocked rounds 1-2, then passed round 3 at `321fe34`; P3 README drift closed in `fa7fce9` | Merged at `56db95e`; main passed 162 tests, 19-file byte-compilation, dependency and 25 tools/50 schemas checks, VS2022 17.14 x64 clean build, exact 17-file package audit, and package-only MCP smoke | Deploy `build\mcp_bridge.dp64` with `build\x64dbg-mcp\` and run the unified live validation below |
| `broker-lifecycle-001` | `done` | Managed child identity, suspended Job assignment, strict port conflict, bounded shutdown, and unload-safe HTTP/watchdog teardown implemented; review 6 passed at `5fffefb` | Merged at `6167f07`; master passed 172 tests, native lifecycle harnesses, VS2022 x64 build, package audit, and packaged-broker smoke | Deploy the final package and run the managed-broker lifecycle matrix |
| `live-mcp-001` | `done` | Pause returns compact state; toggle reads enabled state and dispatches documented type-specific enable/disable commands | 173 Python tests, VS2022 x64 build/package, deployed pause acceptance, and deployed set/disable/enable/delete acceptance passed | None |

## Unified Live Validation

Use the user-authorized Notepad target and record the target image, PID, generation, thread, and paused IP before any mutation.

1. Confirm `status` distinguishes the debuggee image from the current module and returns non-null structured content with `isError=false`.
2. Confirm bare address `"1000"`, schema-invalid patch alternatives, and an invalid expression return typed errors before debugger mutation. The invalid expression must leave the selected register unchanged.
3. Exercise structured disassembly and function analysis at the paused location. Display text must not override mnemonic, operands, targets, or memory facts; incomplete coverage must remain partial/truncated.
4. Exercise strings/search across a module, including ASCII and UTF-16LE. Verify coverage, ambiguity grouping, bounded continuation cursors, and no signal from unresolved ambiguous text.
5. Query an address with no recorded xrefs. It must return `partial=true` with `EMPTY_UNVERIFIED`, never a definitive no-xrefs claim.
6. With the existing mutation authorization, snapshot bytes/registers, patch or set a value, verify independent readback, then undo and verify restoration. Repeat set/toggle/condition/delete for one breakpoint.
7. Single-step and run/go-to a controlled breakpoint. Movement results must retain from/to/target, stop reason, register diff, and watched-memory fields.

Live acceptance passes only if every mutation reports `verification.matched=true`, restoration succeeds, context remains on the same target generation, and all limitations are surfaced in the final user-facing answer.

## Live MCP Follow-up: 2026-07-12

The complete 25-tool MCP acceptance record is `docs/plan/reviews/mcp-tool-live-001.md`. It found F-07 and F-18 in real Notepad/x64dbg calls; both passed deployed acceptance after repair. The initial F-06 concern compared different pause points and was not a defect. Patch/undo, breakpoint set/condition/delete, run, go-to, and all three stepping tools passed; the test patch was restored and no test breakpoint remained.

## Live Baseline Evidence

- Valid evaluate returned `0x30`; invalid evaluate returned outer success with `success=false` and `0x0`.
- Bare address `"1000"` returned a successful empty examine result.
- Invalid register expression changed live `R12` from `0x1` to `0x0`; it was restored before execution.
- Raw patch `EB00 -> 9090 -> EB00`, single-step, breakpoint hit, deletion, and cleanup all passed with independent readback.
- Notepad was labeled with anti-debug, crypto, and network behavior signals; `SendMessageW` matched network by substring.
- MCP returned JSON text with null structured content.
- Status reported current `ntdll.dll` while the debuggee image was Notepad.

## Completion Gate

All non-deferred rows must be `done`. The final package is then handed to the user for deployment and live x64dbg validation.
