# Live MCP Tool Acceptance 001

## Scope

Date: 2026-07-12. Target: one paused `Notepad.exe` session, PID `32012`, generation `1`. All calls below used the global `x64dbg` MCP server. User authorized execution, stepping, breakpoints, and reversible mutation in this Notepad target.

## Results

| Tool | Result | LLM-facing assessment |
|---|---|---|
| `status`, `state` | Pass | Identified the Notepad target separately from current `ntdll.dll` IP; structured context was complete. |
| `evaluate`, `info`, `examine`, `stack` | Pass | Canonical hex values, module/page metadata, code, and five frames were returned. Empty xrefs were explicitly partial. |
| `module_summary`, `symbols` | Pass | Returned Notepad import/symbol evidence and two `NtContinue` symbols with explicit truncation metadata. |
| `analyze_function`, `xrefs` | Pass with limitation | Unverified boundaries and empty xrefs were correctly marked partial rather than treated as complete facts. |
| `strings` | Pass | Two successive cursor pages worked; the cursor was kept opaque. |
| `search` | Pass with usability follow-up | Both string and byte scans returned a continuation when their scan budget ended before any match. An LLM must not read the `0 match(es)` summary as a global no-result claim. |
| `comments`, `labels` | Pass | Returned empty, non-partial collections. |
| `current_call_args` | Pass | At a non-CALL instruction it returned a register/stack snapshot and warned that values were not call arguments. |
| `breakpoint` | Partial failure | Set, condition, list, run-hit, and delete all verified. `toggle` failed twice with `BREAKPOINT_FAILED` and `command_ok=false`; reopened F-07. |
| `patch`, `undo` | Pass | `48 -> 90 -> 48` at Notepad entry was independently read back and restored. |
| `set` | Pass | RAX was set to `0x1` then restored to `0x0`, with matching post-write readback. The earlier prior-value concern compared two different pause points and did not establish a defect. |
| `go_to` | Pass | Reached `0x7FF7B58E36E4`, reported the temporary breakpoint hit, and independently verified temporary-breakpoint cleanup. |
| `step_into`, `step_out`, `step_over` | Pass | Entered a real CALL, returned to verified `0x7FF7B58E36E9`, then advanced one instruction with register deltas. |
| `run` | Pass | One run reached the entry point; another correctly returned `state=running`, `timed_out=true` for `timeout_ms=0`. |
| `pause` | Partial failure | The running target was actually paused, but `pause(timeout_ms=10000)` gave no MCP response after 70 seconds. A later `status` showed paused, and `pause` in an already-paused state returned immediately; reopened F-18. |

## Required Repairs

1. Fix the C++ normal-breakpoint toggle path. This is P1 because the MCP tool correctly refuses to report unverified success, but the requested action is unavailable.
2. Bound the full `pause` RPC response, including state collection after x64dbg stops. This is P1 because a caller can remain blocked after the requested pause has already succeeded.
3. Improve `search` summaries to say `0 matches in scanned prefix` when `has_more=true`. This is P2 wording only; the structured continuation contract was correct.

## Repair Update

- F-07 passed deployed acceptance after switching to documented enable/disable commands: a temporary normal breakpoint was set, disabled, enabled, and deleted, with every independent verification matched. The existing one-shot entry breakpoint remained unchanged.
- F-18 is implemented in Agent Tools: after pause observes `paused`, it returns the existing compact context instead of running full state collection. A regression test asserts the path makes only `get_debug_state`, `pause`, and `get_debug_state` bridge calls. Deployed running-to-paused acceptance passed in about 3.1 seconds.
- F-06 requires no implementation. The prior old-value report was compared across separate pause locations and did not establish a defect.

## Cleanup

Final MCP checks found the target paused, zero breakpoints, and the patched entry instruction restored to `sub rsp, 0x28`. The process was not exited or otherwise externally modified.
