# broker-lifecycle-001 Review 3

- Reviewed remediation: `87e56d87f94d440d0b92ae434526221bb3688fa6`
- Prior reviews: `docs/plan/reviews/broker-lifecycle-001-1.md` and
  `docs/plan/reviews/broker-lifecycle-001-2.md`
- Scope: production stop/action linearization, deferred cleanup ordering and
  deadline, runtime-conflict recovery, exact-socket ownership, owned-only
  termination, lifecycle harnesses, and package assembly

## Findings

### P1 blocking - Owned-resource cleanup can still begin after the normal-exit deadline

- Design: `docs/architecture/broker-lifecycle.md:42-58` and `:105-108`
- Task: `docs/plan/tasks/broker-lifecycle-001.md:43-46`
- Code: `bridge-plugin/src/plugin.cpp:59-101` and `:440-457`
- Tests: `bridge-plugin/tests/lifecycle_timing.cpp:165-183` and
  `bridge-plugin/tests/deferred_unload_host.cpp:58-72`

The new deferred cleanup primitive puts its three callbacks in the required
nominal order, and a non-returning HTTP worker is now drained only after the
fixture's owned resources have been released. The production hard phase does
not preserve that boundary when an earlier lifecycle or watchdog action misses
the original deadline.

`plugstop()` first waits in `commit_broker_action_stop_until()` at line 452 and
ignores a timeout. It signals the cleanup coordinator only at line 454, so the
coordinator can first run after `g_unloadDeadline` has already expired. In
`release_plugin_owned_resources()`, a missed deadline changes the active menu
operation wait to `lifecycle_wait_operation()` with no bound at lines 62-64,
changes the action-gate commit to an unbounded commit at lines 66-69, and
changes the watchdog join to `WaitForSingleObject(..., INFINITE)` at lines
71-77. Broker/Job shutdown does not start until line 81; the HTTP listener is
not joined and released until lines 88-95.

Consequently, a watchdog action or active lifecycle operation that crosses the
deadline retains the managed broker, Job, watchdog, and potentially its ports
for the duration of that action. This is exactly the state exercised by the
action-gate timeout case at `lifecycle_timing.cpp:165-180`, but that harness
releases the synthetic action before running a cleanup callback and owns no
broker, Job, watchdog, or listener. The deferred fixture covers only a quick
owned-resource phase followed by a non-returning worker, so it cannot detect
the production ordering failure.

Required fix: wake the sole coordinator as soon as unload closes admission,
remove every unbounded wait before owned-resource completion, and make the
production action/menu/watchdog paths cooperatively reach a committed and
joined state within the original deadline. Broker, Job, listener, and port
release must still occur by that deadline; only the subsequent HTTP worker
drain and final event/module release may wait indefinitely. Add a deterministic
production-coordinator case that holds the pre-cleanup action through its
timed wait and proves all owned resources are released by the original
deadline without `TerminateThread`.

### P2 blocking - The stop-interleaving harness still bypasses the production broker wrappers

- Design: `docs/architecture/broker-lifecycle.md:45-48` and `:118-121`
- Task: `docs/plan/tasks/broker-lifecycle-001.md:43-46`
- Prior finding: `docs/plan/reviews/broker-lifecycle-001-2.md:11-55`
- Production code: `bridge-plugin/src/transport/broker.cpp:29-46`, `:650-676`,
  `:721-769`, `:973-1014`
- Tests: `bridge-plugin/tests/lifecycle_timing.cpp:5-75`, `:111-183`,
  `bridge-plugin/tests/run_contract_tests.bat:22-30`, and
  `mcp-server/tests/test_broker_cpp_source_contract.py:111-134`

The production wiring is now statically coherent: Create, Job assignment,
Resume, and process-handle publication are inside one gate transaction;
retained terminate/close uses the same normal-action gate; and normal/forced
shutdown uses its post-commit cleanup side. However, the deterministic C++
harness does not call any of those production wrappers. The batch file links
only `lifecycle_timing.cpp`, `broker_action_gate.cpp`, and
`lifecycle_gate.cpp`, not `broker.cpp` or a production wrapper extracted from
it.

The harness constructs a private `broker_action_gate`, supplies synthetic
counter callbacks, and labels four increments as create/resume/terminate/
replace. Its retained-probe case is only `retainedProbeCompleted = 1` at line
154. It therefore cannot detect a missing gate call, an incorrectly placed
Publish, a retained-probe-to-terminate race, or shutdown wired to the wrong
side of the production singleton. The Python test supplies textual assertions,
not the production-path interleaving required by the previous review.

Required fix: expose or extract the exact production broker action wrappers so
the C++ harness links and invokes the same code used by `broker.cpp`, with
injectable process operations where needed. Deterministically cover the
Create/Assign/Resume/Publish transaction, retained probe followed by
terminate/replace, and cleanup shutdown; assert that stop waits for a
pre-commit action and that none of the normal-action side effects can occur
after the production stop wrapper commits.

## Confirmed Invariants

- `broker_action_gate` itself correctly serializes a stop commit with a running
  callback and rejects normal callbacks after commit. Static production wiring
  covers Create/Assign/Resume/Publish, retained close/terminate, and both
  shutdown paths. No executable stop-reset interleaving was found that permits
  a watchdog process action after the unload commit.
- The real plugin coordinator calls the production `deferred_cleanup_run()`;
  both released and non-returning fixtures link that same implementation. The
  non-returning case releases its explicit broker, Job, watchdog, listener, and
  port before retaining the worker/module. No native source uses
  `TerminateThread`.
- Runtime conflict uses one `g_conflictLogged` notification gate. The next
  Start loads config before stale cleanup, reports `cleanup in progress` while
  workers remain, performs one stale-stop attempt per Start, and resets the
  action gate only after quiescence. HTTP contexts are closed/freed only after
  successful list removal, so repeated quiescence checks do not double-reap.
- Exact connected-socket ownership is unchanged. The handoff harness confirms
  the foreign PID is alive before the checked send, reports zero bytes sent,
  and succeeds only when the foreign receiver observes EOF without a request
  byte.
- All five production `TerminateProcess` calls target either the local
  `PROCESS_INFORMATION.hProcess` returned by `CreateProcessA` or retained
  `g_hBrokerProcess`. Its only non-null assignment is that local process handle
  at `broker.cpp:766`. Production source contains no `OpenProcess` call.
- `broker_action_gate.cpp` and `deferred_cleanup.cpp` are included in both
  `CMakeLists.txt` and `build.bat`, and the VS x64 build log confirms both are
  compiled into the packaged plugin.

## Verification Evidence

- `bridge-plugin/tests/run_contract_tests.bat`: 10 independent rebuild/run
  cycles passed, 10/10 exit 0.
- Fresh standalone executables: deferred released-plus-nonreturn 15/15,
  direct nonreturn 15/15, lifecycle gate 50/50, and exact-socket handoff 30/30;
  110/110 total passed. No invocation returned exit 11. The old global
  process-handle-count exit-11 assertion has been removed in favor of exact
  owned-resource assertions; exit 11 now denotes fixture initialization
  failure and was not observed.
- `python -B -m unittest discover -s mcp-server/tests -p
  test_broker_cpp_source_contract.py -v`: 5/5 passed.
- `python -B -m unittest discover -s mcp-server/tests -v`: 172/172 passed in
  14.550 seconds.
- `bridge-plugin/build.bat` from the VS x64 environment: compile, link, and
  package assembly passed. The package contains 17 expected files, all 17
  packaged source assets hash-identically to their repository sources.
- Static audit: zero `TerminateThread`, zero production `OpenProcess`, and five
  owned-handle-only production `TerminateProcess` calls. Final Git status was
  clean; only ignored generated build artifacts were refreshed.
- No live x64dbg run was available for the menu PID-reuse, normal/forced exit,
  runtime config-edit recovery, or foreign/fake/second-owner/race matrix.

## Conclusion

blocked
