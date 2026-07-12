# broker-lifecycle-001 Review 4

- Reviewed remediation: `05c092274b1708a2d8fab9bfd2591e5cd3a0be0c`
- Prior review: `docs/plan/reviews/broker-lifecycle-001-3.md`
- Scope: hard cleanup deadline and ownership races, production broker action
  transactions, deferred unload, runtime-conflict recovery, exact-socket
  ownership, owned-only termination, build, and package assembly

## Findings

### P1 blocking - A stop-gate commit miss still moves owned-resource release behind an unbounded wait

- Design: `docs/architecture/broker-lifecycle.md:45-55` and `:109-112`
- Task: `docs/plan/tasks/broker-lifecycle-001.md:43-48`
- Code: `bridge-plugin/src/plugin.cpp:101-145` and `:476-490`,
  `bridge-plugin/src/common/deadline_cleanup.cpp:19-38`,
  `bridge-plugin/src/common/broker_action_gate.cpp:65-85`, and
  `bridge-plugin/src/transport/broker.cpp:795-916`
- Test: `bridge-plugin/tests/lifecycle_timing.cpp:429-489`

`plugstop()` now requests stop and signals the coordinator immediately, and
the nominal hard phase contains no `INFINITE` wait. The deadline helper does
not, however, guarantee that the hard phase releases the listener and Job.
For the production 2750 ms deadline it first tries to commit through about
2000 ms, then retries through about 2650 ms. If an action still owns the gate
at that second deadline, `deadline_cleanup_run()` returns at lines 29-30
before `releaseOwnedResources()` at line 32.

The coordinator then enters `drain_plugin_workers()` with
`ownedResourcesReleased == false`. It calls the unbounded
`commit_broker_action_stop()` at plugin line 123 and only afterwards closes the
listener and Job at line 124. Meanwhile `plugstop()` times out its own wait and
returns at the original deadline. An action that does not return therefore
retains the broker Job and both ports indefinitely, and an action that returns
late releases them after the required deadline. This is the same forbidden
ordering as Review 3, now confined to the commit-reserve miss branch.

The production transaction does not establish a maximum duration for every
step; for example, `CreateProcessA` executes synchronously inside the gate at
broker lines 795-811. The deterministic coordinator test does not cover the
failure branch. Its 900 ms plan has a 400 ms soft deadline and a 750 ms commit
deadline, but deliberately releases the blocked production-wrapper callback
at 500 ms. It proves recovery after the first attempt misses, not resource
release when the final commit reserve is missed.

Required fix: make stop commit an enforced precondition that cannot outlive
the owned-resource budget, or change ownership so the coordinator can safely
release the listener and Job after a bounded commit failure. Add a
deterministic case that holds a shared production transaction beyond the final
commit deadline and still proves broker, Job, listener, and port release by
the original deadline without a post-stop process side effect.

### P1 blocking - The HTTP listener can be published after hard cleanup has declared it released

- Design: `docs/architecture/broker-lifecycle.md:49-61` and `:109-112`
- Task: `docs/plan/tasks/broker-lifecycle-001.md:45-48`
- Code: `bridge-plugin/src/plugin.cpp:85-99` and `:476-490`,
  `bridge-plugin/src/transport/http_server.cpp:134-139` and `:379-466`, and
  `bridge-plugin/src/common/owned_listener.cpp:8-40`
- Tests: `bridge-plugin/tests/lifecycle_timing.cpp:276-489` and
  `mcp-server/tests/test_broker_cpp_source_contract.py:172-234`

The atomic listener slot prevents two threads from closing an already
published socket, but it has no sealed/cleanup-complete state. `http_thread()`
binds and listens before checking `g_running` at line 414, and publishes the
socket only later at line 423. The following interleaving remains possible:

1. The HTTP thread observes `g_running != 0` at line 414 and is delayed before
   `owned_listener_publish()`.
2. `plugstop()` clears `g_running` and wakes the coordinator. Hard cleanup sees
   the slot as `INVALID_SOCKET`; `owned_listener_close()` therefore reports
   success without closing the thread-local listening socket, and cleanup can
   signal completion.
3. The HTTP thread resumes. Because cleanup left the slot in the same
   `INVALID_SOCKET` state that means "available for publish", its CAS succeeds.
   It then rewrites `g_httpPort`, recreates the instance file, and exposes the
   listener after owned-resource completion was reported.

The thread normally notices `g_running == 0` on the next loop test and closes
the socket, but it may be delayed again; release is then part of the late HTTP
join rather than the deadline-owned phase. The existing coordinator harness
creates its listener fully before cleanup and never interleaves cleanup with
publication, while the source test only checks that publish/close helpers are
present.

Required fix: make cleanup permanently seal the listener owner for this
lifecycle (or otherwise atomically couple publication with unload admission),
so a post-cleanup publish fails and the thread closes its local socket. Add a
deterministic bind/listen-before-publish interleaving that proves no listener,
port value, or instance file can reappear after the hard completion signal.

## Closed And Regression-Checked Items

- The Review 3 production-wrapper blocker is closed. `broker.cpp` routes the
  real Create/Assign/Resume/Publish transaction, retained
  probe/terminate/close/replace transaction, post-commit shutdown, and stop
  controls through `broker_action_transactions.cpp`. The lifecycle harness
  links that same implementation and deterministically covers launch,
  rollback/rejection, retained-probe interleaving, post-commit shutdown, and
  rejection of normal actions after commit.
- Once a listener or Job is published and stop is committed, atomic take/CAS
  gives one close owner. No double close, foreign-handle close, or watchdog
  create/resume/terminate/replace action after the committed production gate
  was found. The listener pre-publication gap above is the exception.
- Deferred worker and module joins remain after the nominal owned-resource
  signal, and no native source uses `TerminateThread`. Released and
  non-returning deferred-unload scenarios passed.
- Runtime conflict uses one notification gate, clears running/session state,
  and the next Start loads config before stale cleanup. Exact connected-socket
  validation still precedes the first request byte.
- Production contains no `OpenProcess`. All four `TerminateProcess` sites use
  either the local `PROCESS_INFORMATION.hProcess` returned by
  `CreateProcessA` or the retained `g_hBrokerProcess`; no listener-table PID is
  opened or terminated.

## Verification Evidence

- `python -B -m unittest discover -s mcp-server/tests -v`: 172/172 passed in
  9.417 seconds.
- `bridge-plugin/tests/run_contract_tests.bat`: passed, including exact-socket,
  production transaction/deadline, and released/non-returning deferred-unload
  harnesses.
- Fresh standalone runs: lifecycle/deadline 10/10 passed with owned-resource
  release at 500-516 ms inside its 900 ms budget; exact-socket handoff 10/10
  passed with zero foreign request bytes.
- `bridge-plugin/build.bat` under the VS x64 environment: compile, link, and
  package assembly passed. The package contains 17 expected files and all
  17 hash-identically to their source assets.
- `git diff --check e9eed71 05c0922`: passed. No tracked build output or
  implementation file was changed by this review.
- Live x64dbg menu PID-reuse, normal/forced exit, runtime config-edit recovery,
  and foreign/fake/second-owner/race acceptance remain pending as documented.

## Conclusion

blocked
