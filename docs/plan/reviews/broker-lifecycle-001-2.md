# broker-lifecycle-001 Review 2

- Reviewed implementation: `f933a034557f21cfc19216795b914d1e288e5e96`
- Reviewed remediation: `09d2634468931f30dde81cf95e3d05ce989d25a0`
- Prior review: `docs/plan/reviews/broker-lifecycle-001-1.md`
- Scope: the three prior blocking findings, the runtime-conflict finding,
  production integration of the new lifecycle helpers, and owned-process-only
  termination

## Findings

### P1 blocking - The watchdog stop checks are still TOCTOU gates around irreversible broker actions

- Design: `docs/architecture/broker-lifecycle.md:42-47`
- Prior finding: `docs/plan/reviews/broker-lifecycle-001-1.md:38-61`
- Code: `bridge-plugin/src/plugin.cpp:434-448` and
  `bridge-plugin/src/transport/broker.cpp:685-821`, `:834-867`, `:1024-1063`

The cleanup coordinator now has the correct internal order: it waits for the
active menu operation, joins the watchdog, and only then calls broker shutdown
under the same `g_unloadDeadline` (`plugin.cpp:59-92`). If the deadline is
missed, the coordinator signals the handoff, remains the sole cleanup owner,
waits for the watchdog, and performs one late forced cleanup. That closes the
old coordinator-versus-watchdog lock race and the unbounded `plugstop()` wait.

It does not close the watchdog-versus-stop race. One concrete execution is:

1. The watchdog enters auto-restart, creates a suspended child, assigns it to
   the Job, and observes no stop at `broker.cpp:773`.
2. `plugstop()` sets `g_pluginUnloading`, clears both running flags, and signals
   `g_hStopEvent` at `plugin.cpp:436-443`.
3. The watchdog nevertheless calls `ResumeThread` at `broker.cpp:782`. On the
   stop path it later calls `close_owned_process(true)` at line 821, which
   reaches `TerminateProcess` at lines 635-638.

There is a second, wider window when stop is signaled while the watchdog is in
the retained-process probe at `broker.cpp:852`: the code does not recheck stop
before `close_owned_process(true)` at line 855. Thus a watchdog that has not
been joined can still terminate or resume a broker after the unload stop
signal. The broker lock serializes state access but does not make the stop
transition and those irreversible operations atomic. The menu operation gate
does not cover the watchdog.

The new tests do not exercise this production interleaving.
`lifecycle_timing.cpp:66-96` uses a synthetic stalled thread, lock, and counter;
it never calls `watchdog_thread`, `ensure_owned_broker`, or `plugstop`.
`test_broker_cpp_source_contract.py:103-112` only proves that textual stop
checks surround Create/Assign/Resume, so it cannot detect a stop occurring
between a check and its side effect.

Required fix: give watchdog recovery and `plugstop` one linearization boundary
that prevents resume/restart/reap after the stop transition, while retaining
the join-before-coordinator-shutdown order. Add a deterministic production-path
interleaving test, including the retained-process probe path and the
check-before-`ResumeThread` window.

### P2 blocking - The module guard converts a stuck worker UAF into permanent DLL residency

- Design: `docs/architecture/broker-lifecycle.md:45-47`
- Prior finding: `docs/plan/reviews/broker-lifecycle-001-1.md:62-86`
- Code: `bridge-plugin/src/plugin.cpp:54-128`, `:132-185`, `:421-448` and
  `bridge-plugin/src/transport/http_server.cpp:45-131`, `:261-312`
- Tests: `bridge-plugin/tests/deferred_unload_fixture.cpp:3-50` and
  `bridge-plugin/tests/deferred_unload_host.cpp:14-61`

The coordinator's retained module reference is integrated into production and
does protect its code and globals after x64dbg accepts `plugstop(true)` and
drops the loader reference. For an eventually completing worker, the sequence
is coherent: immediate reload sees `g_pluginUnloading` and is rejected, the
coordinator reaps worker contexts and thread handles, closes lifecycle events,
then uses `FreeLibraryAndExitThread` for the final module release.

There is still no finite completion path for a worker that does not return from
`process_request()` at `http_server.cpp:275`. Socket shutdown and
`CancelSynchronousIo` at lines 99-107 cannot cancel arbitrary computation,
debugger API calls, or lock waits. The coordinator calls
`wait_for_http_clients(INFINITE)` at `plugin.cpp:115` and cannot close the
lifecycle events or release its module reference until that wait returns at
lines 123-128. A permanently blocked RPC therefore leaves the DLL, worker
thread/context handle, client state, and lifecycle events resident forever;
all immediate and later reloads continue to fail at `plugin.cpp:423-424`.

The deferred-unload harness does not validate that production path. It loads a
small fixture with a manually released wait event; it does not load
`mcp_bridge.dp64`, execute the real coordinator/HTTP worker, exercise x64dbg's
remove-then-`FreeLibrary` sequence, or verify broker/job/port cleanup. It proves
the helper's eventual-release pattern only.

The harness's handle assertion is also runner-sensitive. A fresh official
`run_contract_tests.bat` build/run passed all three harnesses, but direct
standalone invocations of that unload host repeatedly returned exit code 11,
including immediately after the rebuild. Exit 11 is the baseline/final handle
count mismatch at `deferred_unload_host.cpp:57-61`. This is not enough to prove
a production handle leak, but it invalidates the claimed deterministic
no-handle-leak evidence.

Required fix: define and implement a production-safe finite completion
boundary for an HTTP request (normally cooperative cancellation or bounded
debugger operations; arbitrary thread termination is not a safe substitute),
then test the real plugin coordinator through slow and non-returning RPC,
`plugstop(true)`/`FreeLibrary`, immediate reload rejection, final cleanup,
fresh reload, event/context/thread/module handles, broker Job, and port release.

### P2 non-blocking - Runtime conflict recovery is safe but does not meet the single-notification/next-Start edge cases

- Code: `bridge-plugin/src/transport/broker.cpp:646-683`, `:834-888`,
  `:1024-1063` and `bridge-plugin/src/plugin.cpp:195-220`, `:312-390`

The original stale-running-state problem is fixed. A runtime conflict clears
`g_mcpRunning`, `g_running`, and `g_sessionRegistered`, signals the stop event,
interrupts local clients, and makes the watchdog exit. A normal subsequent
Start joins and closes the old watchdog/HTTP threads before reloading config.
The local listener is not left concurrently active, and Start no longer reports
"already running" indefinitely.

Two requested edges remain unproved or incomplete:

- One conflict first runs `notify_broker_conflict(false)`, gated by
  `g_conflictLogged`, and then emits the transition message under the separate
  `g_runtimeConflictLogged` gate. That is two user-visible log notifications
  for one transition, although neither repeats in a watchdog loop.
- If an old RPC worker is still inside `process_request`, the first Start
  returns at `plugin.cpp:204-210` before `load_broker_config()` at line 218.
  After that worker drains, another Start can reap and reload; the immediate
  next Start cannot.

These behaviors do not create a second bridge or endanger a foreign process,
so they are non-blocking relative to the ownership fixes, but the requested
runtime-conflict acceptance scenario still needs a production test with a
config edit and an exact notification count.

## Closed Items

### Exact connected-socket owner gate

The prior owner-token handoff blocker is closed. `broker_request_internal()`
connects first and sends its entire HTTP header only through
`send_owned_socket_prefix` (`broker.cpp:276-319`). That helper validates the
retained process handle, exact PID, and live state before and after resolving
the server PID for the connected socket. `get_connected_server_pid()` matches
the reverse server-side IPv4 four-tuple from `getsockname`/`getpeername`
against `TCP_TABLE_OWNER_PID_ALL` (`socket_owner.cpp:10-51`) before the first
`send` at `owned_socket_io.cpp:52`.

Every production managed path reaches that gate while holding `g_brokerLock`:
strict owner health/readiness, authenticated owner GET, the separate shutdown
POST connection, register, and both unregister call sites. C++ does not use
public `/api/health`; its health decision is the authenticated `/api/owner`
probe. The deterministic handoff harness resolves the foreign child PID,
proves the child is still alive, reports `bytesSent == 0`, and requires the
foreign `recv` to observe EOF with zero request bytes.

### Owned-only termination

All seven `TerminateProcess` calls still target either the local
`PROCESS_INFORMATION.hProcess` returned by `CreateProcessA` or
`g_hBrokerProcess`, whose only non-null assignment is that retained child
handle at `broker.cpp:793`. There is no `OpenProcess` call. A PID obtained from
the TCP table is used only for equality checking and is never opened, adopted,
assigned to the Job, or terminated. Closing the Job therefore remains confined
to plugin-created children.

## Verification Evidence

- `python -B -m unittest discover -s mcp-server/tests -v`: 172 tests passed in
  14.737 seconds.
- `bridge-plugin/tests/run_contract_tests.bat` under the installed x64 Native
  Tools environment: all three harnesses passed in the batch run; the
  standalone deferred-unload inconsistency above remains unresolved.
- `bridge-plugin/build.bat` under the installed x64 Native Tools environment:
  compile, link, and package assembly passed with all four new production
  source modules included.
- `git diff --check f933a03^ f933a03` and
  `git diff --check f9080fd 09d2634`: passed.
- Static termination audit: zero `OpenProcess` calls and seven owned-handle
  `TerminateProcess` calls.
- No live x64dbg test was available for watchdog interleaving, slow/non-returning
  RPC unload/reload, runtime conflict config reload, or normal/forced exit.

## Conclusion

blocked
