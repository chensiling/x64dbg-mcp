# broker-lifecycle-001 Review 1

- Reviewed commit: `f933a034557f21cfc19216795b914d1e288e5e96`
- Scope: managed broker ownership, port identity, shutdown, unload, Python
  lifecycle, tests, and package assembly

## Findings

### P1 blocking - The TCP owner gate is not bound to the connection that carries the owner token

- Design: `docs/architecture/broker-lifecycle.md:26-31`,
  `docs/architecture/broker-lifecycle.md:81-85`, and
  `docs/architecture/broker-lifecycle.md:101-102`
- Code: `bridge-plugin/src/transport/broker.cpp:231-351`,
  `bridge-plugin/src/transport/broker.cpp:620-660`, and
  `bridge-plugin/src/transport/broker.cpp:891-900`

`probe_owned_broker()` snapshots the listener PID at line 624, returns from
that check, and only then calls `broker_request_internal()` at line 630. That
request creates a new connection at line 271 and sends the token-bearing header
at lines 299-313. The checked owned listener can close after the table snapshot
and a foreign listener can bind the same endpoint before `connect()`. The new
connection then sends the 64-byte owner token to the foreign listener without
PID reuse and without any further ownership check.

The shutdown path has an additional gap: after an authenticated GET probe, line
899 opens a separate POST connection without a fresh listener gate. Ordinary
session traffic has the same port-handoff window between watchdog health at
`bridge-plugin/src/transport/broker.cpp:994` and registration at line 999, and
menu stop sends unregister traffic at `bridge-plugin/src/plugin.cpp:141-154`.
Consequently a handoff can change a foreign listener's observed bytes/state,
contrary to the foreign-listener verification contract.

Required fix: validate the server-side owner PID for the exact connected TCP
four-tuple after `connect()` and before sending any request bytes. Every
token-bearing GET/POST must use that checked connection; every managed session
request must also fail closed if the endpoint has changed owner. Add a
deterministic handoff test that swaps listeners between the old gate and
connect, asserts that the foreign listener receives zero bytes, and confirms
that its process remains alive and unchanged.

### P1 blocking - Watchdog join failure still enters an unbounded broker shutdown

- Design: `docs/architecture/broker-lifecycle.md:42-47` and
  `docs/plan/analysis/broker-lifecycle.md:23-24`
- Code: `bridge-plugin/src/plugin.cpp:107-185`,
  `bridge-plugin/src/plugin.cpp:211-217`,
  `bridge-plugin/src/transport/broker.cpp:826-889`, and
  `bridge-plugin/src/transport/broker.cpp:928-934`

Unload gives `stop_mcp_server(false)` 1.5 seconds to join the watchdog. If that
wait times out, `stop_mcp_server()` reports non-quiescence, but `plugstop()`
still calls `shutdown_owned_broker()` before checking the result. A watchdog
that passed the stop gate at broker line 828 can still hold `g_brokerLock`
across probes, child cleanup, and a restart attempt. `shutdown_owned_broker()`
computes its deadline before acquiring that SRW lock, then waits for the lock
without a timeout. The 2.75-second teardown deadline therefore does not bound
the lock wait, and broker shutdown begins before the watchdog has been joined.

This violates both the mandatory join-before-shutdown order and the three
second normal-unload bound. Required fix: do not shut down or clear broker/job
state until the watchdog is proven joined; make every restart stage observe the
stop request before process creation; and make the complete join/lock/shutdown
sequence fit one enforceable deadline. A forced watchdog-stall test must prove
the broker is not restarted or shut down by a concurrent worker and that the
overall unload bound is honored.

### P2 blocking - `plugstop(false)` cannot provide the cleanup retry assumed by the implementation

- Design: `docs/architecture/broker-lifecycle.md:45-47` and
  `docs/plan/tasks/broker-lifecycle-001.md:53-55`
- Code: `bridge-plugin/src/transport/http_server.cpp:188-295`,
  `bridge-plugin/src/transport/http_server.cpp:430-445`, and
  `bridge-plugin/src/plugin.cpp:161-185`, `bridge-plugin/src/plugin.cpp:211-229`
- Host behavior: x64dbg `src/dbg/plugin_loader.cpp:519-565`
  (<https://github.com/x64dbg/x64dbg/blob/development/src/dbg/plugin_loader.cpp#L519-L565>)

An HTTP worker has no total execution deadline once it reaches
`process_request()` at HTTP server line 258. The HTTP thread waits only one
second for workers, returns even when they remain active, and causes
`plugstop()` to return false after the broker/job has already been shut down.
The implementation treats that false result as if unload were blocked for a
later retry.

x64dbg's loader only uses the false result to skip `FreeLibrary`; it still
unregisters commands and callbacks, clears menus, removes the plugin from its
list for a dynamic unload, logs it as unloaded, and returns success. The DLL is
then resident but unreachable. When the worker eventually exits, no registered
path remains to reap its context/thread handle or close the lifecycle events,
and reload can accumulate module references and stale state.

Required fix: do not depend on `plugstop(false)` for retry. Make worker
completion bounded and joined before `plugstop()` returns, or give every worker
an explicit module lifetime reference plus a last-worker cleanup path that can
finish safely after logical plugin removal. Verify a deliberately blocked RPC
through dynamic unload and reload, including worker/context handles, lifecycle
events, DLL references, and broker port release.

### P2 non-blocking - Runtime port conflict silently disables the watchdog while retaining running state

- Design: `docs/architecture/broker-lifecycle.md:35-47`
- Code: `bridge-plugin/src/transport/broker.cpp:987-1023` and
  `bridge-plugin/src/plugin.cpp:41-105`

On a runtime `BROKER_START_PORT_IN_USE` or identity mismatch, the watchdog
breaks at broker lines 1012-1013 without clearing `g_running` or
`g_mcpRunning`. The local HTTP bridge remains active, menu Start reports
"already running", and automatic recovery is permanently disabled until a
manual stop/start. Initial startup failures do clear state correctly; this is
a post-start transition gap that the design does not currently specify.

## Confirmed Invariants

- All four `TerminateProcess` call sites target either the local
  `PROCESS_INFORMATION.hProcess` returned by `CreateProcessA`, or
  `g_hBrokerProcess`, whose only assignment is from that returned handle.
- No `OpenProcess` call exists in the reviewed implementation. A PID from the
  TCP table is never opened, adopted, or passed to `TerminateProcess`.
- With a stable endpoint, an unknown listener, fake health server, or second
  owner is neither reused nor terminated. Preflight conflict handling names
  the configured URL, both configuration locations, and states that the
  occupying process was not terminated.
- Suspended creation, assign-before-resume, kill-on-close Job configuration,
  strict Python identity, missing/wrong-token rejection, explicit Uvicorn
  shutdown, and menu-stop broker retention are otherwise implemented as
  designed.

## Verification Evidence

- `python -B -m unittest discover -s mcp-server/tests -v`: 167 tests passed in
  14.179 seconds, including all five focused broker lifecycle tests and the
  real Uvicorn shutdown test.
- `git diff --check f933a03^ f933a03`: passed.
- The assembled `build/x64dbg-mcp` contains exactly the expected 17 files; all
  packaged Python/config/web files hash-identically to their source files.
- The existing `build/mcp_bridge.dp64` is newer than every changed C++ source
  and build file. A rebuild was not run because this review task permits only
  the review file to be modified.
- Remaining live gaps are listener handoff with zero-byte assertions,
  watchdog-stalled unload, slow-RPC dynamic unload/reload, and forced x64dbg
  termination timing.

## Conclusion

blocked
