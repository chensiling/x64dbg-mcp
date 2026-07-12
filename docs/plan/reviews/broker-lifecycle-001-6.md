# broker-lifecycle-001 Review 6

- Reviewed remediation: `c52d391`
- Prior review: `docs/plan/reviews/broker-lifecycle-001-5.md`
- Scope: instance-file metadata ownership, accepted info-worker cleanup race,
  final-miss emergency cleanup, sealed listener publication, deferred unload,
  exact-socket ownership, owned-only termination, build, and package assembly

## Findings

No blocking or non-blocking implementation findings.

## Closed Review 5 Finding

`write_instance_file()` now has one production call site:
`write_http_instance_metadata()` at
`bridge-plugin/src/transport/http_server.cpp:25-29`. The initial listener
publish invokes that callback while `listener_admission_finish_publish()` owns
the admission metadata lock. `send_instance_info()` no longer writes directly;
at HTTP server lines 252-267 it calls
`listener_admission_run_metadata()` before building or replying with instance
information.

That helper enters publisher accounting, acquires the same metadata lock, and
rechecks both `metadataSealed` and the listener state before executing the
writer (`bridge-plugin/src/common/listener_admission.cpp:87-102`). Cleanup first
sets the seal, then waits for every counted metadata action and clears the
metadata under that lock (`:104-136`). Thus an accepted `/info` or `/health`
worker that resumes after cleanup cannot call the writer, alter `g_instanceFile`
or `g_httpPort`, or recreate discovery metadata. A writer that began before
seal is drained and cleared before cleanup completion.

The only `g_instanceFile` mutation remains the writer implementation at
`bridge-plugin/src/transport/instance_file.cpp:31-63`; its deletion/reset is
at `:22-29`. No other native path writes the instance file or its path. The
new standalone interleaving holds an accepted metadata action through seal,
proves it is rejected without a write, then resets after the old lifecycle and
proves a normal new lifecycle can write (`bridge-plugin/tests/lifecycle_timing.cpp:920-1024`).

## Regression Checks

- Final gate-commit miss remains closed: hard cleanup runs owned-resource
  release even with `stopCommitted == false`, seals the listener, terminates
  only the emergency duplicate of the local `CreateProcessA` child, releases
  the Job, and defers only joins/drain under the module reference.
- EMPTY/HANDLE/SEALED listener ownership still rejects late publish, closes the
  local socket, and requires the prior HTTP thread and publishers to drain
  before reset. The new metadata action follows the same admission gate.
- No `INFINITE` wait precedes hard owned-resource release. The remaining
  infinite watchdog/HTTP/client waits are in the late module-reference drain.
  Deferred cleanup still has no `TerminateThread` path.
- Exact connected-socket validation still precedes every managed request byte.
  There is no production `OpenProcess`; all five `TerminateProcess` call sites
  target a locally created, retained, or emergency owned process handle.
- Runtime conflict remains single-notice and config-first on a later Start.

## Verification Evidence

- `python -B -m unittest discover -s mcp-server/tests -v`: 172/172 passed in
  9.414 seconds.
- `bridge-plugin/tests/run_contract_tests.bat`: passed, including exact-socket
  zero-byte handoff, final-miss emergency release (563 ms within 700 ms),
  sealed late publish, the new accepted-info metadata interleaving, and
  released/non-returning deferred unload.
- Fresh `lifecycle_timing.exe` stress: 10/10 passed.
- `bridge-plugin/build.bat` under the VS x64 environment: compile, link, and
  package assembly passed. The package contains 17 expected files and all
  17 hash-identically to source assets.
- `git diff --check 170a43f c52d391`: passed. Worktree is clean apart from
  this review file before commit.

## Remaining External Verification

The documented live x64dbg matrix remains pending: menu PID reuse,
normal/forced exit, runtime config-edit recovery, and foreign/fake/second-owner/
launch-race behavior.

## Conclusion

pass
