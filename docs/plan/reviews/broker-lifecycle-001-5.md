# broker-lifecycle-001 Review 5

- Reviewed remediation: `a7d1e13`
- Prior review: `docs/plan/reviews/broker-lifecycle-001-4.md`
- Scope: final action-gate commit miss, emergency owned-child cleanup,
  listener admission/sealing, deferred unload, runtime-conflict recovery,
  exact-socket ownership, owned-only termination, build, and package assembly

## Findings

### P2 blocking - An already admitted info worker can recreate the instance file after listener cleanup

- Design: `docs/architecture/broker-lifecycle.md:54-62`
- Task: `docs/plan/tasks/broker-lifecycle-001.md:49-52`
- Code: `bridge-plugin/src/plugin.cpp:85-100`,
  `bridge-plugin/src/common/listener_admission.cpp:87-119`, and
  `bridge-plugin/src/transport/http_server.cpp:140-152`, `:246-261`, and
  `:315-318`
- Test: `bridge-plugin/tests/lifecycle_timing.cpp:799-916`

The new admission state machine correctly prevents a late *listener publish*
from writing listener metadata. It does not cover every production writer of
that metadata. `send_instance_info()` calls `write_instance_file()` directly
at HTTP server line 248; it neither enters `listener_admission` nor checks its
sealed state. The only production initial-publish callback is protected at
lines 140-145, so the new seal tests exercise that callback but not this
separate path.

One concrete order is:

1. An already accepted HTTP client finishes parsing `GET /info` or
   `GET /health` and is delayed immediately before `send_instance_info()`.
2. `plugstop()` seals the listener, clears `g_httpPort` and deletes the
   instance file through the hard cleanup callback. `interrupt_http_clients()`
   shuts down the client socket, but cannot cancel the already-running request
   code.
3. The client worker resumes and reaches line 248. It recreates the per-PID
   instance file and repopulates `g_instanceFile` after cleanup, without any
   admission check. The recreated file advertises port zero after the cleanup
   clear, but it is still a stale discoverable instance file.

The HTTP thread normally deletes the file when it eventually exits, but that
is a later worker/thread-drain step. The contract requires that seal prevent
the instance file from reappearing after cleanup, including while physical DLL
unload is deferred. Add a deterministic accepted-`/info` interleaving and
make every instance-file write seal-aware (or remove the redundant write from
the info response).

## Closed Review 4 Boundaries

- Final commit miss is closed. `deadline_cleanup_run()` now calls the
  owned-resource release callback whether or not the final timed gate commit
  succeeds. The production callback seals the listener, terminates only the
  emergency duplicate of the local `CreateProcessA` child, closes the owned
  Job, and clears metadata before signalling completion. `INFINITE` waits
  remain only in the subsequent module-reference drain.
- The emergency slot is published only from
  `publish_emergency_broker_process()` using a duplicate of that local child
  handle. Launch checks stop before assign/resume/publish; a sealed emergency
  slot makes the late transaction roll back. The final-miss harness holds the
  shared production transaction past its final commit deadline, then proves
  `stopCommitted == false`, process exit, port rebind, one hard owned-child
  termination, and zero later assign/resume/publish effects.
- Listener EMPTY/HANDLE/SEALED semantics and publisher accounting close the
  original late-publish race. Cleanup seals before metadata clear; a publisher
  admitted before seal fails on finish, closes its own local socket, cannot
  write admission metadata, and cannot reset until the publisher has drained
  and the prior HTTP thread is joined. The standalone harness covers that
  interleaving and a subsequent permitted new lifecycle.
- The Job and emergency paths use atomic take/seal ownership. The hard and
  late paths avoid duplicate process termination; all five production
  `TerminateProcess` calls target a locally created `PROCESS_INFORMATION`
  handle, retained `g_hBrokerProcess`, or the emergency duplicate. Production
  contains no `OpenProcess` or `TerminateThread`.
- Runtime conflict remains single-notice and config-first on the next Start.
  Exact connected-socket validation still occurs before the first request byte
  and the foreign-listener handoff test still observes zero request bytes.

## Verification Evidence

- `python -B -m unittest discover -s mcp-server/tests -v`: 172/172 passed in
  14.753 seconds.
- `bridge-plugin/tests/run_contract_tests.bat`: passed. Its new final-miss
  case released the emergency broker/listener in 563 ms within a 700 ms budget;
  the late-publish sealed-listener case passed.
- Fresh `lifecycle_timing.exe` stress: 10/10 passed, including the final-miss
  and late-publish cases.
- `bridge-plugin/build.bat` under the VS x64 environment: compile, link, and
  package assembly passed. The package contains 17 expected files and all
  17 hash-identically to their repository source assets.
- Static audit: no production `OpenProcess` or `TerminateThread`; five
  owned-handle `TerminateProcess` call sites. `git diff --check 324db37
  a7d1e13` passed.
- Live x64dbg menu PID reuse, normal/forced exit, runtime config-edit recovery,
  and foreign/fake/second-owner/race acceptance remain pending.

## Conclusion

blocked
