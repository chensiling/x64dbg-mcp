---
id: broker-lifecycle-001
scope: managed-broker-lifecycle
status: review
depends-on: []
---

# Objective

Make the plugin-owned Python broker survive menu stop/restart, exit reliably on
plugin/x64dbg teardown, and fail closed without touching any foreign process
when the configured broker port is occupied.

# Context

- `docs/INDEX.md`
- `docs/architecture/README.md`
- `docs/architecture/broker-lifecycle.md`
- `docs/plan/analysis/broker-lifecycle.md`
- `docs/plan/MCP_REMEDIATION.md`

# Path

- `bridge-plugin/include/bridge_plugin.h`
- `bridge-plugin/src/plugin.cpp`
- `bridge-plugin/src/transport/broker.cpp`
- `bridge-plugin/src/transport/http_server.cpp`
- `bridge-plugin/build.bat`
- `mcp-server/server.py`
- `mcp-server/tests/`
- `docs/INDEX.md`
- `docs/architecture/`
- `docs/plan/`

# Verification

- Add Python lifecycle tests for strict owner identity, missing/wrong token
  rejection, authenticated shutdown, and bounded server exit.
- Prove source and package Python files byte-compile and all discovery tests pass.
- Build the plugin from a VS2022 x64 environment and audit the assembled package.
- Review startup failure paths to prove they never open or terminate a process
  discovered from a port/PID lookup.
- Prove the stop transition and watchdog process actions are linearized, so no
  create/resume/terminate/replace action starts after stop commits.
- Prove deferred DLL unload uses the production lifecycle primitive, never
  `TerminateThread`, and never delays broker/Job/port release.
- Prove no infinite operation, action, watchdog, HTTP, or worker wait occurs
  before the deadline fallback closes the listener and Job Object.
- Force final action-gate commit to miss and prove emergency owned-child and
  sealed-listener cleanup still releases the port by the original deadline.
- Interleave listener admission with cleanup and prove a late publish fails,
  closes its local socket, and cannot recreate the instance file or port state.
- Live-test menu stop/restart, normal exit, forced exit, port conflict, fake
  health, second owner, launch race, and graceful-shutdown timeout.
- Require the conflict message to name both `config.json` and the Agent/Codex
  MCP URL and to state that the occupying process was not terminated.

# Implementation

- C++ now owns a suspended Python child through its retained process handle and
  a kill-on-close Job Object. Owner identity and the shutdown token are passed
  only through a dedicated child environment block.
- Menu stop joins plugin workers and retains the broker. Plugin teardown uses
  authenticated graceful shutdown, a fixed deadline, and an owned-handle-only
  forced fallback.
- Broker startup accepts only a strict authenticated owner response. Any
  occupied or identity-mismatched endpoint fails closed with instructions to
  update both plugin and Agent/Codex configuration.
- Python exposes authenticated owner probe/shutdown routes through an explicit
  `uvicorn.Server`; public health and logs contain no owner token or identity.

# Automated Verification

- 5 focused broker lifecycle tests and all 167 discovery tests pass.
- All source Python files byte-compile; 25 tools and 50 schemas validate; `pip
  check` reports no broken requirements.
- VS2022 x64 compile, link, and 17-file package assembly pass. Source and
  packaged `server.py` hashes match.
- Package-only managed-broker smoke verifies identity, non-disclosing public
  health, authenticated shutdown, process exit, and port release in 0.261s.
- Static ownership audit confirms the read-only listener-PID gate never calls
  `OpenProcess`; every forced termination targets a retained or newly created
  owned process handle, never a PID discovered from the configured port.

# Live Verification Pending

Deploy the package once after independent review, then run the menu PID reuse,
normal/forced x64dbg exit, foreign/fake listener, second owner, launch race,
and graceful-timeout matrix listed above.
