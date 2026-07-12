# Managed Broker Lifecycle

## Purpose And Boundary

The default broker is a child process owned by one loaded x64dbg plugin. The
plugin may reuse that child across menu stop/start cycles, but it must never
adopt or terminate a listener that it did not create. Multi-session broker
sharing and an externally managed persistent broker are outside this delivery.

## Ownership Identity

The C++ plugin creates and retains all managed-process state:

- the `CreateProcess` process handle and diagnostic PID;
- a Windows Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`;
- owner PID and owner process creation time;
- random owner instance ID and shutdown token; and
- the lifecycle protocol version.

The child receives identity and token values through its launch environment.
The token must not appear in command-line arguments, health output, or logs.
Python creates a fresh broker instance ID and exposes an authenticated owner
probe. A broker is reusable only when the retained process handle is still
running and the complete authenticated identity matches.

Before sending any token-bearing owner request, C++ uses the read-only Windows
TCP owner table to confirm that the configured listener PID equals the PID from
its retained `CreateProcess` handle. A PID found through the TCP table is never
opened or terminated; all forced cleanup still targets only the retained owned
process handle. This gate also keeps fake and launch-race listeners from
receiving owner protocol bytes.

## State And Transitions

| Event | Plugin bridge | Managed broker | Required result |
|---|---|---|---|
| Plugin load | stopped | absent | No network service starts automatically |
| Menu start | starting | start or reuse owned | Enter running only after strict owner health succeeds |
| Menu stop | stopped | retained | Unregister the session and allow a later menu restart to reuse the broker |
| Menu restart | running | same process when healthy | Re-register without changing broker PID |
| Debuggee stop/detach | running | retained | Remove routing state; do not end the broker |
| Plugin unload or normal x64dbg exit | stopped | graceful shutdown, then forced fallback | Broker exits and its port stops accepting connections within 3 seconds |
| Forced x64dbg termination | unavailable | Job Object termination | Broker exits and its port stops accepting connections within 1 second |

The watchdog is normally stopped and joined before graceful broker shutdown.
The stop transition and every irreversible watchdog process action share one
linearization boundary: after stop commits, the watchdog cannot create,
resume, terminate, or replace a broker process. If joining would exceed the
hard deadline, the committed action gate permits the cleanup coordinator to
close the listener and kill-on-close Job first; watchdog and worker joins then
continue under the retained module reference. No infinite wait may precede
broker, Job, listener, or port release.

Stop request is published immediately, before waiting for action-gate commit.
Every launch transaction makes an emergency handle to its plugin-created child
available before resume, and checks the stop request before publish. If gate
commit misses the final reserve, hard cleanup still seals the listener slot and
terminates only that emergency owned handle by the original deadline; gate
commit and ordinary handle reaping continue later. The HTTP listener slot has
distinct empty and sealed states. Cleanup seals it atomically, late publish
fails and closes its local socket, and only a later Start after thread join may
reset the slot to empty.

Broker, Job, watchdog, and listening-port teardown remain bounded by the
normal-exit deadline. An HTTP worker that has already entered an x64dbg SDK
call cannot be terminated safely. The plugin therefore holds an explicit
module reference and defers physical DLL unload until that call returns; it
must never use `TerminateThread`. Deferred worker drain does not retain the
Python broker, Job Object, listening socket, or configured broker port. A load
attempt during drain fails explicitly without creating another lifecycle, and
a later load succeeds after the final worker releases the module reference.
x64dbg process termination is the final boundary for a debugger call that
never returns.

## Start And Port Conflict Contract

`broker_url` is authoritative and managed mode accepts only
`http://127.0.0.1:<port>` with an optional trailing slash. Startup classifies
the configured endpoint before creating a child:

| Result | Meaning | Action |
|---|---|---|
| `PORT_FREE` | The configured port can be bound exclusively | Create the child suspended, assign it to the Job Object, then resume it |
| `OWNED_BROKER_HEALTHY` | The retained child and authenticated identity match | Reuse it |
| `BROKER_PORT_IN_USE` | Any unknown TCP/HTTP listener occupies the port | Fail startup, leave the listener untouched, and notify once |
| `BROKER_IDENTITY_MISMATCH` | A broker responds but belongs to another owner/version | Treat as a port conflict; never reuse or terminate it |
| `BROKER_START_FAILED` | Configuration, process creation, job assignment, or readiness failed | Terminate/reap only the newly created owned child and report the exact cause |

There is no automatic fallback to another port because the plugin and MCP
client configurations must remain identical. A listener that returns HTTP 200
from `/api/health` is not proof of ownership. A race that claims the port after
the preflight probe is reclassified after child startup; the foreign listener
is never terminated.

The conflict notification must identify the configured host and port, state
that no process was terminated, and direct the user to update both:

1. `x64dbg\plugins\x64dbg-mcp\config.json`, key `broker_url`.
2. The Agent MCP endpoint, for Codex `%USERPROFILE%\.codex\config.toml`, key
   `[mcp_servers.x64dbg].url`.

Both values must use the same unused port. The user then restarts x64dbg and
the MCP client so each side reloads its configuration.

## Graceful And Forced Shutdown

Python runs an explicit `uvicorn.Server`. Its authenticated shutdown endpoint
accepts only the launch token, requests `Server.should_exit`, and rejects
missing or incorrect tokens without changing state. C++ waits a bounded period
for the retained process handle. It may call `TerminateProcess` only on that
owned handle after graceful shutdown times out, then waits and closes handles.

The broker is created suspended and must be assigned to the kill-on-close Job
Object before its first instruction runs. If job creation or assignment fails,
the plugin terminates only that suspended child and fails closed. Closing the
Job Object is the final normal-unload fallback and the operating-system
forced-exit boundary.

The three-second normal-exit limit applies to broker process and port release,
not to unsafe cancellation of an in-flight debugger SDK call. Logical plugin
teardown closes admission before broker shutdown; deferred physical DLL unload
is observable as `cleanup in progress` and owns one cleanup coordinator only.

## Verification

- Python tests cover identity output, authenticated and rejected shutdown, and
  bounded Uvicorn exit.
- Build verification compiles the VS2022 x64 plugin and assembles the package.
- Live tests cover menu stop/restart PID reuse, normal and forced x64dbg exit,
  a non-HTTP listener, a fake health endpoint, another owned broker, a startup
  race, and an unresponsive owned broker.
- Deferred-unload tests use the production lifecycle primitive and cover a
  released slow worker plus a deliberately non-returning worker. Both must
  release the broker, Job, and port on time; only the released worker permits
  final DLL unload and a later fresh load.
- Every foreign-listener test verifies that its PID remains alive and its
  bytes/state are unchanged.
