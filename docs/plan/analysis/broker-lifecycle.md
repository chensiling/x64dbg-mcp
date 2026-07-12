# Broker Lifecycle Delivery Analysis

## Module Decomposition

| Module | Inputs | Outputs | Dependencies |
|---|---|---|---|
| C++ broker ownership | `broker_url`, Windows process/job state, strict health response | Owned child handle/job/identity or a typed startup failure | Win32 process, Job Object, and Winsock APIs |
| C++ plugin lifecycle | Menu events, `plugstop`, debugger detach/stop | Deterministic bridge and broker transitions | Broker ownership and HTTP worker shutdown |
| Python broker lifecycle | Launch environment, owner probes, shutdown request | Identity-bearing health and bounded Uvicorn exit | Starlette, Uvicorn, MCP session manager |
| Integration and packaging | C++ and Python implementations | Deployable package and live acceptance evidence | All modules above |

These concerns form one delivery task because ownership identity is created by
C++, consumed by Python, and required by both startup reuse and shutdown.

## Integration Enumeration

1. `start_mcp_server` asks the broker layer to classify the configured endpoint
   before declaring the plugin bridge running.
2. The broker layer creates Python suspended, assigns the Job Object, injects
   owner identity, resumes it, and verifies the real authenticated endpoint.
3. Menu stop joins watchdog/HTTP activity but retains the owned broker state.
4. Menu restart proves the retained process and identity before reuse.
5. `plugstop` closes request admission and linearizes stop against watchdog
   process actions. It attempts joined graceful shutdown, but a deadline
   fallback closes the listener and kill-on-close Job before any unbounded
   thread drain.
6. Immediate stop request and emergency owned-child state let the hard phase
   release the broker and a sealed listener even when final gate commit misses.
7. Process termination closes the last Job Object handle and ends the child
   even when `plugstop` cannot execute.
8. A cleanup coordinator retains the DLL only for an in-flight x64dbg SDK call;
   physical unload is deferred without retaining the broker, Job, or port.
9. The build copies the changed Python server and tests the package entry point,
   not a mock broker implementation.

## Delivery Order

```text
architecture contract
        |
        v
C++ ownership/lifecycle + Python shutdown protocol
        |
        v
focused tests and package build
        |
        v
independent review -> live x64dbg acceptance
```
