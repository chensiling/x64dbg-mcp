# x64dbg MCP Architecture

## Purpose And Boundary

The system turns x64dbg state and actions into MCP tools while keeping debugger mechanics deterministic and LLM interpretation explicit.

```text
MCP client / LLM
        |
        | intent-level tools and structured results
        v
Python Agent Tools
        |
        | typed primitive calls
        v
Python Bridge SDK / HTTP broker
        |
        | strict JSON protocol
        v
C++ x64dbg plugin
        |
        v
x64dbg debug engine
```

## Ownership

| Layer | Owns | Must Not Own |
|---|---|---|
| C++ plugin | Engine facts, strict primitive validation, target/event identity, structured instruction data | LLM-facing semantic conclusions |
| Python bridge | Transport, response normalization, session routing | Debugger policy or semantic interpretation |
| Python Agent Tools | Deterministic composition, input normalization, coverage, diffs, mutation verification | Claims about intent, malware behavior, or relevance |
| LLM | User-goal interpretation, evidence selection, hypotheses, confidence, final explanation | Address arithmetic, silent error recovery, or mutation success inference |

## State And Lifecycle

- A debugger target is identified by host plugin ID, debuggee PID, image path, and a target generation.
- A tool result records debugger state before and after collection.
- Read results are valid only for the recorded target generation.
- Mutation tools validate, snapshot, mutate, read back, and report verification before success.
- The C++ plugin exclusively owns a managed Python broker; menu stop retains it, while plugin/x64dbg teardown ends it.
- A foreign listener on the configured broker port is an explicit conflict and is never reused, terminated, or bypassed with an automatic port change.
- Multi-session selection and switching are outside the current remediation scope. Single-session target identity remains required.

The complete ownership, port-conflict, and shutdown contract is defined in
[Managed Broker Lifecycle](broker-lifecycle.md).

## Public Surface

Only Agent Tools are MCP-visible. Bridge primitives remain internal. Tool schemas use strings for addresses, counts, and sizes as documented in the result contract.

## Scope Constraints

- JSON addresses are canonical hex strings such as `0x7FF642030338`.
- Empty results never mask failed required data sources.
- Rule matches are signals, not semantic findings.
- Tool success never implies mutation success without readback verification.

