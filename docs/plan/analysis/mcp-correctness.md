# MCP Correctness Delivery Analysis

## Module Decomposition

| Task | Scope | Inputs | Outputs | Dependencies |
|---|---|---|---|---|
| `bridge-001` | C++ primitive truth and target context | JSON primitive requests, x64dbg SDK state/events | Strict primitive responses and structured instruction/context data | None |
| `agent-core-001` | Python input/error/mutation/MCP contract | MCP arguments and BridgeCall responses | Typed envelopes, verified mutations, stable movement, structured MCP results | None; integrates with bridge contract later |
| `agent-analysis-001` | Analysis and discovery quality | Updated core helpers and bridge facts | Observations/derivations/signals, complete coverage metadata | bridge-001, agent-core-001 |
| `integration-001` | Cross-layer verification and documentation | All implementations | Tests, package build, README alignment, acceptance evidence | all prior tasks |

## Integration Enumeration

1. `server.call_tool` calls `execute_agent_tool`, returns structured content, and maps domain failure to MCP `isError`.
2. `execute_agent_tool` validates arguments and supplies request/context metadata to every handler.
3. Agent mutation handlers call bridge primitives, perform readback with real bridge calls, and commit undo only after match.
4. Movement handlers call debug primitives and retain their own result when adding a state snapshot.
5. Analysis handlers consume structured disassembly fields from the C++ plugin, with text only as display.
6. Status and analysis results distinguish debuggee target identity from current instruction module.
7. Search and strings bind cursor/coverage to the effective query and real memory ranges.
8. Tool definitions, output schemas, annotations, server instructions, README, and runtime dependency describe the same behavior.
9. The build package copies every changed Python module and runs with the pinned MCP SDK.

## Delivery Order

```text
bridge-001 ---------\
                    +--> agent-analysis-001 --> integration-001
agent-core-001 -----/
```

`bridge-001` and `agent-core-001` touch disjoint paths and may run in parallel worktrees. Later tasks start only after their dependencies merge.

