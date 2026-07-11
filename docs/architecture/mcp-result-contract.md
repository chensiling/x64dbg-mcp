# MCP Result Contract

## Input Contract

### Addresses

- Accepted form: `^0[xX][0-9A-Fa-f]+$`.
- Canonical form: uppercase digits with a lowercase prefix, for example `0x7FF642030338`.
- Values must fit the target pointer width. The current plugin is x64 and rejects values above `0xFFFFFFFFFFFFFFFF`.
- Bare numbers, signed values, whitespace, booleans, and overflow are `INVALID_ADDRESS`.
- Address equality compares parsed values, never source spelling.

### Quantities And Booleans

- Counts, sizes, offsets, and timeouts cross MCP schemas as strings.
- Missing optional values may use documented defaults.
- Present but invalid or out-of-range values return `INVALID_PARAM`; they are never defaulted or clamped silently.
- Boolean tool fields use JSON booleans. Internal composition may use exact `"true"` / `"false"` strings for backward compatibility.

### Expressions

- `evaluate` and register values use x64dbg expression syntax.
- Expression validity is checked before mutation.
- Invalid expressions return `INVALID_EXPRESSION` and do not change debugger state.
- Successful values are returned as canonical hex strings. Optional decimal display is derived by the MCP layer.

### Structured Memory Facts

- A top-level memory fact may exist without an operand when the SDK identifies memory metadata but does not provide `arg_memory`. This shape has no effective address, is unavailable, and may use width `0x0` for unknown size.
- When a primary memory operand exists, the top-level memory fact also exists and its effective address, size, width, and read evidence match exactly.
- Additional memory operands have unknown width and unavailable read evidence. They never provide a control-flow target; target resolution uses only the instruction's first control operand.
- Instruction immediate sizes use the SDK size set `1`, `2`, `4`, `8`, `16`, `32`, or `64`; other sizes are invalid producer facts.

### Source Binding

- Every bridge-produced address and size is canonical and is checked against the request that produced it.
- Each producer envelope and item uses its documented field allowlist. Unknown fields are an invalid producer response and cannot supply evidence or signals.
- Memory-read responses repeat the requested address and size exactly before their bytes can become an observation.
- Exact label, module, and symbol enrichment is accepted only when its canonical address/range matches the requested target. Malformed optional enrichment produces `partial=true` with its source error and never supplies a name or signal.
- Function bounds use x64dbg's inclusive end address; `start == end` is a valid one-byte function, while the producer `size` remains the `end - start` delta.
- Debug context validates active/state identity, canonical decimal counters, event/thread fields, and current-location consistency. Full register dumps contain the architecture's required register set, and the current thread resolves to an item in the returned thread list.

### Native Producer Semantics

- `DbgFunctionGet` returns an inclusive `start`/`end` range. A one-byte function has `start == end`; the bridge-compatible `size` field is the span `end - start`, not a byte count. Disassembly consumers convert the inclusive end to an overflow-safe exclusive bound.
- `THREADLIST.CurrentThread` is a zero-based index into `threads`; it is independent of each entry's `ThreadNumber`. The producer's empty-list `0x0` sentinel does not identify a current thread and must be reported as unverified or partial.

### Cross-Source Coherence

- Analysis start and completion contexts bind `thread_id`, `last_event`, and `current` in addition to target identity, generation, event sequence, and state. Drift is a typed context-change failure and cannot retain evidence.
- Current-location consumers bind a full register dump's `rip` to non-null `context.current.ip`. A non-empty thread list binds its selected entry's `thread_id` to non-null `context.thread_id`; it never compares the independent `ThreadNumber`.
- Known debug-event names and numeric codes must match the plugin producer mapping. Producer-authorized null image, thread, or current fields remain valid, but consumers that require those facts return a typed failure or explicit partial result.
- Function completion is derived from decoded byte coverage of the native inclusive range. Reaching the inclusive end is complete even when the instruction count equals the cap; a cap, zero-size decode stop, or uncovered suffix before that end is partial/truncated and cannot authorize complete whole-function counts.
- Symbol-derived and forward-window scopes never imply a verified whole-function boundary. They report `observed_count` with `whole_function_count_available=false`; count caps and decoder stops mark the window partial/truncated, decoder stops record `DECODE_UNAVAILABLE`, and summaries describe only the observed prefix or window.

## Output Envelope

Every tool retains the stable `ok`, `data`, and `error` fields and adds structured metadata:

```json
{
  "schema_version": "1",
  "ok": true,
  "context": {
    "plugin_id": "2520:21464",
    "target_pid": "1234",
    "target_image": "C:\\path\\sample.exe",
    "target_generation": "1",
    "state_before": "paused",
    "state_after": "paused",
    "event_seq": "42",
    "observed_at": "2026-07-11T14:00:00+08:00"
  },
  "request": {
    "requested": {},
    "effective": {}
  },
  "data": {
    "kind": "tool-specific",
    "summary": ""
  },
  "observations": [],
  "derivations": [],
  "signals": [],
  "limitations": {
    "warnings": [],
    "failed_sources": [],
    "partial": false,
    "truncated": false,
    "has_more": false,
    "cursor": null
  },
  "verification": null,
  "error": null
}
```

### Evidence Classes

| Class | Meaning | Confidence Owner |
|---|---|---|
| `observations` | Direct bridge facts | None required |
| `derivations` | Reproducible calculations with method and inputs | MCP method reliability |
| `signals` | Rule or heuristic matches with rule ID and limitations | MCP detection reliability only |
| Semantic hypothesis | Meaning, intent, relevance, or behavior | LLM final response |

### Errors And Empty Results

- Protocol/schema errors and domain errors set MCP `isError=true`.
- `ok=false` contains a typed error and preserves bridge details.
- A successful empty collection means every required source succeeded and coverage is complete.
- Partial results set `limitations.partial=true` and enumerate `failed_sources`.
- Pagination exposes `has_more` and a continuation `cursor` tied to the effective query.

### Ambiguous Decoding

- Byte-identical string candidates are deduplicated, but conflicting valid string decodings, including ASCII versus UTF-16LE and both UTF-16LE alignments, are preserved as separate observations.
- Conflicting records include a stable `overlap_group`, `alignment`, `ambiguous=true`, and a limitation. Heuristic ranking never deletes an otherwise valid observation.
- Ambiguous records use deterministic finalization order. One-shot results and concatenated pages must use the same order, and continuation cursors bind that ordering rule.
- Ambiguous text does not produce a semantic or API signal unless independent exact evidence resolves the interpretation.

## Mutation Contract

```text
validate -> snapshot -> mutate -> readback -> compare -> commit undo
```

`verification` contains the requested value, observed value, method, and `matched`. A mutation returns `ok=true` only when `matched=true`. Failed writes perform readback because a bridge write failure can still represent a partial cross-page write. Undo history is removed only after successful restoration.

## Movement Contract

Movement tools keep a stable `data.kind="movement"` envelope with `mode`, `from`, `to`, `target`, `state`, `stop_reason`, `changed_regs`, `watched_memory`, and a nested state snapshot. Hitting a breakpoint never replaces the movement result with an unrelated state shape.

## MCP Transport Contract

- Every public Agent Tool request is validated against its advertised input schema before debugger context collection, bridge I/O, or mutation, regardless of client or MCP SDK validation settings.
- Bridge bodies use strict UTF-8 JSON decoding with explicit, cross-version bounds for integer digits, nesting, and container size. Malformed text, duplicate object members, non-finite numbers, and resource-bound violations are `INVALID_RESPONSE`; their payload data is never consumed.
- A bridge response ID must exactly match its originating request ID before response data is normalized or consumed.
- Binding-failure diagnostics never echo the untrusted received ID or any other member from the unbound response.
- Broker-generated errors for a syntactically valid RPC request echo its string request ID and retain a stable typed error code.
- Tools declare `outputSchema` and return structured content.
- Text content remains as a compatibility rendering.
- Domain errors set `CallToolResult.isError`.
- Tool annotations describe read-only, destructive, idempotent, and open-world behavior.
- Server instructions require target confirmation, limitation checks, independent evidence for semantic claims, mutation authorization, and readback before reporting success.

## LLM Final Response

The LLM answers in this order when applicable:

1. Direct conclusion.
2. Target identity and paused location.
3. Confirmed observations with key addresses.
4. Semantic inference and confidence.
5. Coverage limits, failed sources, and alternatives.
6. Mutation before/after values and verification result.
