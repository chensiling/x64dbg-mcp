# bridge-001 Review 1

- Baseline: `46d4570`
- Reviewed commit: `936a32de172184c619506fde3823dc8ed7bb7e0e`
- Scope: committed changes under `bridge-plugin/include/` and `bridge-plugin/src/`

## Findings

### P2 - blocking: Required source failures still become successful empty results

**Design:** `docs/architecture/mcp-result-contract.md`, "Errors And Empty Results"; `docs/architecture/README.md`, "Scope Constraints".  
**Code:** `bridge-plugin/src/commands/modules.cpp:15`, `bridge-plugin/src/commands/modules.cpp:63`, `bridge-plugin/src/commands/symbols.cpp:15`.

`handle_get_modules` returns `modules: []` when `DbgMemMap` fails. `handle_get_symbols` discards the boolean result from `DbgSymbolEnum` and returns `symbols: []`. `handle_get_module_info` returns a successful empty object for an unknown name and treats any nonzero requested address as the reported module base even when module lookup fails. These payloads contain no signal from which the Python layer can distinguish a complete empty result from a failed required source. Return a typed bridge error for failed required lookups and resolve an address to the SDK-reported module base before reporting success.

### P2 - blocking: Wide memory operands can be reported as a verified zero value

**Design:** `docs/architecture/README.md`, "Ownership"; `docs/architecture/mcp-result-contract.md`, "Evidence Classes".  
**Code:** `bridge-plugin/src/commands/disasm.cpp:250`, `bridge-plugin/src/commands/disasm.cpp:284`.

The plugin emits `memory_value`/`memory.value` whenever the effective address passes `DbgMemIsValidReadPtr`. x64dbg's `DISASM_ARG.memvalue` is only a `duint`; upstream fills it for 1, 2, 4, 6, or 8-byte operands and leaves it zero for 16/32/64-byte SIMD operands. The upstream read result is also not represented by the SDK field. Thus a readable `xmmword`, `ymmword`, or `zmmword` operand is falsely published as `0x0`, and a failed scalar read is indistinguishable from a real zero. Read the declared width independently and expose success plus bytes, or omit the value with an explicit limitation.

### P2 - blocking: Prefix-bearing instructions have the wrong mnemonic

**Design:** `docs/plan/MCP_REMEDIATION.md`, F-09; `docs/architecture/README.md`, "Ownership".  
**Code:** `bridge-plugin/src/commands/disasm.cpp:41`, `bridge-plugin/src/commands/disasm.cpp:216`.

`extract_instruction_mnemonic` takes the first token of formatted instruction text. For instructions such as `lock xadd ...`, `rep movs...`, or `repne scas...`, the returned `mnemonic` is a prefix rather than the opcode. `mnemonic_source="instruction_text_token"` documents the mechanism but does not make the field correct. Supply a correctly normalized opcode mnemonic or expose this value under a non-mnemonic field and keep consumers from treating it as the opcode.

### P2 - blocking: Target identity can cross target generations during transitions

**Design:** `docs/architecture/README.md`, "State And Lifecycle"; `docs/plan/MCP_REMEDIATION.md`, F-10.  
**Code:** `bridge-plugin/src/commands/debug.cpp:175`.

`build_debug_context` reads state, PID, process handle/image, and thread outside `g_debugContextLock`, then acquires the lock and unconditionally writes those values into the current global context. If `CB_STOPDEBUG` and `CB_INITDEBUG` run between those phases, the old PID/image can overwrite the new target while the snapshot carries the new `target_generation`. The SRW lock prevents data races but not this lifecycle TOCTOU. Bind external queries to a captured generation and discard/retry on a generation or active-state change; request-time fallback must not overwrite newer callback-owned identity.

## Conclusion

**blocked**

Strict address parsing, expression validation order, command-name alignment, and compilation passed, but the four findings above violate the primitive fact and target identity contracts.

## Verification Performed

- `git diff --check 46d4570..936a32d`: passed.
- VS2022 x64 environment plus `bridge-plugin/build.bat`: compiled, linked, and assembled `build/mcp_bridge.dp64` and `build/x64dbg-mcp/` successfully.
- Compiled `address_parser.h` with `/DMCP_ADDRESS_PARSER_SELF_TEST`: all compile-time acceptance/rejection assertions passed.
- Source scan of every JSON address entry: all explicit address fields route through `require_addr_param`; the optional `disassemble.end` field does also.
- Source order check: `DbgEval(valueExpression, &expressionOk)` and its failure guard precede `DbgValSetScalar`.
- Protocol/dispatch/wrapper comparison: 38 protocol names, 38 dispatch entries, and 38 Python bridge calls matched with no missing or extra name.
- Upstream SDK check: x64dbg development commit `ac70d947124bf1802cf2b86eee483e5ef2d38c48` (official repository mirrored at <https://gitee.com/mirrors/x64dbg>) confirms `DISASM_ARG` population in `src/dbg/disasm_helper.cpp:114` and `BASIC_INSTRUCTION_INFO` semantics in `src/dbg/disasm_fast.cpp:11`. The vendored `pluginsdk/bridgemain.h:968` matches the relevant structures and size enums.
- No live debugger mutation was performed.

## User Deployment Verification Still Required

- Deploy the rebuilt plugin and verify every bare, signed, boolean, whitespace-padded, and overflow address returns `INVALID_ADDRESS`; equivalent accepted spellings normalize identically.
- Verify invalid `evaluate` and `set_register` return `INVALID_EXPRESSION` and register readback is unchanged.
- Exercise direct/indirect branches, RIP-relative memory, prefix-bearing instructions, and scalar/SIMD memory operands; compare structured fields with x64dbg's disassembly and raw memory.
- Exercise launch, attach, pause, step, breakpoint stop, stop, and immediate restart; verify PID/image/generation/event sequence never combine data from different targets.
