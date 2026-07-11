# bridge-001 Review 2

- Previous review: `bd2039e9b6d933a31880fda090a9253e45d71f11`
- Reviewed fix: `96ad4ddb061bcbe6a74d635f010fc8d70ec049cf`
- Scope: committed Round 1 fixes under `bridge-plugin/include/` and `bridge-plugin/src/`

## Findings

### P2 - blocking: Zero-displacement memory operands discard a known width

**Design:** `docs/plan/MCP_REMEDIATION.md`, F-09; `docs/architecture/README.md`, "Ownership"; `docs/architecture/mcp-result-contract.md`, "Evidence Classes".

**Code:** `bridge-plugin/src/commands/disasm.cpp:306`, `bridge-plugin/src/commands/disasm.cpp:330`.

The false `DISASM_ARG.memvalue == 0` publication is removed, and reads now expose `available`, `bytes`, and `scalar_available`. However, the first operand's `memoryWidth` is copied from `basicinfo.memory.size` only when `TYPE_MEMORY` is set. x64dbg upstream assigns `memory.size` for every memory operand but sets `TYPE_MEMORY` only for RIP-relative operands or operands with a nonzero displacement. Common forms such as `mov rax, [rbx]` and `[rax+rcx*4]` therefore produce contradictory facts: top-level `memory.size` is nonzero while `read.width` is `0x0`, `available=false`, and the limitation incorrectly says the declared width is unavailable. The handler also skips a valid full-width `DbgMemRead`.

Use the first `arg_memory` operand's populated `basicinfo.memory.size` independently of the `TYPE_MEMORY` flag. Preserve the current rules that bytes are emitted only after a successful full-width read and a scalar only after success when the width fits `duint`. Add an integration-level source or mock check for a base/index memory operand with zero displacement.

## Round 1 Finding Status

| Round 1 finding | Round 2 result |
|---|---|
| Required source failures became successful empty results | Closed: memory-map, module lookup/metadata, and symbol enumeration failures now return typed errors. |
| Wide/failed memory operands could publish an unverified zero | Closed for false publication: values now come from independent `DbgMemRead`; the width-routing regression above remains blocking. |
| Prefix-bearing instructions returned the prefix as mnemonic | Closed: prefixes and normalized opcode mnemonic are separated; header cases cover `lock`, `rep`, `repne`, and `rex.*`. |
| Target identity could cross generations | Closed at source/harness level: generation, identity revision, event sequence, and active state guard the sample; unstable collection returns `CONTEXT_CHANGED`. |

## Conclusion

**blocked**

One structured-disassembly contract defect remains. No additional blocking regression was found in module/symbol errors, mnemonic parsing, or target-context guarding.

## Verification Performed

- Ran `bridge-plugin/build.bat` from the VS2022 x64 environment: compile, link, plugin output, and package assembly passed.
- Compiled `address_parser.h` with `MCP_ADDRESS_PARSER_SELF_TEST`: passed.
- Compiled `instruction_facts.h` with `MCP_INSTRUCTION_FACTS_SELF_TEST`: prefix/opcode and scalar-publication assertions passed.
- Compiled `context_guard.h` with `MCP_CONTEXT_GUARD_SELF_TEST`: generation, identity, event, and active-state changes all invalidate a sample.
- Source-level failure-path assertions confirmed typed errors for `DbgMemMap`, `DbgSymbolEnum`, module-not-found, and module-metadata failures.
- Compared disassembly routing with x64dbg upstream commit `ac70d947124bf1802cf2b86eee483e5ef2d38c48`: `disasm_fast.cpp` sets operand size before conditionally setting `TYPE_MEMORY`, confirming the zero-displacement defect.
- Compared protocol, dispatch, and Python bridge wrappers: all 38 command names align.
- Rechecked strict address entry routing and the `DbgEval` failure guard before `DbgValSetScalar`.
- `git diff --check bd2039e..96ad4dd`: passed.
- No live debugger mutation was performed.

## User Deployment Verification Still Required

- After the remaining fix, inspect `[reg]`, `[base+index]`, RIP-relative, and displaced scalar/SIMD operands; verify width, full-read availability, bytes, and scalar fields against raw memory.
- Verify invalid address and expression requests return typed errors and invalid register expressions leave the register unchanged.
- Exercise launch, attach, pause, step, breakpoint stop, stop, and immediate restart; verify PID, image, generation, and event sequence never mix targets.
