---
id: bridge-001
scope: bridge-plugin
status: in-progress
depends-on: []
---

# Objective

Make C++ primitives strict and lossless: validate addresses and expressions, expose structured disassembly, and return stable single-target/event context without adding semantic conclusions.

# Context

- `docs/architecture/README.md`
- `docs/architecture/mcp-result-contract.md`
- `docs/plan/MCP_REMEDIATION.md`

# Path

- `bridge-plugin/include/`
- `bridge-plugin/src/`

# Verification

- Build with `bridge-plugin/build.bat` in a VS2022 x64 environment.
- Verify protocol/dispatch/SDK command names remain aligned.
- Add source-level or executable checks for strict address rejection and expression failure behavior where live x64dbg is unavailable.
- Confirm target context and structured instruction fields are documented in response payloads.
