---
id: integration-001
scope: cross-layer-delivery
status: in-progress
depends-on: [bridge-001, agent-core-001, agent-analysis-001]
---

# Objective

Verify every documented cross-layer call path, align user-facing documentation and dependencies, and produce a deployable package for user-run live validation.

# Context

- `docs/INDEX.md`
- `docs/architecture/README.md`
- `docs/architecture/mcp-result-contract.md`
- `docs/plan/MCP_REMEDIATION.md`

# Path

- `README.md`
- `mcp-server/tests/`
- `mcp-server/requirements.txt`
- `mcp-server/bridge_client.py`
- `mcp-server/server.py`
- `mcp-server/agent_tools/`
- `bridge-plugin/`
- `docs/`

# Verification

- Run all Python contract tests and py_compile.
- Build the C++ plugin and assembled package.
- Smoke-start the packaged broker and call MCP `list_tools` plus representative success/error tools without a debugger mutation.
- Reject a bridge response whose JSON request ID does not exactly match the originating request.
- Check all non-deferred tracker rows have implementation evidence.
- Document live checks that require the user to deploy the final package in x64dbg.
