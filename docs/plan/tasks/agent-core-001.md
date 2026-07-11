---
id: agent-core-001
scope: mcp-server-core
status: done
depends-on: []
---

# Objective

Implement strict Agent Tool inputs, uniform errors, transactional mutations, stable movement results, and native MCP structured output while retaining `ok/data/error` compatibility.

# Context

- `docs/architecture/README.md`
- `docs/architecture/mcp-result-contract.md`
- `docs/plan/MCP_REMEDIATION.md`

# Path

- `mcp-server/bridge_client.py`
- `mcp-server/server.py`
- `mcp-server/requirements.txt`
- `mcp-server/agent_tools/__init__.py`
- `mcp-server/agent_tools/common.py`
- `mcp-server/agent_tools/definitions.py`
- `mcp-server/agent_tools/dispatch.py`
- `mcp-server/agent_tools/query.py`
- `mcp-server/agent_tools/discover.py`
- `mcp-server/agent_tools/examine.py`
- `mcp-server/agent_tools/state.py`
- `mcp-server/agent_tools/modify.py`
- `mcp-server/agent_tools/movement.py`
- `mcp-server/tests/test_contract_core.py`

# Verification

- Standard-library unit tests cover invalid addresses, quantities, booleans, evaluate failure, response normalization, mutation readback/rollback, breakpoint verification, and movement shape.
- MCP SDK test confirms structured content, output schema, annotations, instructions, and domain `isError`.
- `python -m py_compile` succeeds for all changed Python modules.
