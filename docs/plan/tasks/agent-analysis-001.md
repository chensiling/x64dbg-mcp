---
id: agent-analysis-001
scope: mcp-server-analysis
status: in-progress
depends-on: [bridge-001, agent-core-001]
---

# Objective

Consume structured bridge facts, separate observations/derivations/signals, fix target and empty-result semantics, and implement complete search/string coverage with continuation metadata.

# Context

- `docs/architecture/README.md`
- `docs/architecture/mcp-result-contract.md`
- `docs/plan/MCP_REMEDIATION.md`

# Path

- `mcp-server/agent_tools/analysis.py`
- `mcp-server/agent_tools/discover.py`
- `mcp-server/agent_tools/examine.py`
- `mcp-server/agent_tools/state.py`
- `mcp-server/agent_tools/movement.py`
- `mcp-server/agent_tools/common.py`
- `mcp-server/agent_tools/definitions.py`
- `mcp-server/agent_tools/dispatch.py`
- `mcp-server/tests/test_analysis_contract.py`
- `mcp-server/tests/test_contract_core.py`

# Verification

- Tests prove source failures do not become empty success.
- A benign `SendMessageW` fixture is a limited rule signal, not network behavior.
- Module-by-base string scanning uses module size, includes UTF-16, deduplicates overlap, and returns coverage/cursor metadata.
- Structured instruction fields drive call/branch/reference analysis without display-text regex for deterministic facts.
- Conflicting valid ASCII/UTF-16LE decodings are preserved as grouped ambiguous observations; paging stays bounded and equivalent to one-shot output.
