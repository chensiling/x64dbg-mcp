"""Agent tools for x64dbg MCP — the only tools exposed to the LLM."""
from __future__ import annotations

from copy import deepcopy

from mcp.types import Tool

from .definitions import AGENT_TOOL_DEFINITIONS, AGENT_TOOL_NAMES
from .dispatch import execute_agent_tool, make_agent_error


def get_tools() -> list[Tool]:
    return [
        Tool(
            name=t["name"],
            description=t["description"],
            inputSchema=deepcopy(t["inputSchema"]),
            outputSchema=deepcopy(t["outputSchema"]),
            annotations=deepcopy(t["annotations"]),
        )
        for t in AGENT_TOOL_DEFINITIONS
    ]


def is_agent_tool(name: str) -> bool:
    return name in AGENT_TOOL_NAMES


__all__ = ["get_tools", "execute_agent_tool", "make_agent_error", "is_agent_tool"]
