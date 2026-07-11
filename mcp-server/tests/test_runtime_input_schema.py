from __future__ import annotations

import asyncio
import json
import os
import sys
import unittest
from unittest.mock import patch

from jsonschema import Draft202012Validator
from mcp.types import CallToolRequest, CallToolRequestParams


SERVER_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if SERVER_DIR not in sys.path:
    sys.path.insert(0, SERVER_DIR)

from agent_tools import execute_agent_tool, get_tools  # noqa: E402
from server import _create_broker_mcp_server, _create_stdio_mcp_server  # noqa: E402


class CountingBridge:
    def __init__(self) -> None:
        self.calls: list[tuple[str, dict | None]] = []
        self.connect_calls = 0

    def __call__(self, command: str, params: dict | None = None) -> dict:
        self.calls.append((command, params))
        return {
            "ok": False,
            "data": None,
            "error": {"code": "BRIDGE_UNAVAILABLE", "message": "test bridge stopped"},
        }

    def call(self, command: str, params: dict | None = None) -> dict:
        return self(command, params)

    def connect(self) -> bool:
        self.connect_calls += 1
        return False


class RuntimeInputSchemaTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.tools = {tool.name: tool for tool in get_tools()}

    def assert_invalid(self, name: str, arguments: dict,
                       code: str = "INVALID_PARAM") -> dict:
        schema = self.tools[name].inputSchema
        errors = list(Draft202012Validator(schema).iter_errors(arguments))
        self.assertTrue(errors, f"advertised {name} schema accepted {arguments!r}")

        bridge = CountingBridge()
        result = execute_agent_tool(name, arguments, bridge)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], code)
        self.assertEqual(bridge.calls, [], "schema-invalid input reached the bridge")
        Draft202012Validator(self.tools[name].outputSchema).validate(result)
        return result

    def assert_valid(self, name: str, arguments: dict) -> dict:
        Draft202012Validator(self.tools[name].inputSchema).validate(arguments)

        bridge = CountingBridge()
        result = execute_agent_tool(name, arguments, bridge)
        self.assertTrue(bridge.calls, "schema-valid input did not reach its handler")
        self.assertNotIn(result["error"]["code"], {"INVALID_PARAM", "MISSING_PARAM"})
        Draft202012Validator(self.tools[name].outputSchema).validate(result)
        return result

    def test_required_keyword_preserves_missing_param(self) -> None:
        self.assert_invalid("evaluate", {}, "MISSING_PARAM")

    def test_patch_invalid_alternatives_never_reach_bridge(self) -> None:
        cases = [
            {"addr": "0x1000", "instruction": "", "bytes": "90"},
            {"addr": "0x1000", "bytes": "", "instruction": "nop"},
            {"addr": "0x1000", "instruction": ""},
            {"addr": "0x1000", "bytes": ""},
            {"addr": "0x1000", "nop_count": ""},
            {"addr": "0x1000", "nop_count": "0"},
            {"addr": "0x1000", "instruction": "nop", "bytes": "90", "nop_count": "1"},
        ]
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self.assert_invalid("patch", arguments)
        self.assert_invalid("patch", {"addr": "0x1000"}, "MISSING_PARAM")

    def test_patch_valid_single_alternatives_reach_handler(self) -> None:
        for arguments in (
            {"addr": "0x1000", "instruction": "nop"},
            {"addr": "0x1000", "bytes": "90 90"},
            {"addr": "0x1000", "nop_count": "64"},
            {"addr": "0x1000", "nop_count": "0x40"},
        ):
            with self.subTest(arguments=arguments):
                self.assert_valid("patch", arguments)

    def test_breakpoint_invalid_condition_shapes_never_reach_bridge(self) -> None:
        invalid_param_cases = [
            {"action": "set", "addr": "0x3000", "condition": ""},
            {"action": "set", "addr": "0x3000", "conditions": []},
            {
                "action": "set", "addr": "0x3000",
                "condition": "rax==1", "conditions": ["rdx==2"],
            },
            {"action": "condition", "addr": "0x3000", "condition": ""},
            {"action": "condition", "addr": "0x3000", "conditions": []},
            {
                "action": "condition", "addr": "0x3000",
                "condition": "rax==1", "conditions": ["rdx==2"],
            },
        ]
        for arguments in invalid_param_cases:
            with self.subTest(arguments=arguments):
                self.assert_invalid("breakpoint", arguments)
        self.assert_invalid(
            "breakpoint", {"action": "condition", "addr": "0x3000"}, "MISSING_PARAM",
        )

    def test_breakpoint_valid_unconditional_single_and_combined(self) -> None:
        cases = [
            {"action": "set", "addr": "0x3000"},
            {"action": "set", "addr": "0x3000", "condition": "rax==1"},
            {
                "action": "set", "addr": "0x3000",
                "conditions": ["rax==1", "rdx==2"], "op": "and",
            },
            {"action": "condition", "addr": "0x3000", "condition": "rax==1"},
            {
                "action": "condition", "addr": "0x3000",
                "conditions": ["rax==1", "rdx==2"], "op": "or",
            },
        ]
        for arguments in cases:
            with self.subTest(arguments=arguments):
                self.assert_valid("breakpoint", arguments)

    def test_strings_invalid_scopes_never_reach_bridge(self) -> None:
        invalid_param_cases = [
            {"module": ""},
            {"addr": "0x1000", "size": ""},
            {"addr": "0x1000", "size": "0"},
            {"module": "sample.exe", "addr": "0x1000", "size": "1"},
        ]
        for arguments in invalid_param_cases:
            with self.subTest(arguments=arguments):
                self.assert_invalid("strings", arguments)
        self.assert_invalid("strings", {"addr": "", "size": "1"}, "INVALID_ADDRESS")
        self.assert_invalid("strings", {"addr": "0x1000"}, "MISSING_PARAM")
        self.assert_invalid("strings", {"size": "1"}, "MISSING_PARAM")

    def test_strings_valid_module_and_range_scopes(self) -> None:
        for arguments in (
            {"module": "sample.exe"},
            {"addr": "0x1000", "size": "1"},
        ):
            with self.subTest(arguments=arguments):
                self.assert_valid("strings", arguments)

    def test_search_invalid_patterns_never_reach_bridge(self) -> None:
        invalid_param_cases = [
            {"find": "string", "pattern": ""},
            {"find": "string", "pattern": "@#"},
            {"find": "bytes", "pattern": "A"},
            {"find": "unknown", "pattern": "test"},
        ]
        for arguments in invalid_param_cases:
            with self.subTest(find=arguments["find"], length=len(arguments["pattern"])):
                self.assert_invalid("search", arguments)
        for arguments in (
            {"find": "string", "pattern": "a" * 257},
            {"find": "bytes", "pattern": "AA" * 257},
        ):
            with self.subTest(find=arguments["find"], length=len(arguments["pattern"])):
                self.assert_invalid("search", arguments, "RESOURCE_LIMIT")

    def test_search_256_boundaries_and_valid_controls(self) -> None:
        cases = [
            {"find": "string", "pattern": "a" * 256},
            {"find": "string", "pattern": "测试"},
            {"find": "bytes", "pattern": "AA" * 256},
            {"find": "bytes", "pattern": "0x90 90"},
        ]
        for arguments in cases:
            with self.subTest(find=arguments["find"], length=len(arguments["pattern"])):
                self.assert_valid("search", arguments)

    def _call_invalid_patch(self, server) -> object:
        handler = server.request_handlers[CallToolRequest]
        request = CallToolRequest(params=CallToolRequestParams(
            name="patch",
            arguments={"addr": "0x1000", "instruction": "", "bytes": "90"},
        ))
        return asyncio.run(handler(request)).root

    def _assert_structured_schema_error(self, result) -> None:
        self.assertTrue(result.isError)
        self.assertIsNotNone(result.structuredContent)
        self.assertEqual(result.structuredContent["error"]["code"], "INVALID_PARAM")
        self.assertEqual(json.loads(result.content[0].text), result.structuredContent)
        Draft202012Validator(self.tools["patch"].outputSchema).validate(
            result.structuredContent,
        )

    def test_broker_mcp_schema_error_is_structured_and_does_not_call_bridge(self) -> None:
        server = _create_broker_mcp_server()

        with patch("server._call_bridge_tool") as bridge:
            result = self._call_invalid_patch(server)

        bridge.assert_not_called()
        self._assert_structured_schema_error(result)

    def test_stdio_mcp_schema_error_is_structured_without_connect_or_call(self) -> None:
        bridge = CountingBridge()
        result = self._call_invalid_patch(_create_stdio_mcp_server(bridge))

        self.assertEqual(bridge.connect_calls, 0)
        self.assertEqual(bridge.calls, [])
        self._assert_structured_schema_error(result)


if __name__ == "__main__":
    unittest.main()
