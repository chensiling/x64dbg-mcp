from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import validate
from mcp.types import CallToolRequest, CallToolRequestParams


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from agent_tools import execute_agent_tool, get_tools  # noqa: E402
from agent_tools.common import _parse_address, _parse_bool, _undo_history  # noqa: E402
from agent_tools.dispatch import _normalize_arguments  # noqa: E402
from bridge_client import _normalize_response  # noqa: E402
from server import SERVER_INSTRUCTIONS, _create_broker_mcp_server, _make_call_tool_result  # noqa: E402


def ok(data):
    return {"ok": True, "data": data, "error": None}


def failure(code: str, message: str, data=None):
    return {"ok": False, "data": data, "error": {"code": code, "message": message}}


class FakeBridge:
    def __init__(self):
        self.calls: list[tuple[str, dict | None]] = []
        self.state = "paused"
        self.regs = {"rip": "0x1000", "rax": "0x1", "rsp": "0x8000", "eflags": "0x202"}
        self.memory = {"0x1000": bytearray.fromhex("EB009090")}
        self.breakpoints: list[dict] = []
        self.write_failure: str | None = None
        self.write_failures: list[str] = []
        self.delete_noop = False
        self.run_target = "0x2000"
        self.set_register_calls = 0
        self.set_breakpoint_calls = 0
        self.fail_register_read_after_next_set = False
        self.fail_next_register_read = False

    def _eval(self, expression: str) -> tuple[bool, int]:
        if expression == "not_a_valid_expression":
            return False, 0
        if expression in self.regs:
            return True, int(self.regs[expression], 16)
        if expression.startswith("0x") or expression.startswith("0X"):
            try:
                return True, int(expression, 16)
            except ValueError:
                return False, 0
        if expression.isdecimal():
            return True, int(expression, 10)
        if any(token in expression for token in ("==", "!=", "&&", "||")):
            return True, 1
        return False, 0

    def __call__(self, command: str, params: dict | None = None):
        self.calls.append((command, params))
        params = params or {}

        if command == "get_debug_state":
            return ok({
                "state": self.state,
                "plugin_id": "2520:21464",
                "target_pid": "1234",
                "target_image": "C:\\test\\sample.exe",
                "target_generation": "1",
                "event_seq": "7",
            })
        if command == "evaluate":
            valid, value = self._eval(str(params.get("expression", "")))
            return ok({"success": valid, "value": f"0x{value:X}"})
        if command == "get_registers":
            if self.fail_next_register_read:
                self.fail_next_register_read = False
                return failure("READ_FAILED", "simulated register readback failure")
            name = params.get("name")
            if name:
                if name not in self.regs:
                    return failure("NOT_FOUND", "register not found")
                return ok({"name": name, "value": self.regs[name]})
            return ok(dict(self.regs))
        if command == "set_register":
            self.set_register_calls += 1
            valid, value = self._eval(str(params.get("value", "")))
            if not valid:
                return failure("INVALID_EXPRESSION", "invalid expression")
            self.regs[str(params["name"]).lower()] = f"0x{value:X}"
            if self.fail_register_read_after_next_set:
                self.fail_register_read_after_next_set = False
                self.fail_next_register_read = True
            return ok({"ok": True})
        if command == "read_memory":
            addr = str(params["addr"])
            size = int(str(params["size"]), 0)
            raw = self.memory.get(addr)
            if raw is None or len(raw) < size:
                return failure("READ_FAILED", "failed to read memory")
            return ok({"addr": addr, "data": bytes(raw[:size]).hex().upper(), "size": f"0x{size:X}"})
        if command == "write_memory":
            addr = str(params["addr"])
            raw = bytearray.fromhex(str(params["data"]))
            current = self.memory.setdefault(addr, bytearray(len(raw)))
            mode = self.write_failures.pop(0) if self.write_failures else self.write_failure
            self.write_failure = None
            if mode == "partial_once":
                current[:1] = raw[:1]
                return failure("WRITE_FAILED", "simulated partial write")
            if mode == "no_change_once":
                return failure("WRITE_FAILED", "simulated rejected write")
            current[:len(raw)] = raw
            return ok({"written": f"0x{len(raw):X}"})
        if command == "assemble":
            return ok({"ok": True, "bytes": "90", "size": "0x1"})
        if command == "get_breakpoints":
            return ok([dict(item) for item in self.breakpoints])
        if command == "set_breakpoint":
            self.set_breakpoint_calls += 1
            addr = str(params["addr"])
            self.breakpoints.append({
                "address": addr,
                "enabled": True,
                "type": params.get("type", "normal"),
                "break_condition": "",
            })
            return ok({"ok": True})
        if command == "delete_breakpoint":
            addr = str(params["addr"])
            if not self.delete_noop:
                self.breakpoints = [item for item in self.breakpoints if item["address"] != addr]
            return ok({"ok": True})
        if command == "toggle_breakpoint":
            addr = str(params["addr"])
            for item in self.breakpoints:
                if item["address"] == addr:
                    item["enabled"] = not item["enabled"]
                    return ok({"ok": True})
            return failure("NOT_FOUND", "breakpoint not found")
        if command == "set_breakpoint_condition":
            addr = str(params["addr"])
            for item in self.breakpoints:
                if item["address"] == addr:
                    item["break_condition"] = str(params["condition"])
                    return ok({"ok": True})
            return failure("NOT_FOUND", "breakpoint not found")
        if command == "clear_breakpoint_condition":
            return self("set_breakpoint_condition", {**params, "condition": ""})
        if command == "get_breakpoint_condition":
            addr = str(params["addr"])
            for item in self.breakpoints:
                if item["address"] == addr:
                    condition = str(item.get("break_condition") or "")
                    return ok({"condition": condition, "has_condition": bool(condition)})
            return failure("NOT_FOUND", "breakpoint not found")
        if command == "cmd_exec" and params.get("command") == "bpc":
            self.breakpoints.clear()
            return ok({"ok": True})
        if command in {"step_in", "step_over", "step_out"}:
            self.regs["rip"] = "0x1001"
            return ok({"state": "paused"})
        if command == "run":
            enabled = next((item for item in self.breakpoints if item.get("enabled")), None)
            self.regs["rip"] = str(enabled["address"] if enabled else self.run_target)
            return ok({"state": "paused"})
        if command == "disassemble":
            addr = str(params["addr"])
            return ok({"instructions": [{"address": addr, "instruction": "nop", "bytes_text": "90"}]})
        if command == "get_modules":
            return ok([])
        if command == "get_memory_map":
            return ok([])
        if command in {"get_label", "get_comment"}:
            return ok({})
        return failure("UNKNOWN_METHOD", command)


class InputAndNormalizationTests(unittest.TestCase):
    def test_strict_addresses_reject_ambiguous_forms_and_overflow(self):
        for value in ("1000", "-0x1", " 0x1", "0x1 ", True, "0x10000000000000000"):
            with self.subTest(value=value):
                result = execute_agent_tool("examine", {"addr": value}, lambda *_: self.fail("bridge called"))
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_ADDRESS")
        self.assertEqual(_parse_address("0X000a"), "0xA")
        watched = execute_agent_tool(
            "step_into", {"watch_addrs": [True]}, lambda *_: self.fail("bridge called")
        )
        self.assertEqual(watched["error"]["code"], "INVALID_ADDRESS")

    def test_present_invalid_quantities_are_not_defaulted_or_clamped(self):
        for value in ("oops", "600001", "-1", " 10", "9" * 5000, 10, True):
            with self.subTest(value=value):
                result = execute_agent_tool("run", {"timeout_ms": value}, lambda *_: self.fail("bridge called"))
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_PARAM")

    def test_boolean_parser_accepts_only_json_bool_publicly(self):
        _, effective = _normalize_arguments("state", {"include_threads": True})
        self.assertIs(effective["include_threads"], True)
        for value in ("true", "false", "yes", "True", " true ", 1, None):
            with self.subTest(value=value):
                with self.assertRaisesRegex(Exception, "include_threads must be a JSON boolean"):
                    _normalize_arguments("state", {"include_threads": value})
        self.assertIs(_parse_bool("true", "include_threads"), True)
        self.assertIs(_parse_bool("false", "include_threads"), False)

    def test_response_normalization_distinguishes_null_error_and_domain_failure(self):
        success = _normalize_response({
            "id": "1",
            "result": {"value": "0x30"},
            "error": None,
            "context": {"target_pid": "1234", "event_seq": "7"},
        })
        self.assertTrue(success["ok"])
        self.assertIsNone(success["error"])
        self.assertEqual(success["context"]["event_seq"], "7")

        failed = _normalize_response({"id": "2", "result": {"success": False, "value": "0x0"}})
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["error"]["code"], "COMMAND_FAILED")
        self.assertEqual(failed["data"]["value"], "0x0")


class QueryAndMutationTests(unittest.TestCase):
    def setUp(self):
        _undo_history.clear()
        self.bridge = FakeBridge()

    def tearDown(self):
        _undo_history.clear()

    def test_evaluate_failure_is_typed_domain_error(self):
        result = execute_agent_tool(
            "evaluate", {"expression": "not_a_valid_expression"}, self.bridge
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "INVALID_EXPRESSION")
        self.assertEqual(result["data"]["expression"], "not_a_valid_expression")

    def test_set_validates_expression_before_mutation(self):
        before = self.bridge.regs["rax"]
        result = execute_agent_tool(
            "set", {"name": "rax", "value": "not_a_valid_expression"}, self.bridge
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "INVALID_EXPRESSION")
        self.assertEqual(self.bridge.regs["rax"], before)
        self.assertEqual(self.bridge.set_register_calls, 0)

    def test_set_and_patch_require_matching_independent_readback(self):
        set_result = execute_agent_tool("set", {"name": "rax", "value": "0x2"}, self.bridge)
        self.assertTrue(set_result["ok"])
        self.assertTrue(set_result["verification"]["matched"])
        self.assertEqual(set_result["verification"]["observed"], "0x2")

        patch_result = execute_agent_tool(
            "patch", {"addr": "0x1000", "bytes": "9090"}, self.bridge
        )
        self.assertTrue(patch_result["ok"])
        self.assertTrue(patch_result["verification"]["matched"])
        self.assertEqual(bytes(self.bridge.memory["0x1000"][:2]), b"\x90\x90")
        self.assertEqual(len(_undo_history), 1)

    def test_set_readback_failure_rolls_register_back(self):
        before = self.bridge.regs["rax"]
        self.bridge.fail_register_read_after_next_set = True
        result = execute_agent_tool("set", {"name": "rax", "value": "0x2"}, self.bridge)
        self.assertFalse(result["ok"])
        self.assertFalse(result["verification"]["matched"])
        self.assertTrue(result["verification"]["rollback"]["matched"])
        self.assertFalse(result["limitations"]["partial"])
        self.assertEqual(self.bridge.regs["rax"], before)

    def test_partial_patch_failure_is_read_back_and_rolled_back(self):
        before = bytes(self.bridge.memory["0x1000"])
        self.bridge.write_failure = "partial_once"
        result = execute_agent_tool(
            "patch", {"addr": "0x1000", "bytes": "9090"}, self.bridge
        )
        self.assertFalse(result["ok"])
        self.assertFalse(result["verification"]["matched"])
        self.assertTrue(result["verification"]["rollback"]["matched"])
        self.assertFalse(result["limitations"]["partial"])
        self.assertEqual(bytes(self.bridge.memory["0x1000"]), before)
        self.assertEqual(len(_undo_history), 0)

    def test_unrecovered_partial_patch_is_explicit_and_retains_recovery_undo(self):
        self.bridge.write_failures = ["partial_once", "no_change_once"]
        result = execute_agent_tool(
            "patch", {"addr": "0x1000", "bytes": "9090"}, self.bridge
        )
        self.assertFalse(result["ok"])
        self.assertTrue(result["limitations"]["partial"])
        self.assertFalse(result["verification"]["rollback"]["matched"])
        self.assertEqual(len(_undo_history), 1)
        self.assertEqual(bytes(self.bridge.memory["0x1000"][:2]), b"\x90\x00")

    def test_failed_undo_retains_history_until_verified_restore(self):
        patch_result = execute_agent_tool(
            "patch", {"addr": "0x1000", "bytes": "9090"}, self.bridge
        )
        self.assertTrue(patch_result["ok"])
        self.bridge.write_failure = "no_change_once"
        failed_undo = execute_agent_tool("undo", {"addr": "0X1000"}, self.bridge)
        self.assertFalse(failed_undo["ok"])
        self.assertEqual(len(_undo_history), 1)

        successful_undo = execute_agent_tool("undo", {"addr": "0x1000"}, self.bridge)
        self.assertTrue(successful_undo["ok"])
        self.assertTrue(successful_undo["verification"]["matched"])
        self.assertEqual(len(_undo_history), 0)
        self.assertEqual(bytes(self.bridge.memory["0x1000"][:2]), b"\xEB\x00")

    def test_breakpoint_set_delete_toggle_and_condition_are_verified(self):
        set_result = execute_agent_tool(
            "breakpoint", {"action": "set", "addr": "0x1000", "condition": "rax==1"}, self.bridge
        )
        self.assertTrue(set_result["ok"])
        self.assertTrue(set_result["verification"]["matched"])

        toggle_result = execute_agent_tool(
            "breakpoint", {"action": "toggle", "addr": "0x1000"}, self.bridge
        )
        self.assertTrue(toggle_result["ok"])
        self.assertFalse(toggle_result["data"]["enabled"])

        condition_result = execute_agent_tool(
            "breakpoint", {"action": "condition", "addr": "0x1000", "condition": "rax!=0"}, self.bridge
        )
        self.assertTrue(condition_result["ok"])
        self.assertEqual(condition_result["verification"]["observed"], "rax!=0")

        self.bridge.delete_noop = True
        delete_result = execute_agent_tool(
            "breakpoint", {"action": "delete", "addr": "0x1000"}, self.bridge
        )
        self.assertFalse(delete_result["ok"])
        self.assertEqual(delete_result["error"]["code"], "VERIFICATION_FAILED")

    def test_invalid_breakpoint_condition_is_validated_before_set(self):
        result = execute_agent_tool(
            "breakpoint",
            {"action": "set", "addr": "0x1000", "condition": "not_a_valid_expression"},
            self.bridge,
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "INVALID_EXPRESSION")
        self.assertEqual(self.bridge.set_breakpoint_calls, 0)


class MovementAndMcpTests(unittest.TestCase):
    def setUp(self):
        self.bridge = FakeBridge()

    @staticmethod
    def _snapshot(ip: str):
        return ok({"state": "paused", "ip": ip, "regs": {"rip": ip, "rax": "0x1"}})

    def _assert_movement(self, result, mode, old_ip, ip, target):
        self.assertTrue(result["ok"])
        data = result["data"]
        self.assertEqual(data["kind"], "movement")
        self.assertEqual(data["mode"], mode)
        self.assertEqual(data["from"], old_ip)
        self.assertEqual(data["to"], ip)
        self.assertEqual(data["target"], target)
        self.assertIn("changed_regs", data)
        self.assertIn("watched_memory", data)
        self.assertIn("stop_reason", data)
        self.assertIn("snapshot", data)

    def test_step_breakpoint_preserves_movement_envelope(self):
        self.bridge.breakpoints.append({
            "address": "0x1001", "enabled": True, "type": "normal", "break_condition": ""
        })
        with patch("agent_tools.movement._state", return_value=self._snapshot("0x1001")):
            result = execute_agent_tool("step_into", {}, self.bridge)
        self._assert_movement(result, "step_into", "0x1000", "0x1001", None)
        self.assertEqual(result["data"]["stop_reason"]["type"], "breakpoint")

    def test_run_and_go_to_keep_the_same_movement_shape(self):
        with patch("agent_tools.movement._state", return_value=self._snapshot("0x2000")):
            run_result = execute_agent_tool("run", {"timeout_ms": "100"}, self.bridge)
        self._assert_movement(run_result, "run", "0x1000", "0x2000", None)

        self.bridge.regs["rip"] = "0x1000"
        with patch("agent_tools.movement._state", return_value=self._snapshot("0x3000")):
            go_result = execute_agent_tool("go_to", {"addr": "0X3000"}, self.bridge)
        self._assert_movement(go_result, "go_to", "0x1000", "0x3000", "0x3000")

    def test_public_envelope_and_mcp_sdk_contract(self):
        result = execute_agent_tool("evaluate", {"expression": "0x10"}, self.bridge)
        self.assertEqual(result["schema_version"], "1")
        self.assertEqual(result["request"]["effective"], {"expression": "0x10"})
        self.assertIn("observed_at", result["context"])
        self.assertEqual(result["context"]["target_pid"], "1234")
        self.assertEqual(result["context"]["state_before"], "paused")
        self.assertEqual(result["context"]["state_after"], "paused")
        self.assertEqual(result["observations"], [])
        self.assertEqual(result["signals"], [])
        self.assertFalse(result["limitations"]["partial"])

        call_result = _make_call_tool_result(result)
        self.assertFalse(call_result.isError)
        self.assertEqual(call_result.structuredContent, result)
        self.assertEqual(json.loads(call_result.content[0].text), result)

        tools = get_tools()
        self.assertTrue(all(tool.outputSchema is not None for tool in tools))
        self.assertTrue(all(tool.annotations is not None for tool in tools))
        self.assertTrue(next(tool for tool in tools if tool.name == "status").annotations.readOnlyHint)
        self.assertTrue(next(tool for tool in tools if tool.name == "patch").annotations.destructiveHint)
        self.assertIn("verification.matched", SERVER_INSTRUCTIONS)
        broker_server = _create_broker_mcp_server()
        self.assertEqual(broker_server.instructions, SERVER_INSTRUCTIONS)
        validate(result, next(tool for tool in tools if tool.name == "evaluate").outputSchema)

        handler = broker_server.request_handlers[CallToolRequest]
        request = CallToolRequest(params=CallToolRequestParams(
            name="evaluate", arguments={"expression": "0x10"}
        ))
        with patch("server._call_bridge_tool", side_effect=self.bridge):
            sdk_result = asyncio.run(handler(request)).root
        self.assertFalse(sdk_result.isError)
        self.assertIsNotNone(sdk_result.structuredContent)
        self.assertEqual(sdk_result.structuredContent["data"]["value"], "0x10")

        error = execute_agent_tool("evaluate", {"expression": "not_a_valid_expression"}, self.bridge)
        self.assertTrue(_make_call_tool_result(error).isError)
        validate(error, next(tool for tool in tools if tool.name == "evaluate").outputSchema)

        error_request = CallToolRequest(params=CallToolRequestParams(
            name="evaluate", arguments={"expression": "not_a_valid_expression"}
        ))
        with patch("server._call_bridge_tool", side_effect=self.bridge):
            sdk_error = asyncio.run(handler(error_request)).root
        self.assertTrue(sdk_error.isError)
        self.assertEqual(sdk_error.structuredContent["error"]["code"], "INVALID_EXPRESSION")

    def test_dispatch_collects_context_for_read_only_handler_without_state_call(self):
        result = execute_agent_tool("breakpoint", {"action": "list"}, self.bridge)
        self.assertTrue(result["ok"])
        self.assertEqual(result["context"]["target_pid"], "1234")
        self.assertEqual(result["context"]["state_before"], "paused")
        self.assertEqual(result["context"]["state_after"], "paused")


if __name__ == "__main__":
    unittest.main()
