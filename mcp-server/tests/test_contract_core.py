from __future__ import annotations

import asyncio
import json
import sys
import unittest
from pathlib import Path
from unittest.mock import patch

from jsonschema import validate
from jsonschema.exceptions import ValidationError
from jsonschema.validators import validator_for
from mcp.types import CallToolRequest, CallToolRequestParams


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from agent_tools import execute_agent_tool, get_tools  # noqa: E402
from agent_tools.common import AgentToolError, _parse_address, _parse_bool, _undo_history  # noqa: E402
from agent_tools.definitions import AGENT_TOOL_DEFINITIONS  # noqa: E402
from agent_tools.dispatch import _normalize_arguments  # noqa: E402
from bridge_client import _convert_addrs, _normalize_response  # noqa: E402
from server import SERVER_INSTRUCTIONS, _create_broker_mcp_server, _make_call_tool_result  # noqa: E402


def ok(data):
    return {"ok": True, "data": data, "error": None}


def failure(code: str, message: str, data=None):
    return {"ok": False, "data": data, "error": {"code": code, "message": message}}


def x64_register_dump(*, rip: str, rsp: str):
    registers = {
        name: "0x0" for name in (
            "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
        )
    }
    registers.update({
        "rip": rip,
        "rsp": rsp,
        "rax": "0x1",
        "eflags": "0x202",
        "mxcsr": "0x1F80",
        "segments": {name: "0x0" for name in ("cs", "ds", "es", "fs", "gs", "ss")},
        "debug_regs": {name: "0x0" for name in ("dr0", "dr1", "dr2", "dr3", "dr6", "dr7")},
        "xmm": {f"xmm{index}": "0x" + "0" * 32 for index in range(16)},
        "flags": {
            "cf": False, "pf": False, "af": False, "zf": False, "sf": False,
            "tf": False, "if_": True, "df": False, "of": False,
        },
    })
    return registers


class FakeBridge:
    def __init__(self):
        self.calls: list[tuple[str, dict | None]] = []
        self.state = "paused"
        self.plugin_id = "2520:21464"
        self.target_pid = "1234"
        self.target_image = "C:\\test\\sample.exe"
        self.target_generation = "1"
        self.regs = x64_register_dump(rip="0x1000", rsp="0x8000")
        self.memory = {"0x1000": bytearray.fromhex("EB009090")}
        self.breakpoints: list[dict] = []
        self.modules: list[dict] = []
        self.write_failure: str | None = None
        self.write_failures: list[str] = []
        self.delete_noop = False
        self.run_target = "0x2000"
        self.set_register_calls = 0
        self.set_breakpoint_calls = 0
        self.fail_register_read_after_next_set = False
        self.fail_next_register_read = False
        self.fail_register_read_after_step = False
        self.post_step_register_failures = 0
        self.fail_register_reads_after_step = 0
        self.fail_register_reads_after_run = 0
        self.command_failures: dict[str, list[dict]] = {}
        self.set_breakpoint_mutate_then_fail = False
        self.toggle_breakpoint_mutate_then_fail = False
        self.delete_breakpoint_mutate_then_fail = False
        self.hardware_mismatch = False

    def queue_failure(self, command: str, code: str = "TRANSPORT_ERROR", message: str = "simulated failure"):
        self.command_failures.setdefault(command, []).append(failure(code, message))

    @staticmethod
    def _breakpoint_record(params: dict) -> dict:
        bp_type = str(params.get("type", "normal"))
        hw_types = {"access": "0x0", "write": "0x1", "execute": "0x2"}
        hw_sizes = {"byte": "0x0", "word": "0x1", "dword": "0x2", "qword": "0x3"}
        return {
            "address": str(params["addr"]),
            "enabled": True,
            "active": True,
            "singleshoot": False,
            "name": "",
            "module": "",
            "slot": "0x0",
            "type": bp_type,
            "type_ex": hw_types.get(str(params.get("hw_type", "execute")), "0x0") if bp_type == "hardware" else "0x0",
            "hw_size": hw_sizes.get(str(params.get("hw_size", "dword")), "0x0") if bp_type == "hardware" else "0x0",
            "hit_count": "0x0",
            "fast_resume": False,
            "silent": False,
            "break_condition": "",
            "log_text": "",
            "log_condition": "",
            "command_text": "",
            "command_condition": "",
        }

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

        queued = self.command_failures.get(command)
        if queued:
            return queued.pop(0)

        if command == "get_debug_state":
            active = self.state in {"paused", "running"}
            data = {
                "state": self.state,
                "plugin_id": self.plugin_id,
                "target_active": active,
                "target_pid": self.target_pid if active else None,
                "target_image": self.target_image if active else None,
                "target_generation": self.target_generation,
                "event_seq": "7",
                "thread_id": "9" if active else None,
                "last_event": {
                    "name": "paused",
                    "debug_event_code": "0",
                    "process_id": self.target_pid,
                    "thread_id": "9",
                },
            }
            if self.state == "paused" and isinstance(self.regs.get("rip"), str):
                data["current"] = {"ip": self.regs["rip"]}
            return ok(data)
        if command == "evaluate":
            valid, value = self._eval(str(params.get("expression", "")))
            return ok({"success": valid, "value": f"0x{value:X}"})
        if command == "get_registers":
            if self.post_step_register_failures > 0:
                self.post_step_register_failures -= 1
                return failure("READ_FAILED", "simulated post-step register failure")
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
            record = self._breakpoint_record(params)
            if self.hardware_mismatch and record["type"] == "hardware":
                record["type_ex"] = "0x0"
                record["hw_size"] = "0x0"
            self.breakpoints.append(record)
            if self.set_breakpoint_mutate_then_fail:
                self.set_breakpoint_mutate_then_fail = False
                return failure("COMMAND_FAILED", "set mutated then failed")
            return ok({"ok": True})
        if command == "delete_breakpoint":
            addr = str(params["addr"])
            if not self.delete_noop:
                self.breakpoints = [item for item in self.breakpoints if item["address"] != addr]
            if self.delete_breakpoint_mutate_then_fail:
                self.delete_breakpoint_mutate_then_fail = False
                return failure("COMMAND_FAILED", "delete mutated then failed")
            return ok({"ok": True})
        if command == "toggle_breakpoint":
            addr = str(params["addr"])
            for item in self.breakpoints:
                if item["address"] == addr:
                    item["enabled"] = not item["enabled"]
                    if self.toggle_breakpoint_mutate_then_fail:
                        self.toggle_breakpoint_mutate_then_fail = False
                        return failure("COMMAND_FAILED", "toggle mutated then failed")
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
            self.post_step_register_failures = self.fail_register_reads_after_step
            if self.fail_register_read_after_step:
                self.fail_register_read_after_step = False
                self.fail_next_register_read = True
            return ok({"state": "paused"})
        if command == "run":
            enabled = next((item for item in self.breakpoints if item.get("enabled")), None)
            self.regs["rip"] = str(enabled["address"] if enabled else self.run_target)
            self.post_step_register_failures = self.fail_register_reads_after_run
            return ok({"state": "paused"})
        if command == "disassemble":
            addr = str(params["addr"])
            count = int(str(params.get("count", "1")), 0)
            address = int(addr, 16)
            address_text = f"{address:016X}"
            return ok({
                "address": addr,
                "count": f"0x{count:X}",
                "text": "",
                "instructions": [{
                    "address": addr, "address_text": address_text,
                    "display": address_text,
                    "symbol_details": {
                        "address": addr, "address_text": address_text,
                        "display": address_text,
                    },
                    "instruction": "nop", "mnemonic": "nop",
                    "mnemonic_source": "instruction_text_after_prefixes",
                    "prefixes": [], "instruction_type": "normal", "decoded": True,
                    "size": "0x1", "branch": False, "call": False,
                    "branch_kind": "none", "has_branch_target": False,
                    "operands": [], "bytes_ok": True, "bytes": "90", "bytes_text": "90",
                    "line": f"{address_text}  90  nop",
                }],
            })
        if command == "get_modules":
            return ok({"modules": [dict(item) for item in self.modules]})
        if command == "get_memory_map":
            return ok({"pages": []})
        if command in {"get_label", "get_comment"}:
            field = "label" if command == "get_label" else "comment"
            return ok({"addr": str(params["addr"]), field: "", "ok": False})
        if command == "get_call_stack":
            words = min(int(str(params.get("stack_words", "4")), 0), 16)
            return ok({"callstack": [], "total": 0, "stack_words": f"0x{words:X}"})
        if command == "get_threads":
            return ok({
                "threads": [{
                    "number": "0x7", "thread_id": "0x9", "handle": "0x44",
                    "start_addr": "0x1000", "local_base": "0x8000", "name": "main",
                    "cip": self.regs.get("rip", "0x0"), "suspend_count": "0x0",
                    "priority": "0x8", "wait_reason": "0x0",
                }],
                "current_thread": "0x0",
            })
        if command == "get_xrefs":
            return ok({"addr": str(params["addr"]), "count": "0x0", "xrefs": []})
        if command == "get_symbols":
            return ok({"module_base": str(params["module_base"]), "symbols": []})
        if command in {"get_function_info", "get_module_info"}:
            return ok({"ok": False})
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

    def test_every_tool_rejects_unknown_parameters_and_schema_forbids_them(self):
        for definition in AGENT_TOOL_DEFINITIONS:
            with self.subTest(tool=definition["name"]):
                self.assertIs(definition["inputSchema"]["additionalProperties"], False)
                with self.assertRaises(AgentToolError) as raised:
                    _normalize_arguments(definition["name"], {"__unexpected__": "value"})
                self.assertEqual(raised.exception.code, "INVALID_PARAM")
                self.assertEqual(raised.exception.details["unknown_parameters"], ["__unexpected__"])

    def test_bridge_address_boundary_rejects_non_strings_and_invalid_forms(self):
        self.assertEqual(_convert_addrs({"addr": "0X000a", "size": "4"})["addr"], "0xA")
        for value in (True, False, 1, -1, None, "1000", "-0x1", " 0x1", "0x10000000000000000"):
            with self.subTest(value=value):
                with self.assertRaises(ValueError):
                    _convert_addrs({"addr": value})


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

    def test_evaluate_and_set_preserve_non_expression_failure_codes(self):
        for code in ("TRANSPORT_ERROR", "TIMEOUT", "DEBUGGER_RUNNING"):
            with self.subTest(code=code, tool="evaluate"):
                bridge = FakeBridge()
                bridge.queue_failure("evaluate", code, f"simulated {code}")
                result = execute_agent_tool("evaluate", {"expression": "rax+1"}, bridge)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], code)
            with self.subTest(code=code, tool="set"):
                bridge = FakeBridge()
                bridge.queue_failure("evaluate", code, f"simulated {code}")
                result = execute_agent_tool("set", {"name": "rax", "value": "rax+1"}, bridge)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], code)
                self.assertEqual(bridge.set_register_calls, 0)
                self.assertEqual(bridge.regs["rax"], "0x1")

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

    def test_undo_refuses_entry_after_target_generation_changes(self):
        patch_result = execute_agent_tool(
            "patch", {"addr": "0x1000", "bytes": "9090"}, self.bridge
        )
        self.assertTrue(patch_result["ok"])
        self.assertEqual(_undo_history[0]["target"]["target_generation"], "1")

        self.bridge.target_pid = "5678"
        self.bridge.target_image = "C:\\test\\other.exe"
        self.bridge.target_generation = "2"
        writes_before = len([call for call in self.bridge.calls if call[0] == "write_memory"])
        result = execute_agent_tool("undo", {"addr": "0x1000"}, self.bridge)
        writes_after = len([call for call in self.bridge.calls if call[0] == "write_memory"])

        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "UNDO_TARGET_MISMATCH")
        self.assertEqual(writes_after, writes_before)
        self.assertEqual(len(_undo_history), 1)
        self.assertEqual(bytes(self.bridge.memory["0x1000"][:2]), b"\x90\x90")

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
        self.assertEqual(condition_result["verification"]["observed"]["condition"], "rax!=0")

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

    def test_hardware_breakpoint_size_and_type_are_verified(self):
        self.bridge.hardware_mismatch = True
        result = execute_agent_tool(
            "breakpoint",
            {
                "action": "set",
                "addr": "0x1000",
                "type": "hardware",
                "hw_type": "write",
                "hw_size": "qword",
            },
            self.bridge,
        )
        self.assertFalse(result["ok"])
        differences = result["verification"]["differences"]
        self.assertIn("hw_type", differences)
        self.assertIn("hw_size_name", differences)
        self.assertEqual(self.bridge.breakpoints, [])

    def test_lossy_breakpoint_rollback_is_explicitly_partial(self):
        snapshot = self.bridge._breakpoint_record({"addr": "0x1000", "type": "normal"})
        snapshot["name"] = "important"
        snapshot["fast_resume"] = True
        self.bridge.breakpoints.append(snapshot)
        self.bridge.delete_breakpoint_mutate_then_fail = True

        result = execute_agent_tool(
            "breakpoint", {"action": "delete", "addr": "0x1000"}, self.bridge
        )
        self.assertFalse(result["ok"])
        self.assertTrue(result["limitations"]["partial"])
        unsupported = result["verification"]["rollback"]["unsupported_fields"]
        self.assertIn("name", unsupported)
        self.assertIn("fast_resume", unsupported)
        self.assertFalse(result["verification"]["rollback"]["matched"])


class SourceFailureTests(unittest.TestCase):
    def setUp(self):
        self.bridge = FakeBridge()

    def test_status_rejects_malformed_state_and_active_target_identity(self):
        for payload in ({}, {"state": None}, {"state": "invalid"}):
            with self.subTest(payload=payload):
                def malformed_status(command, params=None, response=payload):
                    if command == "get_debug_state":
                        return ok(response)
                    return self.bridge(command, params)

                result = execute_agent_tool("status", {}, malformed_status)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

        valid = {
            "state": "paused",
            "plugin_id": self.bridge.plugin_id,
            "target_pid": self.bridge.target_pid,
            "target_image": self.bridge.target_image,
            "target_generation": self.bridge.target_generation,
        }
        for missing_field in ("plugin_id", "target_pid", "target_image", "target_generation"):
            with self.subTest(missing_field=missing_field):
                payload = {key: value for key, value in valid.items() if key != missing_field}

                def incomplete_status(command, params=None, response=payload):
                    if command == "get_debug_state":
                        return ok(response)
                    return self.bridge(command, params)

                result = execute_agent_tool("status", {}, incomplete_status)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertIn(missing_field, result["error"]["details"]["missing_fields"])

    def test_required_collections_reject_malformed_success_and_allow_explicit_empty(self):
        for tool, command, key in (
            ("labels", "enum_labels", "labels"),
            ("comments", "enum_comments", "comments"),
        ):
            for payload in ({}, {key: None}, {key: {}}, {key: "not-a-list"}):
                with self.subTest(tool=tool, payload=payload):
                    bridge = FakeBridge()

                    def malformed_collection(call, params=None, response=payload):
                        if call == command:
                            return ok(response)
                        return bridge(call, params)

                    result = execute_agent_tool(tool, {}, malformed_collection)
                    self.assertFalse(result["ok"])
                    self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

            bridge = FakeBridge()

            def empty_collection(call, params=None):
                if call == command:
                    return ok({"count": 0, key: []})
                return bridge(call, params)

            result = execute_agent_tool(tool, {}, empty_collection)
            self.assertTrue(result["ok"])
            self.assertEqual(result["data"][key], [])
            self.assertFalse(result["limitations"]["partial"])

    def test_go_to_marks_malformed_post_run_state_partial_without_losing_envelope(self):
        for payload in ({}, {"state": None}, {"state": "invalid"}):
            with self.subTest(payload=payload):
                bridge = FakeBridge()
                state_reads = 0

                def malformed_post_state(command, params=None, response=payload):
                    nonlocal state_reads
                    if command == "get_debug_state":
                        state_reads += 1
                        if state_reads == 2:
                            return ok(response)
                    return bridge(command, params)

                result = execute_agent_tool("go_to", {"addr": "0x3000"}, malformed_post_state)
                self.assertTrue(result["ok"])
                self.assertEqual(result["data"]["kind"], "movement")
                self.assertEqual(result["data"]["to"], "0x3000")
                self.assertEqual(result["data"]["state"], "unknown")
                self.assertTrue(result["limitations"]["partial"])
                self.assertIn("get_debug_state:go_to_wait", result["limitations"]["failed_sources"])

        bridge = FakeBridge()

        def malformed_pre_state(command, params=None):
            if command == "get_debug_state":
                return ok({})
            return bridge(command, params)

        rejected = execute_agent_tool("go_to", {"addr": "0x3000"}, malformed_pre_state)
        self.assertFalse(rejected["ok"])
        self.assertEqual(rejected["error"]["code"], "INVALID_RESPONSE")
        self.assertFalse(any(command in {"set_breakpoint", "run"} for command, _ in bridge.calls))

    def test_examine_required_memory_failure_is_not_successful_empty(self):
        self.bridge.queue_failure("read_memory", "READ_FAILED", "string probe failed")
        self.bridge.queue_failure("read_memory", "READ_FAILED", "fallback failed")
        result = execute_agent_tool("examine", {"addr": "0x1000", "size": "4"}, self.bridge)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "READ_FAILED")

    def test_examine_successful_fallback_marks_failed_string_probe_partial(self):
        result = execute_agent_tool("examine", {"addr": "0x1000", "size": "4"}, self.bridge)
        self.assertTrue(result["ok"])
        self.assertTrue(result["limitations"]["partial"])
        self.assertIn("read_memory:string_probe", result["limitations"]["failed_sources"])
        self.assertTrue(result["data"]["hex"])

    def test_stack_and_xrefs_required_failures_are_typed(self):
        for tool, command, arguments in (
            ("stack", "get_call_stack", {}),
            ("xrefs", "get_xrefs", {"addr": "0x1000"}),
        ):
            with self.subTest(tool=tool):
                bridge = FakeBridge()
                bridge.queue_failure(command, "TRANSPORT_ERROR", f"{command} failed")
                result = execute_agent_tool(tool, arguments, bridge)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "TRANSPORT_ERROR")

    def test_symbol_required_sources_distinguish_total_and_partial_failure(self):
        self.bridge.queue_failure("get_modules", "TRANSPORT_ERROR", "modules failed")
        failed_modules = execute_agent_tool("symbols", {"query": "x"}, self.bridge)
        self.assertFalse(failed_modules["ok"])
        self.assertEqual(failed_modules["error"]["code"], "TRANSPORT_ERROR")

        bridge = FakeBridge()
        bridge.modules = [{"name": "a.dll", "base": "0x1000", "size": "0x100"}]
        bridge.queue_failure("get_symbols", "TRANSPORT_ERROR", "symbols failed")
        all_failed = execute_agent_tool("symbols", {"query": "x"}, bridge)
        self.assertFalse(all_failed["ok"])
        self.assertEqual(all_failed["error"]["code"], "SYMBOL_SOURCE_FAILED")

        bridge = FakeBridge()
        bridge.modules = [
            {"name": "a.dll", "base": "0x1000", "size": "0x100"},
            {"name": "b.dll", "base": "0x2000", "size": "0x100"},
        ]
        bridge.queue_failure("get_symbols", "TRANSPORT_ERROR", "first module failed")
        partial = execute_agent_tool("symbols", {"query": "x"}, bridge)
        self.assertTrue(partial["ok"])
        self.assertTrue(partial["limitations"]["partial"])
        self.assertEqual(partial["limitations"]["failed_sources"], ["get_symbols:a.dll"])

    def test_search_memory_map_failure_is_typed(self):
        self.bridge.queue_failure("get_memory_map", "TRANSPORT_ERROR", "map failed")
        result = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "90"}, self.bridge
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "TRANSPORT_ERROR")

    def test_strings_total_read_failure_is_typed(self):
        self.bridge.queue_failure("read_memory", "READ_FAILED", "strings read failed")

        def bridge_with_readable_page(command, params=None):
            if command == "get_memory_map":
                return ok({"pages": [{
                    "base": "0x1000", "size": "0x4", "state": "0x1000",
                    "protect": "0x4", "type": "0x20000", "info": "fixture",
                }]})
            return self.bridge(command, params)

        result = execute_agent_tool(
            "strings", {"addr": "0x1000", "size": "4"}, bridge_with_readable_page
        )
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "READ_FAILED")

    def test_state_registers_are_required_and_enrichments_are_partial(self):
        self.bridge.queue_failure("get_registers", "TRANSPORT_ERROR", "registers failed")
        required = execute_agent_tool("state", {}, self.bridge)
        self.assertFalse(required["ok"])
        self.assertEqual(required["error"]["code"], "TRANSPORT_ERROR")

        bridge = FakeBridge()
        for command in (
            "disassemble", "get_call_stack", "get_threads", "get_breakpoints",
            "get_modules", "get_label", "get_comment",
        ):
            bridge.queue_failure(command, "TRANSPORT_ERROR", f"{command} failed")
        partial = execute_agent_tool("state", {}, bridge)
        self.assertTrue(partial["ok"])
        self.assertTrue(partial["limitations"]["partial"])
        for source in (
            "disassemble", "get_call_stack", "get_threads", "get_breakpoints",
            "get_modules", "get_label", "get_comment",
        ):
            self.assertIn(source, partial["limitations"]["failed_sources"])

    def test_step_required_before_state_errors_and_optional_failures_are_partial(self):
        self.bridge.queue_failure("get_registers", "TRANSPORT_ERROR", "before registers failed")
        required = execute_agent_tool("step_into", {}, self.bridge)
        self.assertFalse(required["ok"])
        self.assertEqual(required["error"]["code"], "TRANSPORT_ERROR")

        bridge = FakeBridge()
        bridge.fail_register_reads_after_step = 2
        post_step = execute_agent_tool("step_into", {}, bridge)
        self.assertTrue(post_step["ok"])
        self.assertIsNone(post_step["data"]["to"])
        self.assertTrue(post_step["limitations"]["partial"])
        self.assertIn("get_registers:post_step", post_step["limitations"]["failed_sources"])

        bridge = FakeBridge()
        watched = execute_agent_tool(
            "step_into", {"watch_addrs": ["0x1000"]}, bridge
        )
        self.assertTrue(watched["ok"])
        self.assertTrue(watched["limitations"]["partial"])
        self.assertTrue(any(source.startswith("read_memory:") for source in watched["limitations"]["failed_sources"]))

        bridge = FakeBridge()
        bridge.queue_failure("disassemble", "TRANSPORT_ERROR", "disasm failed")
        enriched = execute_agent_tool("step_into", {}, bridge)
        self.assertTrue(enriched["ok"])
        self.assertTrue(enriched["limitations"]["partial"])
        self.assertIn("disassemble:post_step", enriched["limitations"]["failed_sources"])

    def test_movement_validates_instruction_pointer_and_post_step_state_shape(self):
        for tool, arguments, forbidden_commands in (
            ("step_into", {}, {"step_in"}),
            ("step_out", {}, {"step_out"}),
            ("go_to", {"addr": "0x3000"}, {"set_breakpoint", "run"}),
            ("run", {"timeout_ms": "100"}, {"run"}),
        ):
            with self.subTest(tool=tool, phase="before"):
                bridge = FakeBridge()
                bridge.regs = {"rax": "0x1"}
                result = execute_agent_tool(tool, arguments, bridge)
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertTrue(forbidden_commands.isdisjoint(command for command, _ in bridge.calls))

        bridge = FakeBridge()
        register_reads = 0

        def missing_post_ip(command, params=None):
            nonlocal register_reads
            if command == "get_registers":
                register_reads += 1
                if register_reads > 1:
                    return ok({"rax": "0x1"})
            return bridge(command, params)

        post_ip = execute_agent_tool("step_into", {}, missing_post_ip)
        self.assertTrue(post_ip["ok"])
        self.assertIsNone(post_ip["data"]["to"])
        self.assertTrue(post_ip["limitations"]["partial"])
        self.assertIn("get_registers:post_step", post_ip["limitations"]["failed_sources"])

        bridge = FakeBridge()
        state_reads = 0

        def missing_post_state(command, params=None):
            nonlocal state_reads
            if command == "get_debug_state":
                state_reads += 1
                if state_reads == 2:
                    return ok({})
            return bridge(command, params)

        post_state = execute_agent_tool("step_into", {}, missing_post_state)
        self.assertTrue(post_state["ok"])
        self.assertTrue(post_state["limitations"]["partial"])
        self.assertIn("get_debug_state:post_step", post_state["limitations"]["failed_sources"])

    def test_step_out_go_to_and_run_post_state_failures_are_partial(self):
        bridge = FakeBridge()
        bridge.fail_register_reads_after_step = 2
        step_out = execute_agent_tool("step_out", {}, bridge)
        self.assertTrue(step_out["ok"])
        self.assertTrue(step_out["limitations"]["partial"])
        self.assertIsNone(step_out["data"]["to"])
        self.assertTrue(any("post_step" in source or "post_step_out" in source
                            for source in step_out["limitations"]["failed_sources"]))

        bridge = FakeBridge()
        bridge.fail_register_reads_after_run = 1
        go_to = execute_agent_tool("go_to", {"addr": "0x3000"}, bridge)
        self.assertTrue(go_to["ok"])
        self.assertTrue(go_to["limitations"]["partial"])
        self.assertIn("get_registers:post_go_to", go_to["limitations"]["failed_sources"])
        self.assertIn(
            "Optional movement source failed: get_registers:post_go_to",
            go_to["limitations"]["warnings"],
        )

        bridge = FakeBridge()
        bridge.fail_register_reads_after_run = 1
        run = execute_agent_tool("run", {"timeout_ms": "100"}, bridge)
        self.assertTrue(run["ok"])
        self.assertTrue(run["limitations"]["partial"])
        self.assertIn("get_registers:post_step", run["limitations"]["failed_sources"])

        bridge = FakeBridge()
        bridge.queue_failure("get_call_stack", "TRANSPORT_ERROR", "stack enrichment failed")
        run = execute_agent_tool("run", {"timeout_ms": "100"}, bridge)
        self.assertTrue(run["ok"])
        self.assertTrue(run["limitations"]["partial"])
        self.assertIn("get_call_stack", run["limitations"]["failed_sources"])
        self.assertIn(
            "Optional movement source failed: get_call_stack",
            run["limitations"]["warnings"],
        )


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
        self.bridge.breakpoints.append(self.bridge._breakpoint_record({
            "addr": "0x1001", "type": "normal",
        }))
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

    def test_go_to_reads_back_and_cleans_up_breakpoint_after_command_failure(self):
        self.bridge.set_breakpoint_mutate_then_fail = True
        result = execute_agent_tool("go_to", {"addr": "0x3000"}, self.bridge)
        self.assertFalse(result["ok"])
        self.assertTrue(result["verification"]["rollback"]["matched"])
        self.assertEqual(self.bridge.breakpoints, [])
        self.assertFalse(any(command == "run" for command, _ in self.bridge.calls))

        bridge = FakeBridge()
        existing = bridge._breakpoint_record({"addr": "0x3000", "type": "normal"})
        existing["enabled"] = False
        existing["name"] = "keep-me"
        bridge.breakpoints.append(existing)
        bridge.toggle_breakpoint_mutate_then_fail = True
        toggled = execute_agent_tool("go_to", {"addr": "0x3000"}, bridge)
        self.assertFalse(toggled["ok"])
        self.assertTrue(toggled["verification"]["rollback"]["matched"])
        self.assertEqual(bridge.breakpoints[0], existing)
        self.assertFalse(any(command == "run" for command, _ in bridge.calls))

    def test_pause_returns_compact_snapshot_without_full_state_collection(self):
        class PauseBridge(FakeBridge):
            def __call__(self, command: str, params: dict | None = None):
                if command == "pause":
                    self.calls.append((command, params))
                    self.state = "paused"
                    return ok({"ok": True, "state": "paused"})
                return super().__call__(command, params)

        bridge = PauseBridge()
        bridge.state = "running"
        result = execute_agent_tool("pause", {"timeout_ms": "1000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["state"], "paused")
        self.assertEqual(result["data"]["ip"], "0x1000")
        self.assertFalse(result["data"]["timed_out"])
        self.assertEqual(
            [command for command, _ in bridge.calls],
            ["get_debug_state", "pause", "get_debug_state"],
        )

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

    def test_annotation_matrix_matches_execution_and_mutation_behavior(self):
        tools = {tool.name: tool for tool in get_tools()}
        expected = {
            "pause": (False, True, True, False),
            "step_into": (False, True, False, True),
            "step_over": (False, True, False, True),
            "step_out": (False, True, False, True),
            "go_to": (False, True, False, True),
            "run": (False, True, False, True),
            "set": (False, True, False, False),
            "patch": (False, True, False, False),
            "undo": (False, True, False, False),
            "breakpoint": (False, True, False, False),
        }
        for name, hints in expected.items():
            with self.subTest(tool=name):
                annotations = tools[name].annotations
                actual = (
                    annotations.readOnlyHint,
                    annotations.destructiveHint,
                    annotations.idempotentHint,
                    annotations.openWorldHint,
                )
                self.assertEqual(actual, hints)

    def test_tool_metadata_and_conditional_schemas_match_handlers(self):
        tools = {tool.name: tool for tool in get_tools()}
        self.assertEqual(len(tools), 25)
        schemas = [schema for tool in tools.values()
                   for schema in (tool.inputSchema, tool.outputSchema)]
        self.assertEqual(len(schemas), 50)
        for schema in schemas:
            validator_for(schema).check_schema(schema)

        self.assertIn("EMPTY_UNVERIFIED", tools["xrefs"].description)
        self.assertIn("substring matching", tools["symbols"].description)
        self.assertIn("valid x64dbg expression", tools["set"].description)
        self.assertIn("action='list' is read-only", tools["breakpoint"].description)
        self.assertIn("exactly one active debugger session", SERVER_INSTRUCTIONS)
        self.assertIn("empty DbgXrefGet result is partial with EMPTY_UNVERIFIED", SERVER_INSTRUCTIONS)

        cases = {
            "patch": (
                ({"addr": "0x1000", "bytes": "90"}, True),
                ({"addr": "0x1000"}, False),
                ({"addr": "0x1000", "bytes": "90", "instruction": "nop"}, False),
            ),
            "strings": (
                ({"module": "sample.exe"}, True),
                ({"addr": "0x1000", "size": "256"}, True),
                ({}, False),
                ({"module": "sample.exe", "addr": "0x1000", "size": "256"}, False),
            ),
        }
        for name, schema_cases in cases.items():
            for instance, valid in schema_cases:
                with self.subTest(tool=name, instance=instance):
                    if valid:
                        validate(instance, tools[name].inputSchema)
                    else:
                        with self.assertRaises(ValidationError):
                            validate(instance, tools[name].inputSchema)

    def test_dispatch_collects_context_for_read_only_handler_without_state_call(self):
        result = execute_agent_tool("breakpoint", {"action": "list"}, self.bridge)
        self.assertTrue(result["ok"])
        self.assertEqual(result["context"]["target_pid"], "1234")
        self.assertEqual(result["context"]["state_before"], "paused")
        self.assertEqual(result["context"]["state_after"], "paused")


if __name__ == "__main__":
    unittest.main()
