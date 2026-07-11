from __future__ import annotations

import copy
import json
import sys
import unittest
from pathlib import Path


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from agent_tools import execute_agent_tool  # noqa: E402
from agent_tools.common import (  # noqa: E402
    MAX_MEMORY_CHUNK,
    _CURSOR_BINDING_FIELDS,
    _decode_analysis_cursor,
    _encode_analysis_cursor,
)


def ok(data):
    return {"ok": True, "data": data, "error": None}


def failure(code: str, message: str, data=None):
    return {"ok": False, "data": data, "error": {"code": code, "message": message}}


def instruction(address: int, mnemonic: str, *, display: str = "", call: bool = False,
                branch: bool = False, target: int | None = None, operands=None,
                immediate=None, memory=None, decoded: bool = True):
    return {
        "address": f"0x{address:X}",
        "instruction": display,
        "mnemonic": mnemonic,
        "prefixes": [],
        "instruction_type": "branch" if call or branch else "normal",
        "decoded": decoded,
        "size": "0x1",
        "branch": branch,
        "call": call,
        "branch_kind": "call" if call else "branch" if branch else "none",
        "has_branch_target": target is not None,
        **({"branch_target": f"0x{target:X}", "branch_dest": f"0x{target:X}"}
           if target is not None else {}),
        "operands": operands or [],
        **({"immediate": immediate} if immediate is not None else {}),
        **({"memory": memory} if memory is not None else {}),
        "bytes_ok": True,
        "bytes": "90",
        "bytes_text": "90",
    }


class AnalysisBridge:
    def __init__(self):
        self.calls: list[tuple[str, dict | None]] = []
        self.state = "paused"
        self.plugin_id = "4321:21464"
        self.target_pid = "1111"
        self.target_image = r"C:\Windows\System32\notepad.exe"
        self.target_generation = "4"
        self.event_seq = "20"
        self.current_ip = "0x700123"
        self.current_module = "ntdll.dll"
        self.current_path = r"C:\Windows\System32\ntdll.dll"
        self.regs = {
            "rip": self.current_ip,
            "rsp": "0x800000",
            "rcx": "0x1",
            "rdx": "0x2",
            "r8": "0x3",
            "r9": "0x4",
            "eflags": "0x202",
        }
        self.modules = [
            {"base": "0x100000", "size": "0x20020", "name": "notepad.exe",
             "path": r"C:\Windows\System32\notepad.exe"},
            {"base": "0x200000", "size": "0x10000", "name": "user32.dll",
             "path": r"C:\Windows\System32\user32.dll"},
            {"base": "0x700000", "size": "0x10000", "name": "ntdll.dll",
             "path": self.current_path},
        ]
        self.memory_regions: list[tuple[int, bytearray]] = []
        self.pages: list[dict] = []
        self.instructions = [instruction(0x100000, "nop", display="nop")]
        self.function = {"ok": True, "start": "0x100000", "end": "0x100100", "size": "0x100"}
        self.labels: dict[str, str] = {}
        self.symbols: dict[str, list[dict]] = {}
        self.imports: dict[str, list[dict]] = {}
        self.exports: dict[str, list[dict]] = {}
        self.fail_commands: dict[str, tuple[str, str]] = {}
        self.fail_read_addresses: set[int] = set()
        self.change_on_read: str | None = None
        self.changed = False
        self.add_region(0x100000, bytes(0x20020), "notepad.exe")
        self.add_region(0x200000, bytes(0x10000), "user32.dll")
        self.add_region(0x700000, bytes(0x10000), "ntdll.dll")
        self.add_region(0x800000, bytes(0x100), "stack")

    def add_region(self, base: int, raw: bytes, label: str, protect: str = "0x4"):
        self.memory_regions = [(b, data) for b, data in self.memory_regions if b != base]
        self.memory_regions.append((base, bytearray(raw)))
        self.pages = [page for page in self.pages if int(page["base"], 16) != base]
        self.pages.append({
            "base": f"0x{base:X}", "size": f"0x{len(raw):X}", "state": "0x1000",
            "protect": protect, "type": "0x20000", "info": label,
        })
        self.pages.sort(key=lambda page: int(page["base"], 16))

    def write(self, address: int, raw: bytes):
        for base, region in self.memory_regions:
            offset = address - base
            if 0 <= offset and offset + len(raw) <= len(region):
                region[offset:offset + len(raw)] = raw
                return
        raise AssertionError(f"unmapped write 0x{address:X}")

    def _module_for(self, address: int):
        for module in self.modules:
            base = int(module["base"], 16)
            size = int(module["size"], 16)
            if base <= address < base + size:
                return module
        return None

    def __call__(self, command: str, params: dict | None = None):
        self.calls.append((command, copy.deepcopy(params)))
        params = params or {}
        if command in self.fail_commands:
            code, message = self.fail_commands[command]
            return failure(code, message)
        if command == "get_debug_state":
            return ok({
                "state": self.state,
                "plugin_id": self.plugin_id,
                "target_active": True,
                "target_pid": self.target_pid,
                "target_image": self.target_image,
                "target_generation": self.target_generation,
                "event_seq": self.event_seq,
                "thread_id": "9",
                "last_event": {"name": "pause", "debug_event_code": "1",
                               "process_id": self.target_pid, "thread_id": "9"},
                "current": {"ip": self.current_ip, "module": self.current_module,
                            "module_path": self.current_path},
            })
        if command == "get_registers":
            return ok(dict(self.regs))
        if command == "get_modules":
            return ok({"modules": [{k: v for k, v in module.items() if k != "path"}
                                    for module in self.modules]})
        if command == "get_module_info":
            module = None
            if "addr" in params:
                module = self._module_for(int(str(params["addr"]), 16))
            elif "name" in params:
                matches = [item for item in self.modules
                           if item["name"].casefold() == str(params["name"]).casefold()]
                module = matches[0] if matches else None
            return ok(dict(module)) if module else failure("NOT_FOUND", "module not found")
        if command == "get_memory_map":
            return ok({"pages": copy.deepcopy(self.pages)})
        if command == "read_memory":
            address = int(str(params["addr"]), 16)
            size = int(str(params["size"]), 0)
            if address in self.fail_read_addresses:
                return failure("READ_FAILED", "simulated read failure")
            if self.change_on_read and not self.changed:
                self.changed = True
                if self.change_on_read == "event":
                    self.event_seq = str(int(self.event_seq) + 1)
                elif self.change_on_read == "generation":
                    self.target_generation = str(int(self.target_generation) + 1)
            for base, region in self.memory_regions:
                offset = address - base
                if 0 <= offset and offset + size <= len(region):
                    return ok({"addr": f"0x{address:X}", "size": f"0x{size:X}",
                               "data": bytes(region[offset:offset + size]).hex().upper()})
            return failure("READ_FAILED", "unmapped memory")
        if command == "disassemble":
            return ok({"instructions": copy.deepcopy(self.instructions)})
        if command == "get_function_info":
            return ok(copy.deepcopy(self.function))
        if command == "get_xrefs":
            return ok({"xrefs": []})
        if command == "get_label":
            address = str(params["addr"])
            return ok({"addr": address, "label": self.labels.get(address, ""),
                       "ok": address in self.labels})
        if command == "get_comment":
            return ok({"addr": params["addr"], "comment": "", "ok": False})
        if command == "get_symbols":
            return ok({"symbols": copy.deepcopy(self.symbols.get(str(params["module_base"]), []))})
        if command == "enum_imports":
            base = str(params.get("addr"))
            values = copy.deepcopy(self.imports.get(base, []))
            return ok({"module_base": base, "count": len(values), "imports": values})
        if command == "enum_exports":
            base = str(params.get("addr"))
            values = copy.deepcopy(self.exports.get(base, []))
            return ok({"module_base": base, "count": len(values), "exports": values})
        if command == "get_threads":
            return ok({"threads": [], "current_thread": "9"})
        if command == "get_breakpoints":
            return ok([])
        if command == "get_call_stack":
            return ok({"callstack": [], "total": 0})
        return failure("UNKNOWN_METHOD", command)


class StructuredFactAndEvidenceTests(unittest.TestCase):
    def test_misleading_display_text_cannot_override_structured_facts(self):
        bridge = AnalysisBridge()
        bridge.labels["0x200100"] = "user32.SendMessageW"
        bridge.instructions = [
            instruction(0x100000, "call", display="mov eax, 1", call=True, target=0x200100),
            instruction(0x100001, "mov", display="call 0xDEADBEEF"),
            instruction(0x100002, "ret", display="nop"),
            instruction(0x100003, "jmp", display="", branch=True, target=0x100020),
            instruction(0x100004, "mov", display="", immediate={"value": "0x110000", "size": "0x8"}),
        ]
        bridge.write(0x110000, b"https://example.test\x00" + bytes(512 - 21))

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(len(result["data"]["calls"]), 1)
        self.assertEqual(result["data"]["calls"][0]["target"]["address"], "0x200100")
        self.assertEqual(result["data"]["calls"][0]["target"]["name"], "user32.SendMessageW")
        self.assertEqual(result["data"]["returns"], [{"addr": "0x100002", "mnemonic": "ret"}])
        self.assertEqual(result["data"]["branches"][0]["target"], "0x100020")
        categories = [signal["category"] for signal in result["signals"]]
        self.assertIn("user_interface", categories)
        self.assertNotIn("network", [signal["category"] for signal in result["signals"]
                                     if signal["rule_id"].startswith("api.")])
        self.assertTrue(any(item["ref"] == "0x110000" for item in result["data"]["string_refs"]))
        serialized = json.dumps(result).casefold()
        for forbidden in ("suspicious", "malware", "behavior"):
            self.assertNotIn(forbidden, serialized)

    def test_target_resolver_failure_is_partial_and_preserves_address(self):
        bridge = AnalysisBridge()
        bridge.instructions = [instruction(0x100000, "call", call=True, target=0x200100)]
        bridge.fail_commands["get_label"] = ("TRANSPORT_ERROR", "labels unavailable")
        bridge.fail_commands["get_symbols"] = ("TRANSPORT_ERROR", "symbols unavailable")

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["limitations"]["partial"])
        self.assertEqual(result["data"]["calls"][0]["target"]["address"], "0x200100")
        self.assertTrue(result["data"]["calls"][0]["target"]["resolution_errors"])
        self.assertTrue(any(source.startswith("get_label:0x200100") for source in
                            result["limitations"]["failed_sources"]))

    def test_required_disassembly_failure_and_malformed_facts_are_typed(self):
        bridge = AnalysisBridge()
        bridge.fail_commands["disassemble"] = ("SOURCE_FAILED", "decoder failed")
        failed = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["error"]["code"], "SOURCE_FAILED")

        bridge = AnalysisBridge()
        bridge.instructions = [{"address": "0x100000", "instruction": "call 0x200100"}]
        malformed = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
        self.assertFalse(malformed["ok"])
        self.assertEqual(malformed["error"]["code"], "INVALID_RESPONSE")

    def test_current_call_args_uses_structured_call_and_target(self):
        bridge = AnalysisBridge()
        bridge.current_ip = "0x100000"
        bridge.current_module = "notepad.exe"
        bridge.current_path = r"C:\Windows\System32\notepad.exe"
        bridge.regs["rip"] = bridge.current_ip
        bridge.labels["0x200100"] = "SendMessageW"
        bridge.instructions = [instruction(0x100000, "call", display="nop", call=True, target=0x200100)]

        result = execute_agent_tool("current_call_args", {"stack_args": "0"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["data"]["is_call_site"])
        self.assertEqual(result["data"]["call_target"]["value"], "0x200100")
        self.assertEqual(result["data"]["call_target"]["name"], "SendMessageW")

    def test_indirect_targets_and_lea_use_operand_memory_facts(self):
        bridge = AnalysisBridge()
        bridge.labels.update({"0x200100": "SendMessageW", "0x200200": "send"})
        memory_read = {
            "method": "DbgMemRead", "width": "0x8", "available": True,
            "scalar_available": True, "scalar_value": "0x200100", "byte_order": "little",
        }
        bridge.instructions = [
            instruction(
                0x100000, "call", display="totally unrelated", call=True,
                operands=[{"index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                           "constant": "0x0", "effective_address": "0x101000", "read": memory_read}],
                memory={"expression": "[rax]", "displacement_or_address": "0x0", "size": "0x8",
                        "has_displacement_metadata": False, "effective_address": "0x101000",
                        "read": memory_read},
            ),
            instruction(
                0x100001, "call", call=True,
                operands=[{"index": 0, "type": "normal", "text": "rax", "segment": "default",
                           "constant": "0x0", "value": "0x200200"}],
            ),
            instruction(
                0x100002, "lea",
                operands=[{"index": 0, "type": "memory", "text": "[rcx+8]", "segment": "default",
                           "constant": "0x8", "effective_address": "0x101100", "read": memory_read}],
                memory={"expression": "[rcx+8]", "displacement_or_address": "0x8", "size": "0x8",
                        "has_displacement_metadata": True, "effective_address": "0x101100",
                        "read": memory_read},
            ),
        ]

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["calls"][0]["target"]["address"], "0x200100")
        self.assertEqual(result["data"]["calls"][0]["target"]["method"], "operand_memory_scalar")
        self.assertNotEqual(result["data"]["calls"][0]["target"]["address"], "0x101000")
        self.assertEqual(result["data"]["calls"][1]["target"]["address"], "0x200200")
        lea = result["data"]["disasm"][2]["memory"]
        self.assertEqual(lea["instruction_access"], "address_calculation")
        self.assertIn("LEA does not dereference", lea["limitation"])
        self.assertFalse(any(command == "evaluate" for command, _ in bridge.calls))

    def test_exact_api_and_rwx_rules_are_limited_signals(self):
        bridge = AnalysisBridge()
        bridge.imports["0x100000"] = [
            {"name": "SendMessageW", "iat_va": "0x101000"},
            {"name": "send", "iat_va": "0x101008"},
            {"name": "__imp__send@16", "iat_va": "0x101010"},
        ]
        bridge.pages[0]["protect"] = "0x40"

        result = execute_agent_tool(
            "module_summary", {"module": "notepad.exe", "count": "10"}, bridge
        )

        self.assertTrue(result["ok"], result)
        api_signals = [signal for signal in result["signals"] if signal["rule_id"].startswith("api.")]
        by_name = {signal["evidence"]["api_name"]: signal["category"] for signal in api_signals}
        self.assertEqual(by_name["SendMessageW"], "user_interface")
        self.assertEqual(by_name["send"], "network")
        self.assertEqual(by_name["__imp__send@16"], "network")
        self.assertTrue(any(signal["rule_id"] == "memory.permission.rwx" for signal in result["signals"]))
        for signal in result["signals"]:
            self.assertTrue({"rule_id", "category", "match_method", "evidence", "limitations"}
                            <= set(signal))
        self.assertEqual(result["data"]["findings"], [])
        for forbidden in ("suspicious", "malware", "behavior"):
            self.assertNotIn(forbidden, json.dumps(result).casefold())


class IdentityAndCoverageTests(unittest.TestCase):
    def test_status_separates_target_current_module_and_event(self):
        bridge = AnalysisBridge()

        result = execute_agent_tool("status", {}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["target"], {
            "pid": "1111", "image": bridge.target_image, "generation": "4",
        })
        self.assertEqual(result["data"]["current"]["module"], "ntdll.dll")
        self.assertEqual(result["data"]["current"]["base"], "0x700000")
        self.assertEqual(result["data"]["current"]["rva"], "0x123")
        self.assertEqual(result["data"]["event"]["seq"], "20")

    def test_default_module_summary_explicitly_uses_current_not_target_image(self):
        bridge = AnalysisBridge()

        result = execute_agent_tool("module_summary", {"count": "1"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["module"]["name"], "ntdll.dll")
        self.assertEqual(result["data"]["module"]["selection"], "current_ip")
        self.assertTrue(result["data"]["module"]["defaulted_to_current_module"])
        self.assertTrue(result["context"]["target_image"].endswith("notepad.exe"))

    def test_module_base_scans_real_size_ascii_utf16_and_long_cross_chunk_strings(self):
        bridge = AnalysisBridge()
        cross = b"CROSS-BOUNDARY-ASCII\x00"
        bridge.write(0x100000 + MAX_MEMORY_CHUNK - 3, cross)
        wide = "WIDE-BOUNDARY".encode("utf-16-le") + b"\x00\x00"
        bridge.write(0x100000 + MAX_MEMORY_CHUNK + 40, wide)
        long_text = b"L" * 700 + b"\x00"
        bridge.write(0x100000 + MAX_MEMORY_CHUNK * 2 - 680, long_text)

        result = execute_agent_tool(
            "strings", {"module": "0x100000", "min_length": "4", "count": "100"}, bridge
        )

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["module"]["size"], "0x20020")
        records = result["data"]["strings"]
        self.assertTrue(any(item["text"].startswith("CROSS-BOUNDARY") and item["encoding"] == "ascii"
                            for item in records))
        self.assertTrue(any(item["text"] == "WIDE-BOUNDARY" and item["encoding"] == "utf-16-le"
                            for item in records))
        long_record = next(item for item in records if item["encoding"] == "ascii" and item["length"] == 700)
        self.assertEqual(long_record["byte_length"], 700)
        self.assertTrue(long_record["text_truncated"])
        keys = {(item["addr"], item["encoding"], item["byte_length"]) for item in records}
        self.assertEqual(len(keys), len(records))
        read_addresses = [int(params["addr"], 16) for command, params in bridge.calls
                          if command == "read_memory" and params]
        self.assertIn(0x100000 + MAX_MEMORY_CHUNK, read_addresses)
        self.assertIn(0x100000 + MAX_MEMORY_CHUNK * 2, read_addresses)
        self.assertTrue(result["data"]["coverage"]["complete"])

    def test_explicit_range_requires_size_and_module_name_is_exact_unique(self):
        bridge = AnalysisBridge()
        missing = execute_agent_tool("strings", {"addr": "0x100000"}, bridge)
        self.assertFalse(missing["ok"])
        self.assertEqual(missing["error"]["code"], "MISSING_PARAM")

        substring = execute_agent_tool("strings", {"module": "note", "count": "1"}, bridge)
        self.assertFalse(substring["ok"])
        self.assertEqual(substring["error"]["code"], "NOT_FOUND")

        bridge.modules.append({"base": "0x900000", "size": "0x1000", "name": "notepad.exe",
                               "path": r"C:\other\notepad.exe"})
        ambiguous = execute_agent_tool("strings", {"module": "notepad.exe", "count": "1"}, bridge)
        self.assertFalse(ambiguous["ok"])
        self.assertEqual(ambiguous["error"]["code"], "AMBIGUOUS_MODULE")

    def test_empty_partial_and_total_read_failures_are_distinct(self):
        bridge = AnalysisBridge()
        empty = execute_agent_tool(
            "strings", {"addr": "0x100000", "size": "0x20020", "count": "10"}, bridge
        )
        self.assertTrue(empty["ok"], empty)
        self.assertEqual(empty["data"]["strings"], [])
        self.assertTrue(empty["data"]["coverage"]["complete"])

        bridge = AnalysisBridge()
        bridge.write(0x100100, b"FIRST-CHUNK\x00")
        bridge.fail_read_addresses.add(0x100000 + MAX_MEMORY_CHUNK)
        partial = execute_agent_tool(
            "strings", {"addr": "0x100000", "size": "0x20020", "count": "10"}, bridge
        )
        self.assertTrue(partial["ok"], partial)
        self.assertTrue(partial["limitations"]["partial"])
        self.assertFalse(partial["data"]["coverage"]["complete"])
        self.assertTrue(any(item["text"] == "FIRST-CHUNK" for item in partial["data"]["strings"]))

        bridge = AnalysisBridge()
        bridge.fail_read_addresses.update({0x100000, 0x110000, 0x120000})
        total = execute_agent_tool(
            "strings", {"addr": "0x100000", "size": "0x20020", "count": "10"}, bridge
        )
        self.assertFalse(total["ok"])
        self.assertEqual(total["error"]["code"], "READ_FAILED")

    def test_long_scan_rejects_generation_or_event_change(self):
        for field in ("event", "generation"):
            with self.subTest(field=field):
                bridge = AnalysisBridge()
                bridge.change_on_read = field
                result = execute_agent_tool(
                    "strings", {"addr": "0x100000", "size": "0x20020"}, bridge
                )
                self.assertFalse(result["ok"])
                self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")

    def test_memory_map_failure_and_no_readable_ranges_are_typed(self):
        bridge = AnalysisBridge()
        bridge.fail_commands["get_memory_map"] = ("SOURCE_FAILED", "map unavailable")
        failed = execute_agent_tool("search", {"find": "bytes", "pattern": "90"}, bridge)
        self.assertFalse(failed["ok"])
        self.assertEqual(failed["error"]["code"], "SOURCE_FAILED")

        bridge = AnalysisBridge()
        for page in bridge.pages:
            page["protect"] = "0x1"
        empty_map = execute_agent_tool("search", {"find": "bytes", "pattern": "90"}, bridge)
        self.assertFalse(empty_map["ok"])
        self.assertEqual(empty_map["error"]["code"], "NO_READABLE_RANGES")

        bridge = AnalysisBridge()
        del bridge.pages[0]["protect"]
        malformed = execute_agent_tool("search", {"find": "bytes", "pattern": "90"}, bridge)
        self.assertFalse(malformed["ok"])
        self.assertEqual(malformed["error"]["code"], "INVALID_RESPONSE")

    def test_search_discards_results_when_event_changes(self):
        bridge = AnalysisBridge()
        bridge.change_on_read = "event"
        result = execute_agent_tool("search", {"find": "bytes", "pattern": "00"}, bridge)
        self.assertFalse(result["ok"])
        self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")


class CursorAndPaginationTests(unittest.TestCase):
    def _collect_pages(self, tool: str, base_args: dict, bridge: AnalysisBridge):
        items = []
        cursor = None
        for _ in range(50):
            args = dict(base_args)
            if cursor:
                args["cursor"] = cursor
            result = execute_agent_tool(tool, args, bridge)
            self.assertTrue(result["ok"], result)
            key = "matches" if tool == "search" else "strings"
            items.extend(result["data"][key])
            cursor = result["limitations"]["cursor"]
            self.assertEqual(result["limitations"]["has_more"], cursor is not None)
            if not cursor:
                return items
        self.fail("pagination did not terminate")

    def test_overlapping_byte_matches_paginate_without_duplicates_or_omissions(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x300000, b"AAAAA", "fixture")
        one_shot = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "414141", "count": "100"}, bridge
        )
        self.assertTrue(one_shot["ok"], one_shot)
        expected = [item["addr"] for item in one_shot["data"]["matches"]]
        self.assertEqual(expected, ["0x300000", "0x300001", "0x300002"])

        paged = self._collect_pages(
            "search", {"find": "bytes", "pattern": "414141", "count": "1"}, bridge
        )
        self.assertEqual([item["addr"] for item in paged], expected)

    def test_exact_count_does_not_create_a_false_cursor(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x300000, b"AAA", "fixture")
        result = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "41", "count": "3"}, bridge
        )
        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["count"], 3)
        self.assertFalse(result["limitations"]["has_more"])
        self.assertIsNone(result["limitations"]["cursor"])

    def test_ascii_and_utf16_string_pages_equal_one_shot(self):
        bridge = AnalysisBridge()
        raw = bytearray(256)
        raw[0:6] = b"ALPHA\x00"
        second = b"BETA-LONG\x00"
        raw[20:20 + len(second)] = second
        wide = "GAMMA".encode("utf-16-le") + b"\x00\x00"
        raw[60:60 + len(wide)] = wide
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x400000, bytes(raw), "strings")

        one_shot = execute_agent_tool(
            "strings", {"addr": "0x400000", "size": "256", "count": "100"}, bridge
        )
        self.assertTrue(one_shot["ok"], one_shot)
        expected = [(item["addr"], item["encoding"], item["byte_length"])
                    for item in one_shot["data"]["strings"]]
        self.assertIn("ascii", {item[1] for item in expected})
        self.assertIn("utf-16-le", {item[1] for item in expected})

        paged = self._collect_pages(
            "strings", {"addr": "0x400000", "size": "256", "count": "1"}, bridge
        )
        actual = [(item["addr"], item["encoding"], item["byte_length"]) for item in paged]
        self.assertEqual(actual, expected)
        self.assertEqual(len(actual), len(set(actual)))

    def test_cursor_rejects_damage_and_each_bound_field_mismatch(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x300000, b"AAAAA", "fixture")
        args = {"find": "bytes", "pattern": "41", "count": "1"}
        first = execute_agent_tool("search", args, bridge)
        self.assertTrue(first["ok"], first)
        cursor = first["limitations"]["cursor"]
        self.assertIsNotNone(cursor)

        replacement = "0" if cursor[-1] != "0" else "1"
        damaged = execute_agent_tool("search", {**args, "cursor": cursor[:-1] + replacement}, bridge)
        self.assertFalse(damaged["ok"])
        self.assertEqual(damaged["error"]["code"], "INVALID_CURSOR")

        payload = _decode_analysis_cursor(cursor)
        self.assertIsNotNone(payload)
        assert payload is not None
        for field in _CURSOR_BINDING_FIELDS:
            with self.subTest(field=field):
                binding = {key: copy.deepcopy(payload[key]) for key in _CURSOR_BINDING_FIELDS}
                if field == "scope":
                    binding[field] = {"kind": "different"}
                elif field == "encodings":
                    binding[field] = [*binding[field], "different"]
                else:
                    binding[field] = str(binding[field]) + "-different"
                mismatched = _encode_analysis_cursor(binding, payload["resume"], payload["last_key"])
                result = execute_agent_tool("search", {**args, "cursor": mismatched}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_CURSOR")

    def test_cursor_rejects_live_target_event_and_range_changes(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x300000, b"AAAAA", "fixture")
        args = {"find": "bytes", "pattern": "41", "count": "1"}

        for mutation in ("event", "pid", "generation", "range"):
            with self.subTest(mutation=mutation):
                local = copy.deepcopy(bridge)
                first = execute_agent_tool("search", args, local)
                cursor = first["limitations"]["cursor"]
                if mutation == "event":
                    local.event_seq = "21"
                elif mutation == "pid":
                    local.target_pid = "2222"
                elif mutation == "generation":
                    local.target_generation = "5"
                else:
                    local.pages[0]["size"] = "0x4"
                result = execute_agent_tool("search", {**args, "cursor": cursor}, local)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_CURSOR")


if __name__ == "__main__":
    unittest.main()
