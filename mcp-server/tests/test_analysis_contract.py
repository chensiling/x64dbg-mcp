from __future__ import annotations

import copy
import json
import random
import sys
import unittest
from pathlib import Path
from unittest.mock import patch


SERVER_ROOT = Path(__file__).resolve().parents[1]
if str(SERVER_ROOT) not in sys.path:
    sys.path.insert(0, str(SERVER_ROOT))

from agent_tools import execute_agent_tool  # noqa: E402
from agent_tools.common import (  # noqa: E402
    MAX_MEMORY_CHUNK,
    _CURSOR_BINDING_FIELDS,
    _breakpoints_response_checked,
    _call_stack_response_checked,
    _decode_analysis_cursor,
    _debug_context_payload_checked,
    _disassembly_response_checked,
    _encode_analysis_cursor,
    _exact_comment_checked,
    _exact_label_checked,
    _function_info_response_checked,
    _instruction_fact_error,
    _instruction_is_return,
    _memory_map_pages_checked,
    _module_bound_collection_checked,
    _module_info_data_checked,
    _module_list_checked,
    _read_memory_bytes_checked,
    _registers_response_checked,
    _stop_reason,
    _symbols_response_checked,
    _threads_response_checked,
    _xrefs_response_checked,
)


def ok(data):
    return {"ok": True, "data": data, "error": None}


def failure(code: str, message: str, data=None):
    return {"ok": False, "data": data, "error": {"code": code, "message": message}}


def string_record_signature(item):
    return tuple(item.get(field) for field in (
        "addr", "text", "encoding", "byte_length", "alignment", "ambiguous",
        "overlap_group", "limitation", "finalization_order",
    ))


def x64_register_dump(*, rip: str, rsp: str, rcx: str = "0x0", rdx: str = "0x0",
                      r8: str = "0x0", r9: str = "0x0"):
    registers = {
        name: "0x0" for name in (
            "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
            "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
        )
    }
    registers.update({
        "rip": rip,
        "rsp": rsp,
        "rcx": rcx,
        "rdx": rdx,
        "r8": r8,
        "r9": r9,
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


def thread_record(*, number: str = "0x7", thread_id: str = "0x9",
                  cip: str = "0x700123"):
    return {
        "number": number,
        "thread_id": thread_id,
        "handle": "0x44",
        "start_addr": "0x100000",
        "local_base": "0x800000",
        "name": "main",
        "cip": cip,
        "suspend_count": "0x0",
        "priority": "0x8",
        "wait_reason": "0x0",
    }


def breakpoint_record(*, address: str = "0x700123"):
    return {
        "address": address,
        "enabled": True,
        "active": True,
        "singleshoot": False,
        "name": "entry",
        "module": "ntdll.dll",
        "slot": "0x0",
        "type_ex": "0x0",
        "hw_size": "0x0",
        "hit_count": "0x0",
        "fast_resume": False,
        "silent": False,
        "break_condition": "",
        "log_text": "",
        "log_condition": "",
        "command_text": "",
        "command_condition": "",
        "type": "normal",
    }


def stack_details(address: str):
    return {"address": address, "display": address}


def stack_frame(*, stack_words: int = 0):
    words = []
    for index in range(stack_words):
        address = f"0x{0x800000 + index * 8:X}"
        value = f"0x{0x100000 + index:X}"
        words.append({
            "addr": address,
            "value": value,
            "ok": True,
            "details": stack_details(value),
        })
    return {
        "addr": "0x800000",
        "from": "0x100000",
        "to": "0x100001",
        "index": 0,
        "current": True,
        "stack_addr": "0x800000",
        "return_to": "0x100001",
        "from_details": stack_details("0x100000"),
        "to_details": stack_details("0x100001"),
        "stack_words": words,
    }


def with_unknown(value, *path):
    cloned = copy.deepcopy(value)
    target = cloned
    for component in path:
        target = target[component]
    target["unexpected"] = "forged"
    return cloned


def instruction(address: int, mnemonic: str, *, display: str = "", call: bool = False,
                branch: bool = False, target: int | None = None, operands=None,
                immediate=None, memory=None, decoded: bool = True):
    address_text = f"{address:016X}"
    address_hex = f"0x{address:X}"
    instruction_text = display
    raw = "C3" if mnemonic.casefold() in {"ret", "retn", "retf"} else "90"
    return {
        "address": address_hex,
        "address_text": address_text,
        "display": address_text,
        "symbol_details": {
            "address": address_hex,
            "address_text": address_text,
            "display": address_text,
        },
        "instruction": instruction_text,
        "mnemonic": mnemonic,
        "mnemonic_source": "instruction_text_after_prefixes",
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
        "bytes": raw,
        "bytes_text": raw,
        "line": f"{address_text}  {raw}  {instruction_text}",
    }


def import_record(module_base: int, iat_rva: int, name: str, *, ordinal: int = 0):
    return {
        "iat_rva": f"0x{iat_rva:X}",
        "iat_va": f"0x{module_base + iat_rva:X}",
        "ordinal": f"0x{ordinal:X}",
        "name": name,
        "undecorated_name": name,
    }


def export_record(module_base: int, rva: int, name: str, *, ordinal: int = 0,
                  forwarded: bool = False, forward_name: str = ""):
    return {
        "ordinal": f"0x{ordinal:X}",
        "rva": f"0x{rva:X}",
        "va": f"0x{module_base + rva:X}",
        "forwarded": forwarded,
        "forward_name": forward_name,
        "name": name,
        "undecorated_name": name,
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
        self.regs = x64_register_dump(
            rip=self.current_ip,
            rsp="0x800000",
            rcx="0x1",
            rdx="0x2",
            r8="0x3",
            r9="0x4",
        )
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
        self.xrefs: list[dict] = []
        self.threads = [thread_record()]
        self.current_thread = "0x0"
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
            active = self.state in {"paused", "running"}
            data = {
                "state": self.state,
                "plugin_id": self.plugin_id,
                "target_active": active,
                "target_pid": self.target_pid if active else None,
                "target_image": self.target_image if active else None,
                "target_generation": self.target_generation,
                "event_seq": self.event_seq,
                "thread_id": "9" if active else None,
                "last_event": {"name": "paused", "debug_event_code": "0",
                               "process_id": self.target_pid, "thread_id": "9"},
            }
            if self.state == "paused" and self.current_ip is not None:
                data["current"] = {
                    "ip": self.current_ip,
                    "module": self.current_module,
                    "module_path": self.current_path,
                }
            return ok(data)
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
                elif self.change_on_read == "state":
                    self.state = "running"
                elif self.change_on_read == "image":
                    self.target_image = r"C:\Temp\replacement.exe"
            for base, region in self.memory_regions:
                offset = address - base
                if 0 <= offset and offset + size <= len(region):
                    return ok({"addr": f"0x{address:X}", "size": f"0x{size:X}",
                               "data": bytes(region[offset:offset + size]).hex().upper()})
            return failure("READ_FAILED", "unmapped memory")
        if command == "disassemble":
            return ok({
                "address": str(params["addr"]),
                "count": f"0x{int(str(params['count']), 0):X}",
                "text": "",
                "instructions": copy.deepcopy(self.instructions),
            })
        if command == "get_function_info":
            return ok(copy.deepcopy(self.function))
        if command == "get_xrefs":
            return ok({"addr": str(params["addr"]), "count": f"0x{len(self.xrefs):X}",
                       "xrefs": copy.deepcopy(self.xrefs)})
        if command == "get_label":
            address = str(params["addr"])
            return ok({"addr": address, "label": self.labels.get(address, ""),
                       "ok": address in self.labels})
        if command == "get_comment":
            return ok({"addr": str(params["addr"]), "comment": "", "ok": False})
        if command == "get_symbols":
            module_base = str(params["module_base"])
            return ok({"module_base": module_base,
                       "symbols": copy.deepcopy(self.symbols.get(module_base, []))})
        if command == "enum_imports":
            base = str(params.get("addr"))
            values = copy.deepcopy(self.imports.get(base, []))
            module = self._module_for(int(base, 16))
            return ok({"module": module["name"] if module else "", "module_base": base,
                       "count": len(values), "imports": values})
        if command == "enum_exports":
            base = str(params.get("addr"))
            values = copy.deepcopy(self.exports.get(base, []))
            module = self._module_for(int(base, 16))
            return ok({"module": module["name"] if module else "", "module_base": base,
                       "count": len(values), "exports": values})
        if command == "get_threads":
            return ok({"threads": copy.deepcopy(self.threads),
                       "current_thread": self.current_thread})
        if command == "get_breakpoints":
            return ok([])
        if command == "get_call_stack":
            words = min(int(str(params.get("stack_words", "4")), 0), 16)
            return ok({"callstack": [], "total": 0, "stack_words": f"0x{words:X}"})
        return failure("UNKNOWN_METHOD", command)


class MutatingAnalysisBridge(AnalysisBridge):
    def __init__(self, mutators):
        super().__init__()
        self.mutators = mutators

    def __call__(self, command: str, params: dict | None = None):
        result = super().__call__(command, params)
        mutator = self.mutators.get(command)
        return mutator(copy.deepcopy(result), copy.deepcopy(params or {})) if mutator else result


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
        self.assertTrue(any(item["string_address"] == "0x110000"
                            and item["instruction_address"] == "0x100004"
                            for item in result["data"]["string_refs"]))
        url_signal = next(signal for signal in result["signals"]
                          if signal["rule_id"] == "string.url.scheme")
        self.assertEqual(url_signal["evidence"]["address"], "0x110000")
        self.assertEqual(url_signal["evidence"]["string_address"], "0x110000")
        self.assertEqual(url_signal["evidence"]["instruction_address"], "0x100004")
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

    def test_exact_resolver_rejects_unbound_or_malformed_optional_sources(self):
        target = "0x200100"

        def replace(command, payload):
            parameter = "module_base" if command == "get_symbols" else "addr"
            expected = "0x200000" if command == "get_symbols" else target

            def mutate(result, params):
                return ok(copy.deepcopy(payload)) if str(params.get(parameter)) == expected else result

            return mutate

        valid_symbol = {
            "address": target, "undecorated": "send", "type": "symbol",
        }
        cases = [
            ("label-wrong-address", "get_label",
             {"addr": "0xDEADBEEF", "label": "send", "ok": True}),
            ("label-inner-false", "get_label",
             {"addr": target, "label": "send", "ok": False}),
            ("module-noncanonical-base", "get_module_info",
             {"base": "0X200000", "size": "0x10000", "name": "user32.dll", "path": "user32.dll"}),
            ("module-noncanonical-size", "get_module_info",
             {"base": "0x200000", "size": "0x010000", "name": "user32.dll", "path": "user32.dll"}),
            ("module-out-of-range", "get_module_info",
             {"base": "0x300000", "size": "0x10000", "name": "wrong.dll", "path": "wrong.dll"}),
            ("module-name-type", "get_module_info",
             {"base": "0x200000", "size": "0x10000", "name": 7, "path": "user32.dll"}),
            ("symbols-wrong-module", "get_symbols",
             {"module_base": "0x100000", "symbols": [valid_symbol]}),
            ("symbols-noncanonical-address", "get_symbols",
             {"module_base": "0x200000",
              "symbols": [{**valid_symbol, "address": "0X200100"}]}),
            ("symbols-name-type", "get_symbols",
             {"module_base": "0x200000",
              "symbols": [{**valid_symbol, "undecorated": 7}]}),
            ("symbols-type", "get_symbols",
             {"module_base": "0x200000",
              "symbols": [{**valid_symbol, "type": "unknown"}]}),
        ]
        for case, command, payload in cases:
            with self.subTest(case=case):
                bridge = MutatingAnalysisBridge({command: replace(command, payload)})
                bridge.instructions = [instruction(0x100000, "call", call=True, target=0x200100)]
                bridge.symbols["0x200000"] = [valid_symbol]

                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                resolved = result["data"]["calls"][0]["target"]
                self.assertEqual(resolved["address"], target)
                self.assertNotIn("name", resolved)
                self.assertTrue(any(item["code"] == "INVALID_RESPONSE"
                                    for item in resolved["resolution_errors"]))
                self.assertFalse(any(signal["rule_id"].startswith("api.")
                                     for signal in result["signals"]))

    def test_exact_symbol_resolution_accepts_bound_producer_facts(self):
        def normalized_label_miss(result, params):
            return failure(
                "COMMAND_FAILED", "Bridge command failed",
                {"addr": str(params["addr"]), "label": "", "ok": False},
            )

        for case, bridge in (
                ("direct-inner-miss", AnalysisBridge()),
                ("normalized-outer-miss",
                 MutatingAnalysisBridge({"get_label": normalized_label_miss}))):
            with self.subTest(case=case):
                bridge.instructions = [instruction(0x100000, "call", call=True, target=0x200100)]
                bridge.symbols["0x200000"] = [{
                    "address": "0x200100", "undecorated": "send", "type": "symbol",
                }]

                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertIn(
                    "get_xrefs:0x100000:EMPTY_UNVERIFIED",
                    result["limitations"]["failed_sources"],
                )
                self.assertEqual(result["data"]["calls"][0]["target"]["name"], "send")
                self.assertTrue(any(signal["rule_id"] == "api.network.socket"
                                    for signal in result["signals"]))

    def test_current_call_args_uses_the_same_bound_exact_resolver(self):
        target = "0x200100"

        def malformed_label(result, params):
            if str(params.get("addr")) == target:
                return ok({"addr": "0xDEADBEEF", "label": "send", "ok": True})
            return result

        bridge = MutatingAnalysisBridge({"get_label": malformed_label})
        bridge.current_ip = "0x100000"
        bridge.regs["rip"] = bridge.current_ip
        bridge.instructions = [instruction(0x100000, "call", call=True, target=0x200100)]

        result = execute_agent_tool("current_call_args", {"stack_args": "0"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["limitations"]["partial"])
        resolved = result["data"]["call_target"]
        self.assertEqual(resolved["value"], target)
        self.assertNotIn("name", resolved)
        self.assertTrue(any(item["code"] == "INVALID_RESPONSE"
                            for item in resolved["resolution_errors"]))
        self.assertFalse(any(signal["rule_id"].startswith("api.") for signal in result["signals"]))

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

    def test_nested_memory_fact_invariants_are_required(self):
        bridge = AnalysisBridge()
        invalid_read = {
            "method": "DbgMemRead", "width": "0x8", "available": True,
            "scalar_available": True, "bytes": "0001020000000000", "byte_order": "little",
        }
        bridge.instructions = [instruction(
            0x100000,
            "call",
            call=True,
            operands=[{
                "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                "constant": "0x0", "effective_address": "0x101000", "read": invalid_read,
            }],
        )]

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
        self.assertIn("scalar", result["error"]["message"])

    def test_memory_scalar_must_be_available_and_match_little_endian_bytes(self):
        cases = [
            {
                "method": "DbgMemRead", "width": "0x8", "available": True,
                "scalar_available": True, "scalar_value": "0x200100", "byte_order": "little",
                "bytes": "0001020000000000",
            },
            {
                "method": "DbgMemRead", "width": "0x8", "available": True,
                "scalar_available": False, "bytes": "0001200000000000",
            },
        ]
        for index, invalid_read in enumerate(cases):
            with self.subTest(index=index):
                bridge = AnalysisBridge()
                bridge.instructions = [instruction(
                    0x100000,
                    "call",
                    call=True,
                    operands=[{
                        "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                        "constant": "0x0", "effective_address": "0x101000", "read": invalid_read,
                    }],
                )]
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

    def test_available_memory_read_cannot_carry_a_failure_limitation(self):
        bridge = AnalysisBridge()
        contradictory_read = {
            "method": "DbgMemRead", "width": "0x8", "available": True,
            "scalar_available": True, "scalar_value": "0x200100", "byte_order": "little",
            "bytes": "0001200000000000", "limitation": "read failed despite available=true",
        }
        bridge.instructions = [instruction(
            0x100000,
            "call",
            call=True,
            operands=[{
                "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                "constant": "0x0", "effective_address": "0x101000", "read": contradictory_read,
            }],
        )]

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
        self.assertIn("limitation", result["error"]["message"])

    def test_primary_and_top_level_memory_facts_must_be_identical(self):
        primary_read = {
            "method": "DbgMemRead", "width": "0x8", "available": True,
            "scalar_available": True, "scalar_value": "0x200100", "byte_order": "little",
            "bytes": "0001200000000000",
        }

        def build(top_read=None, *, operand_read=None, operand_address="0x101000",
                  top_address="0x101000", size="0x8", include_top=True):
            operand = {
                "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                "constant": "0x0", "effective_address": operand_address,
                "read": copy.deepcopy(operand_read if operand_read is not None else primary_read),
            }
            memory = {
                "expression": "[rax]", "displacement_or_address": "0x0", "size": size,
                "has_displacement_metadata": False, "effective_address": top_address,
                "read": copy.deepcopy(top_read if top_read is not None else primary_read),
            }
            return instruction(
                0x100000, "call", call=True, operands=[operand],
                **({"memory": memory} if include_top else {}),
            )

        scalar_mismatch = copy.deepcopy(primary_read)
        scalar_mismatch.update({"scalar_value": "0x200200", "bytes": "0002200000000000"})
        unavailable = {
            "method": "DbgMemRead", "width": "0x8", "available": False,
            "scalar_available": False, "limitation": "unavailable fixture",
        }
        narrow = {
            "method": "DbgMemRead", "width": "0x4", "available": True,
            "scalar_available": True, "scalar_value": "0x200100", "byte_order": "little",
            "bytes": "00012000",
        }
        cases = [
            build(scalar_mismatch),
            build(unavailable),
            build(top_address="0x102000"),
            build(operand_address="0X101000"),
            build(narrow, operand_read=narrow, size="0x8"),
            build(include_top=False),
        ]

        for index, invalid_instruction in enumerate(cases):
            with self.subTest(index=index):
                bridge = AnalysisBridge()
                bridge.instructions = [invalid_instruction]
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

    def test_top_only_and_zero_width_primary_memory_facts_are_valid(self):
        unavailable = {
            "method": "DbgMemRead", "width": "0x0", "available": False,
            "scalar_available": False,
            "limitation": "effective address is unavailable; value omitted",
        }
        top_only = instruction(
            0x100000,
            "mov",
            memory={
                "expression": "[metadata]", "displacement_or_address": "0x0",
                "size": "0x0", "has_displacement_metadata": True,
                "read": copy.deepcopy(unavailable),
            },
        )
        primary = {
            "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
            "constant": "0x0", "effective_address": "0x101000",
            "read": copy.deepcopy(unavailable),
        }
        matched_pair = instruction(
            0x100000,
            "mov",
            operands=[primary],
            memory={
                "expression": "[rax]", "displacement_or_address": "0x0",
                "size": "0x0", "has_displacement_metadata": False,
                "effective_address": "0x101000", "read": copy.deepcopy(unavailable),
            },
        )

        for case in (top_only, matched_pair):
            with self.subTest(shape="top-only" if case is top_only else "matched-width-zero"):
                bridge = AnalysisBridge()
                bridge.instructions = [case]
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertTrue(result["ok"], result)

    def test_additional_memory_read_evidence_is_rejected_and_cannot_forge_target(self):
        primary_read = {
            "method": "DbgMemRead", "width": "0x8", "available": False,
            "scalar_available": False, "limitation": "primary scalar unavailable",
        }
        forged_read = {
            "method": "DbgMemRead", "width": "0x8", "available": True,
            "scalar_available": True, "scalar_value": "0xDEADBEEF",
            "byte_order": "little", "bytes": "EFBEADDE00000000",
        }
        bridge = AnalysisBridge()
        bridge.instructions = [instruction(
            0x100000,
            "call",
            call=True,
            operands=[
                {
                    "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                    "constant": "0x0", "effective_address": "0x101000",
                    "read": copy.deepcopy(primary_read),
                },
                {
                    "index": 1, "type": "memory", "text": "[rbx]", "segment": "default",
                    "constant": "0x0", "effective_address": "0x102000",
                    "read": forged_read,
                },
            ],
            memory={
                "expression": "[rax]", "displacement_or_address": "0x0", "size": "0x8",
                "has_displacement_metadata": False, "effective_address": "0x101000",
                "read": copy.deepcopy(primary_read),
            },
        )]

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
        self.assertNotIn("0xDEADBEEF", json.dumps(result))

    def test_structured_hex_facts_require_canonical_spelling(self):
        scalar_read = {
            "method": "DbgMemRead", "width": "0x8", "available": True,
            "scalar_available": True, "scalar_value": "0x200100", "byte_order": "little",
            "bytes": "0001200000000000",
        }

        def normal_instruction():
            return instruction(
                0x100000,
                "call",
                call=True,
                operands=[{
                    "index": 0, "type": "normal", "text": "rax", "segment": "default",
                    "constant": "0x0", "value": "0x200100",
                }],
                immediate={"value": "0x200100", "size": "0x8"},
            )

        def memory_instruction(include_additional=False):
            operands = [{
                "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                "constant": "0x0", "effective_address": "0x101000",
                "read": copy.deepcopy(scalar_read),
            }]
            if include_additional:
                operands.append({
                    "index": 1, "type": "memory", "text": "[rbx]", "segment": "default",
                    "constant": "0x0", "effective_address": "0x102000",
                    "read": {
                        "method": "DbgMemRead", "width": "0x0", "available": False,
                        "scalar_available": False, "limitation": "additional width unavailable",
                    },
                })
            return instruction(
                0x100000,
                "call",
                call=True,
                operands=operands,
                memory={
                    "expression": "[rax]", "displacement_or_address": "0x0", "size": "0x8",
                    "has_displacement_metadata": False, "effective_address": "0x101000",
                    "read": copy.deepcopy(scalar_read),
                },
            )

        cases = []
        for field, value in (("address", "0X100000"), ("size", "0x01")):
            item = normal_instruction()
            item[field] = value
            cases.append((f"instruction.{field}", item))
        for field, value in (("constant", "0X0"), ("value", "0x0200100")):
            item = normal_instruction()
            item["operands"][0][field] = value
            cases.append((f"normal.{field}", item))
        for field, value in (("value", "0X200100"), ("size", "0x08")):
            item = normal_instruction()
            item["immediate"][field] = value
            cases.append((f"immediate.{field}", item))
        for field, value in (
                ("displacement_or_address", "0X0"),
                ("size", "0x08"),
                ("effective_address", "0x0101000")):
            item = memory_instruction()
            item["memory"][field] = value
            cases.append((f"memory.{field}", item))
        for path, field, value in (
                ("primary", "constant", "0x00"),
                ("primary", "effective_address", "0X101000"),
                ("primary.read", "width", "0x08")):
            item = memory_instruction()
            target = item["operands"][0]["read"] if path.endswith("read") else item["operands"][0]
            target[field] = value
            cases.append((f"{path}.{field}", item))
        item = memory_instruction()
        item["operands"][0]["read"]["scalar_value"] = "0x0200100"
        item["memory"]["read"]["scalar_value"] = "0x0200100"
        cases.append(("matching-primary-top.read.scalar_value", item))
        item = memory_instruction(include_additional=True)
        item["operands"][1]["effective_address"] = "0X102000"
        cases.append(("additional.effective_address", item))

        for field, invalid_instruction in cases:
            with self.subTest(field=field):
                bridge = AnalysisBridge()
                bridge.instructions = [invalid_instruction]
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertNotIn('"target": {', json.dumps(result))

    def test_memory_width_must_match_the_sdk_width_set(self):
        for width in (3, 5):
            with self.subTest(width=width):
                raw = (0x200100).to_bytes(width, "little")
                read = {
                    "method": "DbgMemRead", "width": f"0x{width:X}", "available": True,
                    "scalar_available": True, "scalar_value": "0x200100",
                    "byte_order": "little", "bytes": raw.hex().upper(),
                }
                bridge = AnalysisBridge()
                bridge.instructions = [instruction(
                    0x100000,
                    "call",
                    call=True,
                    operands=[{
                        "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                        "constant": "0x0", "effective_address": "0x101000",
                        "read": copy.deepcopy(read),
                    }],
                    memory={
                        "expression": "[rax]", "displacement_or_address": "0x0",
                        "size": f"0x{width:X}", "has_displacement_metadata": False,
                        "effective_address": "0x101000", "read": copy.deepcopy(read),
                    },
                )]

                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertNotIn('"target": {', json.dumps(result))

    def test_immediate_size_must_match_the_sdk_size_set(self):
        for size in (0, 3, 5):
            with self.subTest(size=size):
                bridge = AnalysisBridge()
                bridge.instructions = [instruction(
                    0x100000, "mov", immediate={"value": "0x110000", "size": f"0x{size:X}"},
                )]
                bridge.write(0x110000, b"https://invalid-immediate.example\x00" + bytes(480))

                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertEqual(result["signals"], [])

    def test_memory_read_response_is_bound_to_requested_address_and_size(self):
        base = 0xE60000
        raw = b"BOUND-READ\x00" + bytes(5)

        def mutation(case):
            def mutate(result, params):
                if result.get("ok") is not True:
                    return result
                if case == "missing-addr":
                    result["data"].pop("addr", None)
                elif case == "wrong-addr":
                    result["data"]["addr"] = "0xDEADBEEF"
                elif case == "noncanonical-addr":
                    result["data"]["addr"] = f"0X{int(str(params['addr']), 16):X}"
                elif case == "missing-size":
                    result["data"].pop("size", None)
                elif case == "wrong-size":
                    result["data"]["size"] = "0x1"
                elif case == "noncanonical-size":
                    result["data"]["size"] = f"0x0{int(str(params['size']), 10):X}"
                return result

            return mutate

        for case in (
                "missing-addr", "wrong-addr", "noncanonical-addr",
                "missing-size", "wrong-size", "noncanonical-size"):
            with self.subTest(case=case):
                bridge = MutatingAnalysisBridge({"read_memory": mutation(case)})
                bridge.memory_regions = []
                bridge.pages = []
                bridge.add_region(base, raw, "bound-read")

                result = execute_agent_tool(
                    "strings",
                    {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "10"},
                    bridge,
                )

                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertEqual(result["signals"], [])

    def test_unbound_optional_read_is_partial_and_cannot_supply_string_evidence(self):
        def wrong_read_address(result, params):
            if result.get("ok") is True and str(params.get("addr")) == "0x110000":
                result["data"]["addr"] = "0xDEADBEEF"
            return result

        bridge = MutatingAnalysisBridge({"read_memory": wrong_read_address})
        bridge.instructions = [instruction(
            0x100000, "mov", immediate={"value": "0x110000", "size": "0x8"},
        )]
        bridge.write(0x110000, b"https://foreign-bytes.example\x00" + bytes(480))

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["limitations"]["partial"])
        self.assertEqual(result["data"]["string_refs"], [])
        self.assertFalse(any(signal["rule_id"] == "string.url.scheme" for signal in result["signals"]))
        self.assertTrue(any("read_memory:string_probe:0x110000:INVALID_RESPONSE" in source
                            for source in result["limitations"]["failed_sources"]))

    def test_branch_target_availability_requires_both_canonical_equal_fields(self):
        cases = []
        residual = instruction(0x100000, "call", call=True)
        residual["branch_dest"] = "0x200100"
        cases.append(residual)
        missing_dest = instruction(0x100000, "call", call=True, target=0x200100)
        missing_dest.pop("branch_dest")
        cases.append(missing_dest)
        noncanonical = instruction(0x100000, "call", call=True, target=0x200100)
        noncanonical["branch_dest"] = "0X200100"
        cases.append(noncanonical)

        for index, invalid_instruction in enumerate(cases):
            with self.subTest(index=index):
                bridge = AnalysisBridge()
                bridge.instructions = [invalid_instruction]
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

    def test_undecoded_control_flags_do_not_authorize_call_return_or_trap(self):
        bridge = AnalysisBridge()
        undecoded_call = instruction(
            0x100000, "call", display="call 0x200100", call=True,
            target=0x200100, decoded=False,
        )
        undecoded_ret = instruction(0x100001, "ret", display="ret", decoded=False)
        bridge.instructions = [undecoded_call, undecoded_ret]

        analysis = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
        self.assertTrue(analysis["ok"], analysis)
        self.assertEqual(analysis["data"]["calls"], [])
        self.assertEqual(analysis["data"]["returns"], [])
        self.assertIsNone(analysis["data"]["disasm"][0]["call"])
        self.assertEqual(analysis["data"]["disasm"][0]["fact_confidence"], "unavailable")
        self.assertFalse(_instruction_is_return(undecoded_ret))

        bridge.instructions = [undecoded_call]
        bridge.current_ip = "0x100000"
        bridge.regs["rip"] = bridge.current_ip
        current = execute_agent_tool("current_call_args", {"stack_args": "0"}, bridge)
        self.assertTrue(current["ok"], current)
        self.assertFalse(current["data"]["is_call_site"])

        bridge.instructions = [instruction(0x100000, "int3", display="int3", decoded=False)]
        reason = _stop_reason(bridge, "paused", "0x100000")
        self.assertEqual(reason["type"], "unknown_paused")

    def test_step_out_does_not_execute_an_undecoded_ret(self):
        class StepOutBridge(AnalysisBridge):
            def __call__(self, command: str, params: dict | None = None):
                if command == "step_out":
                    self.calls.append((command, copy.deepcopy(params)))
                    self.regs["rip"] = "0x100000"
                    return ok({"state": "paused"})
                if command == "step_in":
                    self.calls.append((command, copy.deepcopy(params)))
                    return ok({"state": "paused"})
                return super().__call__(command, params)

        bridge = StepOutBridge()
        bridge.instructions = [instruction(0x100000, "ret", display="ret", decoded=False)]

        result = execute_agent_tool("step_out", {"include_disasm": False}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertFalse(result["data"]["stopped_at_ret"])
        self.assertFalse(result["data"]["executed_ret"])
        self.assertEqual(sum(command == "step_out" for command, _ in bridge.calls), 1)
        self.assertEqual(sum(command == "step_in" for command, _ in bridge.calls), 0)

    def test_analyze_function_reuses_one_validated_xref_payload(self):
        class AlternatingXrefBridge(AnalysisBridge):
            def __init__(self):
                super().__init__()
                self.xref_calls = 0

            def __call__(self, command: str, params: dict | None = None):
                if command == "get_xrefs":
                    self.calls.append((command, copy.deepcopy(params)))
                    self.xref_calls += 1
                    if self.xref_calls == 1:
                        return ok({"addr": str(params["addr"]), "count": "0x1",
                                   "xrefs": [{"addr": "0x100010", "type": "call"}]})
                    return failure("TRANSIENT_FAILURE", "second xref call must not happen")
                return super().__call__(command, params)

        bridge = AlternatingXrefBridge()
        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(bridge.xref_calls, 1)
        self.assertEqual(result["data"]["xrefs"][0]["addr"], "0x100010")

    def test_optional_malformed_and_read_sources_preserve_code_and_message(self):
        class MalformedXrefBridge(AnalysisBridge):
            def __call__(self, command: str, params: dict | None = None):
                if command == "get_xrefs":
                    self.calls.append((command, copy.deepcopy(params)))
                    return ok({"xrefs": "not-a-list"})
                return super().__call__(command, params)

        bridge = MalformedXrefBridge()
        bridge.instructions = [instruction(
            0x100000, "mov", immediate={"value": "0x110000", "size": "0x8"},
        )]
        bridge.fail_read_addresses.add(0x110000)

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["limitations"]["partial"])
        self.assertTrue(any(item == "get_xrefs:0x100000:INVALID_RESPONSE"
                            for item in result["limitations"]["failed_sources"]))
        self.assertTrue(any(item.startswith("read_memory:string_probe:0x110000:READ_FAILED")
                            for item in result["limitations"]["failed_sources"]))
        warning_text = " ".join(result["limitations"]["warnings"])
        self.assertIn("xref envelope has an invalid producer shape", warning_text)
        self.assertIn("simulated read failure", warning_text)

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
            "bytes": "0001200000000000",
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
        self.assertNotIn("read", lea)
        self.assertNotIn("target", result["data"]["disasm"][2])
        self.assertFalse(any(command == "evaluate" for command, _ in bridge.calls))

    def test_register_derived_lea_address_is_only_a_dynamic_snapshot(self):
        bridge = AnalysisBridge()
        unavailable_read = {
            "method": "DbgMemRead", "width": "0x8", "available": False,
            "scalar_available": False, "limitation": "fixture intentionally omits runtime bytes",
        }
        bridge.instructions = [instruction(
            0x100000,
            "lea",
            operands=[{
                "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                "constant": "0x0", "effective_address": "0x110000", "read": unavailable_read,
            }],
            memory={
                "expression": "[rax]", "displacement_or_address": "0x0", "size": "0x8",
                "has_displacement_metadata": False, "effective_address": "0x110000",
                "read": unavailable_read,
            },
        )]
        bridge.write(0x110000, b"https://dynamic.example\x00" + bytes(512 - 24))

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["string_refs"], [])
        self.assertFalse(any(signal["rule_id"] == "string.url.scheme" for signal in result["signals"]))
        memory = result["data"]["disasm"][0]["memory"]
        self.assertEqual(memory["effective_address"], "0x110000")
        self.assertEqual(memory["effective_address_class"], "dynamic_snapshot")
        self.assertFalse(memory["reference_eligible"])

    def test_lea_immediate_and_displacement_never_become_static_string_evidence(self):
        bridge = AnalysisBridge()
        unavailable_read = {
            "method": "DbgMemRead", "width": "0x8", "available": False,
            "scalar_available": False, "limitation": "runtime address only",
        }
        bridge.instructions = [instruction(
            0x100000,
            "lea",
            immediate={"value": "0x300000", "size": "0x8"},
            operands=[{
                "index": 0, "type": "memory", "text": "[rax+0x300000]", "segment": "default",
                "constant": "0x300000", "effective_address": "0x300000", "read": unavailable_read,
            }],
            memory={
                "expression": "[rax+0x300000]", "displacement_or_address": "0x300000",
                "size": "0x8", "has_displacement_metadata": True,
                "effective_address": "0x300000", "read": unavailable_read,
            },
        )]
        bridge.add_region(0x300000, b"https://lea-immediate.example\x00", "lea-data")

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["string_refs"], [])
        self.assertEqual(result["data"]["disasm"][0]["references"], [])
        self.assertFalse(any(signal["rule_id"] == "string.url.scheme" for signal in result["signals"]))
        self.assertFalse(any(
            command == "read_memory" and params and params.get("addr") == "0x300000"
            for command, params in bridge.calls
        ))

    def test_register_snapshots_are_not_static_targets_or_references(self):
        bridge = AnalysisBridge()
        bridge.instructions = [instruction(
            0x100000,
            "mov",
            operands=[
                {"index": 0, "type": "normal", "text": "rax", "segment": "default",
                 "constant": "0x0", "value": "0x110000"},
                {"index": 1, "type": "normal", "text": "rbx", "segment": "default",
                 "constant": "0x0", "value": "0x120000"},
            ],
        )]
        bridge.write(0x110000, b"REGISTER-SNAPSHOT\x00" + bytes(512 - 18))

        result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)

        self.assertTrue(result["ok"], result)
        record = result["data"]["disasm"][0]
        self.assertNotIn("target", record)
        self.assertEqual(record["references"], [])
        self.assertEqual(result["data"]["string_refs"], [])

    def test_exact_api_and_rwx_rules_are_limited_signals(self):
        bridge = AnalysisBridge()
        bridge.imports["0x100000"] = [
            import_record(0x100000, 0x1000, "SendMessageW"),
            import_record(0x100000, 0x1008, "send"),
            import_record(0x100000, 0x1010, "__imp__send@16"),
            import_record(0x100000, 0x1018, "widget.send"),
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
        self.assertNotIn("widget.send", by_name)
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

    def test_status_rejects_a_mixed_completion_snapshot(self):
        bridge = AnalysisBridge()
        state_reads = 0

        def changing_state(command, params=None):
            nonlocal state_reads
            if command == "get_debug_state":
                state_reads += 1
                if state_reads >= 2:
                    bridge.target_image = r"C:\Temp\different.exe"
                    bridge.event_seq = "21"
            return bridge(command, params)

        result = execute_agent_tool("status", {}, changing_state)

        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")

    def test_scans_reject_running_or_replaced_target_completion(self):
        for mutation in ("state", "image"):
            with self.subTest(mutation=mutation):
                bridge = AnalysisBridge()
                bridge.change_on_read = mutation
                result = execute_agent_tool(
                    "strings", {"addr": "0x100000", "size": "0x1000"}, bridge,
                )
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")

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
        self.assertFalse(partial["limitations"]["has_more"])
        self.assertIsNone(partial["limitations"]["cursor"])
        self.assertTrue(partial["data"]["coverage"]["retry_required"])
        self.assertTrue(any("Retry the original query" in item
                            for item in partial["limitations"]["warnings"]))

        bridge = AnalysisBridge()
        bridge.fail_read_addresses.update({0x100000, 0x110000, 0x120000})
        total = execute_agent_tool(
            "strings", {"addr": "0x100000", "size": "0x20020", "count": "10"}, bridge
        )
        self.assertFalse(total["ok"])
        self.assertEqual(total["error"]["code"], "READ_FAILED")

    def test_transient_first_read_failure_requires_original_query_retry(self):
        bridge = AnalysisBridge()
        bridge.write(0x100100, b"ALPHA\x00")
        bridge.write(0x110100, b"BRAVO\x00")
        args = {"addr": "0x100000", "size": "0x20020", "count": "20"}
        bridge.fail_read_addresses.add(0x100000)

        failed = execute_agent_tool("strings", args, bridge)

        self.assertFalse(failed["ok"], failed)
        self.assertEqual(failed["error"]["code"], "READ_FAILED")
        bridge.fail_read_addresses.clear()
        retried = execute_agent_tool("strings", args, bridge)
        self.assertTrue(retried["ok"], retried)
        texts = {item["text"] for item in retried["data"]["strings"]}
        self.assertTrue({"ALPHA", "BRAVO"} <= texts)

    def test_adjacent_readable_pages_stream_across_different_labels(self):
        base = 0x300000
        raw = bytearray(32)
        raw[14:18] = b"ABCD"
        bridge = AnalysisBridge()
        bridge.memory_regions = [(base, raw)]
        bridge.pages = [
            {"base": f"0x{base:X}", "size": "0x10", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "left"},
            {"base": f"0x{base + 16:X}", "size": "0x10", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "right"},
        ]
        byte_result = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "41424344", "count": "10"}, bridge,
        )
        self.assertTrue(byte_result["ok"], byte_result)
        self.assertEqual([item["addr"] for item in byte_result["data"]["matches"]], ["0x30000E"])

        raw = bytearray(32)
        raw[12:21] = b"BOUNDARY\x00"
        bridge.memory_regions = [(base, raw)]
        string_result = execute_agent_tool(
            "strings", {"addr": "0x300000", "size": "0x20", "count": "10"}, bridge,
        )
        self.assertTrue(string_result["ok"], string_result)
        self.assertTrue(any(item["text"] == "BOUNDARY" for item in string_result["data"]["strings"]))
        self.assertEqual(string_result["data"]["coverage"]["ranges_planned"], 1)

    def test_scan_plan_excludes_execute_only_and_intersects_map_gaps(self):
        base = 0x500000
        bridge = AnalysisBridge()
        bridge.memory_regions = [(base, bytearray(b"EXEC-HIT\x00" + bytes(0x1F7)))]
        bridge.pages = [
            {"base": "0x500000", "size": "0x100", "state": "0x1000",
             "protect": "0x10", "type": "0x20000", "info": "execute-only"},
            {"base": "0x500100", "size": "0x100", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "readable"},
        ]
        execute_only = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "455845432D484954"}, bridge,
        )
        self.assertTrue(execute_only["ok"], execute_only)
        self.assertEqual(execute_only["data"]["matches"], [])

        raw = bytearray(48)
        raw[0:5] = b"LEFT\x00"
        raw[32:38] = b"RIGHT\x00"
        bridge.memory_regions = [(base, raw)]
        bridge.pages = [
            {"base": "0x500000", "size": "0x10", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "left"},
            {"base": "0x500010", "size": "0x10", "state": "0x1000",
             "protect": "0x1", "type": "0x20000", "info": "gap"},
            {"base": "0x500020", "size": "0x10", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "right"},
        ]
        split = execute_agent_tool(
            "strings", {"addr": "0x500000", "size": "0x30", "count": "10"}, bridge,
        )
        self.assertTrue(split["ok"], split)
        texts = {item["text"] for item in split["data"]["strings"]}
        self.assertTrue({"LEFT", "RIGHT"} <= texts)
        self.assertEqual(split["data"]["coverage"]["excluded_bytes"], "16")
        self.assertEqual(split["data"]["coverage"]["ranges_planned"], 2)

    def test_utf16_surrogate_pairs_and_cjk_use_natural_even_alignment(self):
        base = 0x600000
        raw = bytearray(128)
        emoji = "AB\U0001F600CD".encode("utf-16-le") + b"\x00\x00"
        cjk = "中文测试".encode("utf-16-le") + b"\x00\x00"
        raw[0:len(emoji)] = emoji
        raw[32:32 + len(cjk)] = cjk
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, bytes(raw), "unicode")

        result = execute_agent_tool(
            "strings", {"addr": "0x600000", "size": "0x80", "count": "20"}, bridge,
        )

        self.assertTrue(result["ok"], result)
        wide = [item for item in result["data"]["strings"] if item["encoding"] == "utf-16-le"]
        emoji_records = [item for item in wide if item["text"] == "AB\U0001F600CD"]
        cjk_records = [item for item in wide if item["text"] == "中文测试"]
        self.assertEqual(len(emoji_records), 1)
        self.assertEqual(len(cjk_records), 1)
        self.assertEqual((emoji_records[0]["length"], emoji_records[0]["byte_length"]), (5, 12))
        self.assertEqual(emoji_records[0]["alignment"], "0")
        self.assertEqual(cjk_records[0]["alignment"], "0")

    def test_utf16_dual_alignment_preserves_unicode_and_arbitrates_overlap(self):
        fixtures = [
            (0x610000, "\u0100" * 6),
            (0x620001, "WIDEODD"),
            (0x630000, "WIDEEVEN"),
            (0x640000, "\u4F60\u597D\u4E16\u754C\u6D4B\u8BD5"),
        ]
        for base, text in fixtures:
            with self.subTest(base=f"0x{base:X}", text=text):
                raw = text.encode("utf-16-le") + b"\x00\x00"
                bridge = AnalysisBridge()
                bridge.memory_regions = []
                bridge.pages = []
                bridge.add_region(base, raw, "utf16")

                result = execute_agent_tool(
                    "strings",
                    {"addr": f"0x{base:X}", "size": str(len(raw)),
                     "min_length": "4", "count": "20"},
                    bridge,
                )

                self.assertTrue(result["ok"], result)
                records = result["data"]["strings"]
                expected_records = [
                    item for item in records
                    if item["addr"] == f"0x{base:X}" and item["text"] == text
                    and item["encoding"] == "utf-16-le"
                ]
                self.assertEqual(len(expected_records), 1)
                expected_record = expected_records[0]
                self.assertEqual(expected_record["alignment"], str(base % 2))
                overlapping = [
                    item for item in records
                    if item["encoding"] == "utf-16-le" and item is not expected_record
                    and max(int(item["addr"], 16), base)
                    < min(int(item["addr"], 16) + item["byte_length"],
                          base + expected_record["byte_length"])
                ]
                if overlapping:
                    self.assertTrue(expected_record["ambiguous"])
                    self.assertTrue(all(item["ambiguous"] for item in overlapping))
                    self.assertTrue(all(item["overlap_group"] == expected_record["overlap_group"]
                                        for item in overlapping))

    def test_odd_aligned_cjk_beats_the_longer_misaligned_lane(self):
        base = 0x645000
        text = "\u4E2D\u6587\u6D4B\u8BD5\u5B57\u7B26\u4E32\u7532\u4E59"
        for padding in range(2, 9):
            with self.subTest(padding=padding):
                raw = b"\x00" + text.encode("utf-16-le") + b"\x00" * padding
                bridge = AnalysisBridge()
                bridge.memory_regions = []
                bridge.pages = []
                bridge.add_region(base, raw, "odd-cjk")

                result = execute_agent_tool(
                    "strings",
                    {"addr": f"0x{base:X}", "size": str(len(raw)),
                     "min_length": "4", "count": "20"},
                    bridge,
                )

                self.assertTrue(result["ok"], result)
                records = result["data"]["strings"]
                real = [item for item in records if item["text"] == text]
                self.assertEqual(len(real), 1)
                self.assertEqual((real[0]["addr"], real[0]["alignment"]),
                                 (f"0x{base + 1:X}", "1"))
                self.assertTrue(real[0]["ambiguous"])
                peers = [item for item in records
                         if item["overlap_group"] == real[0]["overlap_group"]]
                self.assertGreaterEqual(len(peers), 2)
                self.assertEqual(result["signals"], [])

    def test_ambiguous_utf16_url_is_observed_without_a_semantic_signal(self):
        base = 0x648000
        text = "https://ambiguous.example"
        raw = b"\x00" + text.encode("utf-16-le") + b"\x00" * 3
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "ambiguous-url")

        result = execute_agent_tool(
            "strings", {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "20"}, bridge,
        )

        self.assertTrue(result["ok"], result)
        real = [item for item in result["data"]["strings"] if item["text"] == text]
        self.assertEqual(len(real), 1)
        self.assertTrue(real[0]["ambiguous"])
        self.assertIsNotNone(real[0]["overlap_group"])
        self.assertIn("multiple valid string decodings", real[0]["limitation"])
        self.assertFalse(any(signal["rule_id"] == "string.url.scheme"
                             for signal in result["signals"]))

    def test_utf16_surrogate_streaming_and_real_memory_gaps(self):
        text = "AB\U0001F600CD"
        raw = text.encode("utf-16-le") + b"\x00\x00"

        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x650000, raw, "chunked")
        with patch("agent_tools.common.MAX_SCAN_STRING_READ_WINDOW", 7):
            chunked = execute_agent_tool(
                "strings", {"addr": "0x650000", "size": str(len(raw)), "count": "20"}, bridge,
            )
        self.assertTrue(chunked["ok"], chunked)
        self.assertIn(text, [item["text"] for item in chunked["data"]["strings"]])

        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0x660000, raw, "budget")
        args = {"addr": "0x660000", "size": str(len(raw)), "count": "20"}
        with patch("agent_tools.common.MAX_SCAN_BYTES_PER_CALL", 7):
            first = execute_agent_tool("strings", args, bridge)
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["data"]["strings"], [])
            self.assertLess(len(first["limitations"]["cursor"]), 16384)
            second = execute_agent_tool(
                "strings", {**args, "cursor": first["limitations"]["cursor"]}, bridge,
            )
        self.assertTrue(second["ok"], second)
        self.assertIn(text, [item["text"] for item in second["data"]["strings"]])

        base = 0x670000
        bridge = AnalysisBridge()
        bridge.memory_regions = [(base, bytearray(raw))]
        bridge.pages = [
            {"base": f"0x{base:X}", "size": "0x6", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "left"},
            {"base": f"0x{base + 6:X}", "size": f"0x{len(raw) - 6:X}", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "right"},
        ]
        with patch("agent_tools.common.MAX_SCAN_STRING_READ_WINDOW", 6):
            page_split = execute_agent_tool(
                "strings", {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "20"}, bridge,
            )
        self.assertTrue(page_split["ok"], page_split)
        self.assertIn(text, [item["text"] for item in page_split["data"]["strings"]])

        bridge = AnalysisBridge()
        bridge.memory_regions = [(0x680000, bytearray(b"A\x00B\x00=\xD8")),
                                 (0x680008, bytearray(b"\x00\xDEC\x00D\x00\x00\x00"))]
        bridge.pages = [
            {"base": "0x680000", "size": "0x6", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "left"},
            {"base": "0x680006", "size": "0x2", "state": "0x1000",
             "protect": "0x1", "type": "0x20000", "info": "gap"},
            {"base": "0x680008", "size": "0x8", "state": "0x1000",
             "protect": "0x4", "type": "0x20000", "info": "right"},
        ]
        split = execute_agent_tool(
            "strings", {"addr": "0x680000", "size": "0x10",
                        "min_length": "4", "count": "20"}, bridge,
        )
        self.assertTrue(split["ok"], split)
        self.assertFalse(any(item["text"] == text for item in split["data"]["strings"]))
        self.assertEqual(split["data"]["coverage"]["ranges_planned"], 2)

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

    def test_scan_resource_limits_are_enforced_before_unbounded_work(self):
        bridge = AnalysisBridge()
        byte_pattern = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "AA" * 257}, bridge,
        )
        self.assertFalse(byte_pattern["ok"])
        self.assertEqual(byte_pattern["error"]["code"], "RESOURCE_LIMIT")

        text_pattern = execute_agent_tool(
            "search", {"find": "string", "pattern": "A" * 257}, bridge,
        )
        self.assertFalse(text_pattern["ok"])
        self.assertEqual(text_pattern["error"]["code"], "RESOURCE_LIMIT")

        bridge.modules[0]["size"] = "0x40000001"
        oversized_module = execute_agent_tool(
            "strings", {"module": "notepad.exe", "count": "1"}, bridge,
        )
        self.assertFalse(oversized_module["ok"])
        self.assertEqual(oversized_module["error"]["code"], "RESOURCE_LIMIT")

        bridge = AnalysisBridge()
        bridge.pages = [
            {"base": f"0x{0x1000000 + index * 0x1000:X}", "size": "0x1",
             "state": "0x1000", "protect": "0x4", "type": "0x20000", "info": "page"}
            for index in range(4097)
        ]
        oversized_map = execute_agent_tool(
            "search", {"find": "bytes", "pattern": "90"}, bridge,
        )
        self.assertFalse(oversized_map["ok"])
        self.assertEqual(oversized_map["error"]["code"], "RESOURCE_LIMIT")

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

    def test_ascii_utf_conflicts_share_one_group_without_signals_across_pages(self):
        base = 0xE10000
        raw = b"https://ascii-utf-conflict.invalid/path\x00"
        args = {
            "addr": f"0x{base:X}", "size": str(len(raw)), "min_length": "4",
        }

        one_shot_bridge = AnalysisBridge()
        one_shot_bridge.memory_regions = []
        one_shot_bridge.pages = []
        one_shot_bridge.add_region(base, raw, "cross-encoding")
        one_shot = execute_agent_tool("strings", {**args, "count": "100"}, one_shot_bridge)
        self.assertTrue(one_shot["ok"], one_shot)
        self.assertEqual(one_shot["signals"], [])
        expected = one_shot["data"]["strings"]

        ascii_record = next(item for item in expected if item["encoding"] == "ascii")
        utf_records = [item for item in expected if item["encoding"] == "utf-16-le"]
        self.assertGreaterEqual(len(utf_records), 2)
        group = ascii_record["overlap_group"]
        self.assertRegex(group, r"^string-overlap:0x[0-9A-F]+$")
        for item in [ascii_record, *utf_records]:
            self.assertTrue(item["ambiguous"])
            self.assertEqual(item["overlap_group"], group)
            self.assertIn("multiple valid string decodings", item["limitation"])

        paged_bridge = AnalysisBridge()
        paged_bridge.memory_regions = []
        paged_bridge.pages = []
        paged_bridge.add_region(base, raw, "cross-encoding")
        actual = []
        cursor = None
        for _ in range(len(expected) + 2):
            page = execute_agent_tool(
                "strings",
                {**args, "count": "1", **({"cursor": cursor} if cursor else {})},
                paged_bridge,
            )
            self.assertTrue(page["ok"], page)
            self.assertEqual(page["signals"], [])
            actual.extend(page["data"]["strings"])
            cursor = page["limitations"]["cursor"]
            if cursor is None:
                break
            payload = _decode_analysis_cursor(cursor)
            self.assertIsNotNone(payload)
            stream = payload["resume"]["stream"]
            self.assertEqual(len(stream["utf16"]), 2)
            self.assertLessEqual(len(stream["ready"]), 3)
            self.assertLessEqual(len(stream["groups"]), 2)
        else:
            self.fail("cross-encoding pagination did not terminate")

        self.assertEqual(
            [string_record_signature(item) for item in actual],
            [string_record_signature(item) for item in expected],
        )

    def test_provisional_string_peers_resolve_before_records_are_emitted(self):
        fixtures = [
            ("short-peer", b"ABCD\x00"),
            ("late-peer", b"@01$\x04B\x04C\x04D\x04\x00\x00"),
        ]
        for case, raw in fixtures:
            with self.subTest(case=case):
                base = 0xE30000
                args = {
                    "addr": f"0x{base:X}", "size": str(len(raw)), "min_length": "4",
                }
                one_bridge = AnalysisBridge()
                one_bridge.memory_regions = []
                one_bridge.pages = []
                one_bridge.add_region(base, raw, case)
                one = execute_agent_tool("strings", {**args, "count": "100"}, one_bridge)
                self.assertTrue(one["ok"], one)
                self.assertEqual(one["signals"], [])
                expected = one["data"]["strings"]

                if case == "short-peer":
                    self.assertEqual(len(expected), 1)
                    self.assertEqual(expected[0]["text"], "ABCD")
                    self.assertFalse(expected[0]["ambiguous"])
                    self.assertIsNone(expected[0]["overlap_group"])
                    self.assertIsNone(expected[0]["limitation"])
                else:
                    ascii_record = next(item for item in expected if item["encoding"] == "ascii")
                    utf_record = next(item for item in expected if item["encoding"] == "utf-16-le")
                    self.assertEqual(
                        (ascii_record["addr"], ascii_record["byte_length"]),
                        (f"0x{base:X}", 4),
                    )
                    self.assertEqual(
                        (utf_record["addr"], utf_record["byte_length"]),
                        (f"0x{base + 3:X}", 8),
                    )
                    self.assertTrue(ascii_record["ambiguous"])
                    self.assertTrue(utf_record["ambiguous"])
                    self.assertEqual(ascii_record["overlap_group"], utf_record["overlap_group"])

                page_bridge = AnalysisBridge()
                page_bridge.memory_regions = []
                page_bridge.pages = []
                page_bridge.add_region(base, raw, case)
                actual = []
                cursor = None
                for _ in range(len(expected) + 3):
                    page = execute_agent_tool(
                        "strings",
                        {**args, "count": "1", **({"cursor": cursor} if cursor else {})},
                        page_bridge,
                    )
                    self.assertTrue(page["ok"], page)
                    self.assertEqual(page["signals"], [])
                    actual.extend(page["data"]["strings"])
                    cursor = page["limitations"]["cursor"]
                    if cursor is None:
                        break
                    payload = _decode_analysis_cursor(cursor)
                    self.assertIsNotNone(payload)
                    self.assertLessEqual(len(payload["resume"]["stream"]["ready"]), 8)
                    self.assertLessEqual(len(payload["resume"]["stream"]["groups"]), 2)
                else:
                    self.fail("provisional-peer pagination did not terminate")
                self.assertEqual(
                    [string_record_signature(item) for item in actual],
                    [string_record_signature(item) for item in expected],
                )
                if case == "late-peer":
                    search_bridge = AnalysisBridge()
                    search_bridge.memory_regions = []
                    search_bridge.pages = []
                    search_bridge.add_region(base, raw, case)
                    searched = execute_agent_tool(
                        "search",
                        {"find": "string", "pattern": "\u0424\u0442\u0443\u0444",
                         "count": "10"},
                        search_bridge,
                    )
                    self.assertTrue(searched["ok"], searched)
                    self.assertEqual(len(searched["data"]["matches"]), 1)
                    self.assertTrue(searched["data"]["matches"][0]["ambiguous"])
                    self.assertEqual(searched["signals"], [])

    def test_randomized_string_ambiguity_matches_finalized_peer_spans(self):
        rng = random.Random(0xA11CE)
        for case in range(12):
            with self.subTest(case=case):
                base = 0xE40000 + case * 0x1000
                raw = bytearray(rng.randrange(256) for _ in range(256))
                raw[8:15] = b"\x00ABCD\x00\x00"
                raw[48:61] = b"\x00@01$\x04B\x04C\x04D\x04\x00"
                url = b"https://random-cross.invalid/path\x00"
                raw[128:128 + len(url)] = url
                bridge = AnalysisBridge()
                bridge.memory_regions = []
                bridge.pages = []
                bridge.add_region(base, bytes(raw), "randomized-overlap")
                result = execute_agent_tool(
                    "strings",
                    {"addr": f"0x{base:X}", "size": str(len(raw)),
                     "min_length": "4", "count": "500"},
                    bridge,
                )
                self.assertTrue(result["ok"], result)
                records = result["data"]["strings"]

                def stream(item):
                    return "ascii" if item["encoding"] == "ascii" \
                        else f"utf16:{item['alignment']}"

                def overlaps(left, right):
                    left_start = int(left["addr"], 16)
                    right_start = int(right["addr"], 16)
                    return max(left_start, right_start) < min(
                        left_start + left["byte_length"],
                        right_start + right["byte_length"],
                    )

                for item in records:
                    peers = [other for other in records
                             if other is not item and stream(other) != stream(item)
                             and overlaps(item, other)]
                    self.assertEqual(item["ambiguous"], bool(peers), item)
                    if peers:
                        self.assertTrue(all(other["ambiguous"] for other in peers))
                        self.assertTrue(all(other["overlap_group"] == item["overlap_group"]
                                            for other in peers))
                ambiguous_addresses = {item["addr"] for item in records if item["ambiguous"]}
                self.assertFalse(any(
                    signal.get("evidence", {}).get("string_address") in ambiguous_addresses
                    for signal in result["signals"]
                ))

    def test_dense_byte_pages_read_scope_once_and_drain_terminal_pending(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0xD00000, b"A" * 64, "dense-bytes")
        args = {"find": "bytes", "pattern": "41", "count": "1"}

        addresses = []
        cursors = []
        cursor = None
        read_counts = []
        for _ in range(65):
            result = execute_agent_tool(
                "search", {**args, **({"cursor": cursor} if cursor else {})}, bridge,
            )
            self.assertTrue(result["ok"], result)
            addresses.extend(item["addr"] for item in result["data"]["matches"])
            cursor = result["limitations"]["cursor"]
            read_counts.append(sum(command == "read_memory" for command, _ in bridge.calls))
            if cursor is None:
                break
            cursors.append(cursor)
            self.assertLess(len(cursor), 16384)
        else:
            self.fail("dense byte pagination did not terminate")

        self.assertEqual(addresses, [f"0x{0xD00000 + offset:X}" for offset in range(64)])
        reads = [(int(params["addr"], 16), int(params["size"], 0))
                 for command, params in bridge.calls if command == "read_memory" and params]
        self.assertEqual(reads, [(0xD00000, 64)])
        self.assertEqual(read_counts[-1], read_counts[-2])
        self.assertTrue(cursors)

    def test_dense_string_pages_equal_one_shot_with_monotonic_reads(self):
        base = 0xD10000
        raw = b"".join(f"S{index:03d}".encode("ascii") + b"\x00" for index in range(12))
        one_shot_bridge = AnalysisBridge()
        one_shot_bridge.memory_regions = []
        one_shot_bridge.pages = []
        one_shot_bridge.add_region(base, raw, "dense-strings")
        one_shot = execute_agent_tool(
            "strings", {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "100"},
            one_shot_bridge,
        )
        self.assertTrue(one_shot["ok"], one_shot)
        expected = [string_record_signature(item) for item in one_shot["data"]["strings"]]
        self.assertEqual(
            [item["text"] for item in one_shot["data"]["strings"]
             if item["encoding"] == "ascii"],
            [f"S{index:03d}" for index in range(12)],
        )

        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "dense-strings")
        args = {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "1"}
        actual = []
        cursor = None
        final_reads_before = None
        for page in range(20):
            reads_before = sum(command == "read_memory" for command, _ in bridge.calls)
            result = execute_agent_tool(
                "strings", {**args, **({"cursor": cursor} if cursor else {})}, bridge,
            )
            self.assertTrue(result["ok"], result)
            actual.extend(string_record_signature(item) for item in result["data"]["strings"])
            cursor = result["limitations"]["cursor"]
            if cursor is None:
                final_reads_before = reads_before
                break
            self.assertLess(len(cursor), 16384)
            if page == 0:
                warning = " ".join(result["limitations"]["warnings"]).casefold()
                self.assertIn("read-ahead", warning)
                self.assertIn("sensitive", warning)
        else:
            self.fail("dense string pagination did not terminate")

        self.assertEqual(actual, expected)
        reads = [(int(params["addr"], 16), int(params["size"], 0))
                 for command, params in bridge.calls if command == "read_memory" and params]
        self.assertTrue(all(address >= previous + size
                            for (previous, size), (address, _) in zip(reads, reads[1:])))
        self.assertEqual(sum(size for _, size in reads), len(raw))
        self.assertEqual(sum(command == "read_memory" for command, _ in bridge.calls),
                         final_reads_before)

    def test_adjacent_ascii_strings_survive_overlap_arbitration_and_pagination(self):
        base = 0xD18000
        raw = b"ALPHA\x00BETA\x00"
        one_shot_bridge = AnalysisBridge()
        one_shot_bridge.memory_regions = []
        one_shot_bridge.pages = []
        one_shot_bridge.add_region(base, raw, "adjacent-strings")
        one_shot = execute_agent_tool(
            "strings", {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "20"},
            one_shot_bridge,
        )
        self.assertTrue(one_shot["ok"], one_shot)

        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "adjacent-strings")
        args = {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "1"}

        paged = self._collect_pages("strings", args, bridge)
        self.assertEqual(
            [string_record_signature(item) for item in paged],
            [string_record_signature(item) for item in one_shot["data"]["strings"]],
        )
        self.assertEqual(
            [item["text"] for item in paged if item["encoding"] == "ascii"],
            ["ALPHA", "BETA"],
        )
        reads = [(int(params["addr"], 16), int(params["size"], 0))
                 for command, params in bridge.calls if command == "read_memory" and params]
        self.assertEqual(reads, [(base, len(raw))])

    def test_forty_and_one_hundred_adjacent_strings_are_lossless_across_pages(self):
        for total in (40, 100):
            with self.subTest(total=total):
                base = 0xD30000
                expected = [f"S{index:03d}" for index in range(total)]
                raw = b"".join(text.encode("ascii") + b"\x00" for text in expected)

                one_shot_bridge = AnalysisBridge()
                one_shot_bridge.memory_regions = []
                one_shot_bridge.pages = []
                one_shot_bridge.add_region(base, raw, "adjacent-many")
                one_shot = execute_agent_tool(
                    "strings",
                    {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "500"},
                    one_shot_bridge,
                )
                self.assertTrue(one_shot["ok"], one_shot)
                self.assertEqual(
                    [item["text"] for item in one_shot["data"]["strings"]
                     if item["encoding"] == "ascii"], expected,
                )
                self.assertTrue(one_shot["data"]["coverage"]["complete"])

                bridge = AnalysisBridge()
                bridge.memory_regions = []
                bridge.pages = []
                bridge.add_region(base, raw, "adjacent-many")
                args = {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "1"}
                actual = []
                cursor = None
                for _ in range(len(one_shot["data"]["strings"]) + 2):
                    page = execute_agent_tool(
                        "strings", {**args, **({"cursor": cursor} if cursor else {})}, bridge,
                    )
                    self.assertTrue(page["ok"], page)
                    actual.extend(string_record_signature(item)
                                  for item in page["data"]["strings"])
                    cursor = page["limitations"]["cursor"]
                    if cursor is None:
                        break
                    self.assertLessEqual(len(cursor), 16384)
                    self.assertIsNotNone(_decode_analysis_cursor(cursor))
                else:
                    self.fail("adjacent string pagination did not terminate")
                self.assertEqual(
                    actual,
                    [string_record_signature(item) for item in one_shot["data"]["strings"]],
                )
                reads = [(int(params["addr"], 16), int(params["size"], 0))
                         for command, params in bridge.calls
                         if command == "read_memory" and params]
                self.assertTrue(all(address >= previous + size
                                    for (previous, size), (address, _) in zip(reads, reads[1:])))
                self.assertEqual(sum(size for _, size in reads), len(raw))

    def test_thousand_adjacent_strings_have_page_size_independent_finalization_order(self):
        base = 0xD38000
        expected_ascii = [f"S{index:04d}" for index in range(1000)]
        raw = b"".join(text.encode("ascii") + b"\x00" for text in expected_ascii)

        def collect(count):
            bridge = AnalysisBridge()
            bridge.memory_regions = []
            bridge.pages = []
            bridge.add_region(base, raw, "thousand-adjacent")
            args = {"addr": f"0x{base:X}", "size": str(len(raw)), "count": str(count)}
            cursor = None
            records = []
            max_cursor = 0
            for _ in range(2000):
                page = execute_agent_tool(
                    "strings", {**args, **({"cursor": cursor} if cursor else {})}, bridge,
                )
                self.assertTrue(page["ok"], page)
                self.assertEqual(page["data"]["sort"], "finalization_order")
                records.extend(page["data"]["strings"])
                cursor = page["limitations"]["cursor"]
                if cursor is None:
                    break
                max_cursor = max(max_cursor, len(cursor))
                payload = _decode_analysis_cursor(cursor)
                self.assertIsNotNone(payload)
                stream = payload["resume"]["stream"]
                self.assertNotIn("candidates", stream)
                self.assertLessEqual(len(stream["ready"]), 3)
                self.assertLessEqual(len(stream["groups"]), 2)
            else:
                self.fail("thousand-string pagination did not terminate")
            reads = [(int(params["addr"], 16), int(params["size"], 0))
                     for command, params in bridge.calls
                     if command == "read_memory" and params]
            self.assertTrue(all(address >= previous + size
                                for (previous, size), (address, _) in zip(reads, reads[1:])))
            self.assertEqual(sum(size for _, size in reads), len(raw))
            return records, max_cursor

        single_records, single_max_cursor = collect(1)
        large_records, large_max_cursor = collect(500)
        self.assertEqual(
            [string_record_signature(item) for item in single_records],
            [string_record_signature(item) for item in large_records],
        )
        self.assertEqual(
            [item["text"] for item in single_records if item["encoding"] == "ascii"],
            expected_ascii,
        )
        self.assertEqual(
            [item["finalization_order"] for item in single_records],
            [str(index) for index in range(len(single_records))],
        )
        self.assertLessEqual(max(single_max_cursor, large_max_cursor), 16384)

    def test_two_thousand_adjacent_strings_count_500_is_complete_and_bounded(self):
        base = 0xD3A000
        expected_ascii = [f"S{index:04d}" for index in range(2000)]
        raw = b"".join(text.encode("ascii") + b"\x00" for text in expected_ascii)
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "two-thousand-adjacent")
        args = {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "500"}
        cursor = None
        records = []

        for _ in range(10):
            page = execute_agent_tool(
                "strings", {**args, **({"cursor": cursor} if cursor else {})}, bridge,
            )
            self.assertTrue(page["ok"], page)
            records.extend(page["data"]["strings"])
            cursor = page["limitations"]["cursor"]
            if cursor is None:
                break
            self.assertLessEqual(len(cursor), 16384)
            payload = _decode_analysis_cursor(cursor)
            self.assertIsNotNone(payload)
            self.assertLessEqual(len(payload["resume"]["stream"]["ready"]), 3)
        else:
            self.fail("two-thousand-string pagination did not terminate")

        self.assertEqual(
            [item["text"] for item in records if item["encoding"] == "ascii"],
            expected_ascii,
        )
        reads = [(int(params["addr"], 16), int(params["size"], 0))
                 for command, params in bridge.calls if command == "read_memory" and params]
        self.assertEqual(sum(size for _, size in reads), len(raw))
        self.assertTrue(all(address >= previous + size
                            for (previous, size), (address, _) in zip(reads, reads[1:])))

    def test_crafted_200k_string_search_has_bounded_state_and_linear_reads(self):
        base = 0xD3E000
        raw = (b"ANAN* " * ((200000 + 5) // 6))[:200000]
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "crafted-query")
        args = {"find": "string", "pattern": "\u4E41", "count": "100"}
        cursor = None
        matches = []

        for _ in range(400):
            page = execute_agent_tool(
                "search", {**args, **({"cursor": cursor} if cursor else {})}, bridge,
            )
            self.assertTrue(page["ok"], page)
            self.assertEqual(page["data"]["sort"], "finalization_order")
            matches.extend(page["data"]["matches"])
            cursor = page["limitations"]["cursor"]
            if cursor is None:
                self.assertTrue(page["data"]["coverage"]["complete"])
                break
            self.assertLessEqual(len(cursor), 16384)
            payload = _decode_analysis_cursor(cursor)
            self.assertIsNotNone(payload)
            stream = payload["resume"]["stream"]
            self.assertNotIn("candidates", stream)
            self.assertLessEqual(len(stream["ready"]), 3)
            self.assertLessEqual(len(stream["groups"]), 2)
        else:
            self.fail("crafted search pagination did not terminate")

        self.assertEqual(len(matches), len(raw) // 6)
        reads = [(int(params["addr"], 16), int(params["size"], 0))
                 for command, params in bridge.calls if command == "read_memory" and params]
        self.assertEqual(sum(size for _, size in reads), len(raw))
        self.assertTrue(all(address >= previous + size
                            for (previous, size), (address, _) in zip(reads, reads[1:])))

    def test_large_repeated_cjk_cursors_are_canonical_bounded_and_resumable(self):
        fixtures = []
        short_text = "\u4E2D\u6587\u6D4B\u8BD5"
        short_record = short_text.encode("utf-16-le") + b"\x00\x00"
        strings_raw = (short_record * 308)[:3072]
        fixtures.append((
            "strings",
            {"addr": "0xD40000", "size": str(len(strings_raw)), "count": "100"},
            strings_raw,
            len(strings_raw) // len(short_record),
        ))

        long_text = "\u4F60" * 256
        long_record = long_text.encode("utf-16-le") + b"\x00\x00"
        search_raw = (long_record * 390)[:200000]
        fixtures.append((
            "search",
            {"find": "string", "pattern": long_text, "count": "100"},
            search_raw,
            len(search_raw) // len(long_record),
        ))

        for tool, args, raw, expected_count in fixtures:
            with self.subTest(tool=tool):
                bridge = AnalysisBridge()
                bridge.memory_regions = []
                bridge.pages = []
                bridge.add_region(0xD40000, raw, "repeated-cjk")
                cursor = None
                actual = []
                for _ in range(expected_count * 3 // 100 + 5):
                    page = execute_agent_tool(
                        tool, {**args, **({"cursor": cursor} if cursor else {})}, bridge,
                    )
                    self.assertTrue(page["ok"], page)
                    key = "strings" if tool == "strings" else "matches"
                    actual.extend(page["data"][key])
                    cursor = page["limitations"]["cursor"]
                    if cursor is None:
                        break
                    self.assertLessEqual(len(cursor), 16384)
                    payload = _decode_analysis_cursor(cursor)
                    self.assertIsNotNone(payload)
                    self.assertNotIn("candidates", payload["resume"]["stream"])
                    self.assertLessEqual(len(payload["resume"]["stream"]["ready"]), 3)
                    self.assertLessEqual(len(payload["resume"]["stream"]["groups"]), 2)
                    raw_payload = json.dumps(
                        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True,
                    ).encode("ascii")
                    self.assertLess(len(raw_payload), 65536)
                else:
                    self.fail("repeated CJK pagination did not terminate")

                text_key = "text" if tool == "strings" else "string"
                expected_text = short_text if tool == "strings" else long_text
                self.assertEqual(
                    sum(item[text_key] == expected_text for item in actual), expected_count,
                )
                reads = [(int(params["addr"], 16), int(params["size"], 0))
                         for command, params in bridge.calls
                         if command == "read_memory" and params]
                self.assertTrue(all(address >= previous + size
                                    for (previous, size), (address, _) in zip(reads, reads[1:])))
                self.assertEqual(sum(size for _, size in reads), len(raw))

    def test_unrepresentable_continuation_returns_resource_limit_not_a_bad_cursor(self):
        base = 0xD50000
        raw = b"ALPHA\x00BETA\x00"
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "cursor-gate")

        with patch("agent_tools.common.MAX_ANALYSIS_CURSOR_LENGTH", 128):
            result = execute_agent_tool(
                "strings",
                {"addr": f"0x{base:X}", "size": str(len(raw)), "count": "1"},
                bridge,
            )

        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "RESOURCE_LIMIT")
        self.assertIsNone(result["limitations"]["cursor"])

    def test_worst_case_string_budget_cursor_stays_decodable_under_16k(self):
        base = 0xD20000
        raw = ((b"A" * 256 + b"\x00") * 800)[:200000]
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(base, raw, "cursor-size")

        result = execute_agent_tool(
            "search",
            {"find": "string", "pattern": "\u4F60" * 256, "count": "100"},
            bridge,
        )

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["coverage"]["stop_reason"], "budget")
        cursor = result["limitations"]["cursor"]
        self.assertIsNotNone(cursor)
        self.assertLess(len(cursor), 16384)
        self.assertIsNotNone(_decode_analysis_cursor(cursor))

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

        for mutation in ("event", "pid", "image", "generation", "range"):
            with self.subTest(mutation=mutation):
                local = copy.deepcopy(bridge)
                first = execute_agent_tool("search", args, local)
                cursor = first["limitations"]["cursor"]
                if mutation == "event":
                    local.event_seq = "21"
                elif mutation == "pid":
                    local.target_pid = "2222"
                elif mutation == "image":
                    local.target_image = r"C:\Temp\replacement.exe"
                elif mutation == "generation":
                    local.target_generation = "5"
                else:
                    local.pages[0]["size"] = "0x4"
                result = execute_agent_tool("search", {**args, "cursor": cursor}, local)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_CURSOR")

    def test_budget_cursor_preserves_byte_carry_and_string_extractor_state(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        raw = bytearray(16)
        raw[7:10] = b"ABC"
        bridge.add_region(0x900000, bytes(raw), "budget-bytes")
        byte_args = {"find": "bytes", "pattern": "414243", "count": "10"}

        with patch("agent_tools.common.MAX_SCAN_BYTES_PER_CALL", 8):
            first = execute_agent_tool("search", byte_args, bridge)
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["data"]["matches"], [])
            self.assertTrue(first["limitations"]["has_more"])
            self.assertEqual(first["data"]["coverage"]["stop_reason"], "budget")
            second = execute_agent_tool(
                "search", {**byte_args, "cursor": first["limitations"]["cursor"]}, bridge,
            )
        self.assertTrue(second["ok"], second)
        self.assertEqual([item["addr"] for item in second["data"]["matches"]], ["0x900007"])
        self.assertFalse(second["limitations"]["has_more"])

        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        bridge.add_region(0xA00000, b"LONGSTRING\x00" + bytes(5), "budget-strings")
        string_args = {"addr": "0xA00000", "size": "0x10", "count": "10"}
        with patch("agent_tools.common.MAX_SCAN_BYTES_PER_CALL", 8):
            first = execute_agent_tool("strings", string_args, bridge)
            self.assertTrue(first["ok"], first)
            self.assertEqual(first["data"]["strings"], [])
            self.assertTrue(first["limitations"]["has_more"])
            second = execute_agent_tool(
                "strings", {**string_args, "cursor": first["limitations"]["cursor"]}, bridge,
            )
        self.assertTrue(second["ok"], second)
        self.assertTrue(any(item["addr"] == "0xA00000" and item["text"] == "LONGSTRING"
                            for item in second["data"]["strings"]))

    def test_string_cursor_deeply_rejects_invalid_resume_state(self):
        bridge = AnalysisBridge()
        bridge.memory_regions = []
        bridge.pages = []
        raw = b"ALPHA\x00BETA\x00GAMMA\x00"
        bridge.add_region(0xB00000, raw, "cursor")
        args = {"addr": "0xB00000", "size": str(len(raw)), "count": "1"}
        first = execute_agent_tool("strings", args, bridge)
        self.assertTrue(first["ok"], first)
        payload = _decode_analysis_cursor(first["limitations"]["cursor"])
        self.assertIsNotNone(payload)
        assert payload is not None
        binding = {field: copy.deepcopy(payload[field]) for field in _CURSOR_BINDING_FIELDS}
        cases = []
        broken_address = copy.deepcopy(payload["resume"])
        broken_address["next_address"] = "0xDEADBEEF"
        cases.append(broken_address)
        broken_lane = copy.deepcopy(payload["resume"])
        broken_lane["stream"]["utf16"][0]["alignment"] = "1"
        cases.append(broken_lane)
        broken_read_ahead = copy.deepcopy(payload["resume"])
        broken_read_ahead["read_ahead_b64"] += "="
        cases.append(broken_read_ahead)

        for index, broken_resume in enumerate(cases):
            with self.subTest(index=index):
                damaged = _encode_analysis_cursor(binding, broken_resume, payload["last_key"])
                result = execute_agent_tool("strings", {**args, "cursor": damaged}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_CURSOR")


class SourceBindingClosureTests(unittest.TestCase):
    @staticmethod
    def _replace_data(payload):
        def mutate(result, params):
            _ = result, params
            return ok(copy.deepcopy(payload))
        return mutate

    def _assert_invalid_response(self, error):
        self.assertIsNotNone(error)
        nested = error.get("error") if isinstance(error, dict) else None
        code = error.get("code") if isinstance(error, dict) else None
        if code is None and isinstance(nested, dict):
            code = nested.get("code")
        self.assertEqual(code, "INVALID_RESPONSE", error)

    def _assert_fallback_function_observations(self, result):
        data_fields = {
            "calls": "calls",
            "branches": "branches",
            "returns": "returns",
            "string_references": "string_refs",
        }
        observations = {item["type"]: item for item in result["observations"]
                        if item.get("type") in data_fields}
        self.assertEqual(set(observations), set(data_fields))
        for observation_type, data_field in data_fields.items():
            observation = observations[observation_type]
            self.assertNotIn("count", observation)
            self.assertEqual(
                observation["observed_count"], len(result["data"][data_field]),
            )
            self.assertIs(observation["whole_function_count_available"], False)

    def _assert_native_function_observations(self, result):
        fact_types = {"calls", "branches", "returns", "string_references"}
        observations = [item for item in result["observations"]
                        if item.get("type") in fact_types]
        self.assertEqual({item["type"] for item in observations}, fact_types)
        for observation in observations:
            self.assertIn("count", observation)
            self.assertNotIn("observed_count", observation)
            self.assertNotIn("whole_function_count_available", observation)

    @staticmethod
    def _normalized_function_miss(result, params):
        _ = result, params
        return failure("COMMAND_FAILED", "Bridge command failed", {"ok": False})

    def test_collection_validators_reject_unknown_envelope_item_and_nested_keys(self):
        module = {
            "base": "0x100000", "size": "0x20020", "name": "notepad.exe",
            "path": r"C:\Windows\System32\notepad.exe",
        }
        module_list = {
            "modules": [{"base": module["base"], "size": module["size"],
                         "name": module["name"]}],
        }
        imports = {
            "module": module["name"], "module_base": module["base"], "count": 1,
            "imports": [import_record(0x100000, 0x1000, "send")],
        }
        exports = {
            "module": module["name"], "module_base": module["base"], "count": 1,
            "exports": [export_record(0x100000, 0x1100, "Exported")],
        }
        symbols = {
            "module_base": module["base"],
            "symbols": [{"address": "0x101200", "undecorated": "send", "type": "import"}],
        }
        memory_map = {"pages": [{
            "base": "0x100000", "size": "0x20020", "state": "0x1000",
            "protect": "0x4", "type": "0x20000", "info": "notepad.exe",
        }]}
        threads = {"threads": [thread_record()], "current_thread": "0x0"}
        breakpoints = [breakpoint_record()]
        memory_read = {"addr": "0x100000", "size": "0x4", "data": "00000000"}

        def read_error(payload):
            _, error = _read_memory_bytes_checked(
                lambda command, params: ok(copy.deepcopy(payload)),
                "0x100000", 4, "test memory read",
            )
            return error

        cases = [
            (
                "module-envelope",
                lambda: _module_list_checked(ok(module_list), "modules")[1],
                lambda: _module_list_checked(ok(with_unknown(module_list)), "modules")[1],
            ),
            (
                "module-item",
                lambda: _module_list_checked(ok(module_list), "modules")[1],
                lambda: _module_list_checked(
                    ok(with_unknown(module_list, "modules", 0)), "modules",
                )[1],
            ),
            (
                "module-info",
                lambda: _module_info_data_checked(
                    ok(module), "module info", requested_addr="0x100000",
                )[1],
                lambda: _module_info_data_checked(
                    ok(with_unknown(module)), "module info", requested_addr="0x100000",
                )[1],
            ),
            (
                "imports-envelope",
                lambda: _module_bound_collection_checked(
                    ok(imports), module, "imports", "imports",
                )[1],
                lambda: _module_bound_collection_checked(
                    ok(with_unknown(imports)), module, "imports", "imports",
                )[1],
            ),
            (
                "imports-item",
                lambda: _module_bound_collection_checked(
                    ok(imports), module, "imports", "imports",
                )[1],
                lambda: _module_bound_collection_checked(
                    ok(with_unknown(imports, "imports", 0)), module, "imports", "imports",
                )[1],
            ),
            (
                "exports-envelope",
                lambda: _module_bound_collection_checked(
                    ok(exports), module, "exports", "exports",
                )[1],
                lambda: _module_bound_collection_checked(
                    ok(with_unknown(exports)), module, "exports", "exports",
                )[1],
            ),
            (
                "exports-item",
                lambda: _module_bound_collection_checked(
                    ok(exports), module, "exports", "exports",
                )[1],
                lambda: _module_bound_collection_checked(
                    ok(with_unknown(exports, "exports", 0)), module, "exports", "exports",
                )[1],
            ),
            (
                "symbols-envelope",
                lambda: _symbols_response_checked(ok(symbols), module, "symbols")[1],
                lambda: _symbols_response_checked(
                    ok(with_unknown(symbols)), module, "symbols",
                )[1],
            ),
            (
                "symbols-item",
                lambda: _symbols_response_checked(ok(symbols), module, "symbols")[1],
                lambda: _symbols_response_checked(
                    ok(with_unknown(symbols, "symbols", 0)), module, "symbols",
                )[1],
            ),
            (
                "memory-map-envelope",
                lambda: _memory_map_pages_checked(ok(memory_map), "memory map")[1],
                lambda: _memory_map_pages_checked(
                    ok(with_unknown(memory_map)), "memory map",
                )[1],
            ),
            (
                "memory-map-item",
                lambda: _memory_map_pages_checked(ok(memory_map), "memory map")[1],
                lambda: _memory_map_pages_checked(
                    ok(with_unknown(memory_map, "pages", 0)), "memory map",
                )[1],
            ),
            (
                "thread-envelope",
                lambda: _threads_response_checked(ok(threads), "threads")[1],
                lambda: _threads_response_checked(ok(with_unknown(threads)), "threads")[1],
            ),
            (
                "thread-item",
                lambda: _threads_response_checked(ok(threads), "threads")[1],
                lambda: _threads_response_checked(
                    ok(with_unknown(threads, "threads", 0)), "threads",
                )[1],
            ),
            (
                "breakpoint-item",
                lambda: _breakpoints_response_checked(ok(breakpoints), "breakpoints")[1],
                lambda: _breakpoints_response_checked(
                    ok(with_unknown(breakpoints, 0)), "breakpoints",
                )[1],
            ),
            (
                "memory-read-envelope",
                lambda: read_error(memory_read),
                lambda: read_error(with_unknown(memory_read)),
            ),
        ]
        for case, valid_error, forged_error in cases:
            with self.subTest(case=case, shape="producer"):
                self.assertIsNone(valid_error())
            with self.subTest(case=case, shape="unknown-key"):
                self._assert_invalid_response(forged_error())

    def test_register_and_context_validators_reject_all_nested_unknown_keys(self):
        registers = x64_register_dump(rip="0x100000", rsp="0x800000")
        for path in ((), ("segments",), ("debug_regs",), ("xmm",), ("flags",)):
            with self.subTest(producer="registers", path=path):
                self.assertIsNone(_registers_response_checked(
                    ok(registers), "registers", require_ip=True,
                )[1])
                self._assert_invalid_response(_registers_response_checked(
                    ok(with_unknown(registers, *path)), "registers", require_ip=True,
                )[1])

        context = AnalysisBridge()("get_debug_state")["data"]
        for path in ((), ("last_event",), ("current",)):
            with self.subTest(producer="context", path=path):
                self.assertIsNone(_debug_context_payload_checked(context, "context")[1])
                self._assert_invalid_response(_debug_context_payload_checked(
                    with_unknown(context, *path), "context",
                )[1])

    def test_instruction_metadata_and_stack_validators_reject_unknown_keys(self):
        memory_read = {
            "method": "DbgMemRead",
            "width": "0x8",
            "available": True,
            "scalar_available": True,
            "bytes": "0001200000000000",
            "scalar_value": "0x200100",
            "byte_order": "little",
        }
        fact = instruction(
            0x100000,
            "mov",
            operands=[{
                "index": 0, "type": "memory", "text": "[rax]", "segment": "default",
                "constant": "0x0", "effective_address": "0x200100",
                "read": copy.deepcopy(memory_read),
            }],
            immediate={"value": "0x200100", "size": "0x8"},
            memory={
                "expression": "[rax]", "displacement_or_address": "0x0", "size": "0x8",
                "has_displacement_metadata": True, "effective_address": "0x200100",
                "read": copy.deepcopy(memory_read),
            },
        )
        instruction_cases = [
            ("instruction", with_unknown(fact)),
            ("symbol-details", with_unknown(fact, "symbol_details")),
            ("operand", with_unknown(fact, "operands", 0)),
            ("immediate", with_unknown(fact, "immediate")),
            ("memory", with_unknown(fact, "memory")),
        ]
        unknown_read = copy.deepcopy(fact)
        unknown_read["operands"][0]["read"]["unexpected"] = "forged"
        unknown_read["memory"]["read"]["unexpected"] = "forged"
        instruction_cases.append(("memory-read", unknown_read))
        self.assertIsNone(_instruction_fact_error(fact, "instruction"))
        for case, forged in instruction_cases:
            with self.subTest(producer="instruction", path=case):
                self._assert_invalid_response(_instruction_fact_error(forged, "instruction"))

        disassembly = {
            "address": "0x100000", "count": "0x1", "text": "",
            "instructions": [fact],
        }
        self.assertIsNone(_disassembly_response_checked(
            ok(disassembly), "0x100000", 1, "disassembly",
        )[1])
        self._assert_invalid_response(_disassembly_response_checked(
            ok(with_unknown(disassembly)), "0x100000", 1, "disassembly",
        )[1])

        function = {"ok": True, "start": "0x100000", "end": "0x100001", "size": "0x1"}
        self.assertIsNone(_function_info_response_checked(
            ok(function), "0x100000", "function",
        )[1])
        self._assert_invalid_response(_function_info_response_checked(
            ok(with_unknown(function)), "0x100000", "function",
        )[1])

        xrefs = {"addr": "0x100000", "count": "0x1",
                 "xrefs": [{"addr": "0x100010", "type": "call"}]}
        for case, forged in (
                ("envelope", with_unknown(xrefs)),
                ("item", with_unknown(xrefs, "xrefs", 0))):
            with self.subTest(producer="xrefs", path=case):
                self.assertIsNone(_xrefs_response_checked(
                    ok(xrefs), "0x100000", "xrefs",
                )[1])
                self._assert_invalid_response(_xrefs_response_checked(
                    ok(forged), "0x100000", "xrefs",
                )[1])

        for field, checker in (("label", _exact_label_checked),
                               ("comment", _exact_comment_checked)):
            producer = {"addr": "0x100000", field: "entry", "ok": True}
            with self.subTest(producer=field):
                self.assertIsNone(checker(ok(producer), "0x100000")[1])
                failure_data = checker(ok(with_unknown(producer)), "0x100000")[1]
                self._assert_invalid_response(failure_data)

        callstack = {
            "total": 1,
            "stack_words": "0x1",
            "callstack": [stack_frame(stack_words=1)],
        }
        stack_cases = [
            ("envelope", with_unknown(callstack)),
            ("frame", with_unknown(callstack, "callstack", 0)),
            ("from-details", with_unknown(callstack, "callstack", 0, "from_details")),
            ("to-details", with_unknown(callstack, "callstack", 0, "to_details")),
            ("word", with_unknown(callstack, "callstack", 0, "stack_words", 0)),
            ("word-details", with_unknown(
                callstack, "callstack", 0, "stack_words", 0, "details",
            )),
        ]
        self.assertIsNone(_call_stack_response_checked(
            ok(callstack), 1, "callstack",
        )[1])
        for case, forged in stack_cases:
            with self.subTest(producer="callstack", path=case):
                self._assert_invalid_response(_call_stack_response_checked(
                    ok(forged), 1, "callstack",
                )[1])

    def test_module_bound_collection_matrix_and_legal_controls(self):
        legal_import = import_record(0x100000, 0x1000, "send")
        legal_export = export_record(0x100000, 0x1100, "Exported")
        legal_symbol = {"address": "0x101200", "undecorated": "send", "type": "import"}

        control = AnalysisBridge()
        control.imports["0x100000"] = [legal_import]
        control.exports["0x100000"] = [legal_export]
        control.symbols["0x100000"] = [legal_symbol]
        accepted = execute_agent_tool("module_summary", {"module": "notepad.exe"}, control)
        self.assertTrue(accepted["ok"], accepted)
        self.assertFalse(accepted["limitations"]["partial"])
        self.assertEqual(accepted["data"]["imports"]["count"], 1)
        self.assertEqual(accepted["data"]["exports"]["count"], 1)
        self.assertEqual(accepted["data"]["symbols"]["count"], 1)
        self.assertTrue(any(signal["rule_id"] == "api.network.socket"
                            for signal in accepted["signals"]))

        cases = [
            ("enum_imports", {
                "module": "notepad.exe", "module_base": "0x200000", "count": 1,
                "imports": [legal_import],
            }),
            ("enum_imports", {
                "module": "notepad.exe", "module_base": "0x100000", "count": 1,
                "imports": [{**legal_import, "iat_va": "0X101000"}],
            }),
            ("enum_imports", {
                "module": "notepad.exe", "module_base": "0x100000",
                "imports": [legal_import],
            }),
            ("enum_exports", {
                "module": "user32.dll", "module_base": "0x100000", "count": 1,
                "exports": [legal_export],
            }),
            ("enum_exports", {
                "module": "notepad.exe", "module_base": "0x100000", "count": 1,
                "exports": [{key: value for key, value in legal_export.items() if key != "forwarded"}],
            }),
            ("enum_exports", {
                "module": "notepad.exe", "module_base": "0x100000", "count": 1,
                "exports": [{**legal_export, "va": "0X101100"}],
            }),
            ("get_symbols", {"module_base": "0x200000", "symbols": [legal_symbol]}),
            ("get_symbols", {
                "module_base": "0x100000",
                "symbols": [{**legal_symbol, "address": "0X101200"}],
            }),
            ("get_symbols", {
                "module_base": "0x100000",
                "symbols": [{key: value for key, value in legal_symbol.items() if key != "type"}],
            }),
            ("get_symbols", {
                "module_base": "0x100000",
                "symbols": [{**legal_symbol, "name": "forged-alias"}],
            }),
        ]
        for command, payload in cases:
            with self.subTest(command=command, payload=payload):
                bridge = MutatingAnalysisBridge({command: self._replace_data(payload)})
                result = execute_agent_tool("module_summary", {"module": "notepad.exe"}, bridge)
                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertTrue(any(source.startswith(f"{command}:0x100000:INVALID_RESPONSE")
                                    for source in result["limitations"]["failed_sources"]))
                self.assertFalse(any(signal["rule_id"].startswith("api.")
                                     for signal in result["signals"]))

    def test_forged_import_alias_is_rejected_before_signal_generation(self):
        bridge = AnalysisBridge()
        bridge.imports["0x100000"] = [{
            **import_record(0x100000, 0x1000, "MessageBoxW"),
            "undecorated_name": "",
            "undecorated": "send",
        }]

        result = execute_agent_tool("module_summary", {"module": "notepad.exe"}, bridge)

        self.assertTrue(result["ok"], result)
        self.assertTrue(result["limitations"]["partial"])
        self.assertTrue(any(
            source.startswith("enum_imports:0x100000:INVALID_RESPONSE")
            for source in result["limitations"]["failed_sources"]
        ))
        self.assertFalse(any(
            signal["rule_id"].startswith("api.") for signal in result["signals"]
        ))

    def test_debug_context_consistency_and_start_final_capture_are_strict(self):
        valid = AnalysisBridge()("get_debug_state")["data"]

        allowed = []
        for field in ("target_image", "thread_id"):
            payload = copy.deepcopy(valid)
            payload[field] = None
            allowed.append((f"null-{field}", payload))
        no_current = copy.deepcopy(valid)
        no_current.pop("current")
        allowed.append(("paused-without-current", no_current))
        running = copy.deepcopy(valid)
        running["state"] = "running"
        running.pop("current")
        allowed.append(("running", running))
        stopped = copy.deepcopy(valid)
        stopped.update({
            "state": "stopped", "target_active": False, "target_pid": None,
            "target_image": None, "thread_id": None,
        })
        stopped.pop("current")
        allowed.append(("stopped", stopped))
        for case, payload in allowed:
            with self.subTest(case=case, expected="accepted-producer-shape"):
                self.assertIsNone(_debug_context_payload_checked(payload, "context")[1])

        malformed = []
        for field, value in (
                ("target_active", False), ("target_pid", "01111"),
                ("target_generation", "04"), ("event_seq", "not-a-sequence"),
                ("thread_id", {}), ("target_image", {}),
                ("plugin_id", "04321:21464")):
            payload = copy.deepcopy(valid)
            payload[field] = value
            malformed.append((field, payload))
        bad_event = copy.deepcopy(valid)
        bad_event["last_event"]["process_id"] = "01111"
        malformed.append(("last-event", bad_event))
        running_with_current = copy.deepcopy(valid)
        running_with_current["state"] = "running"
        malformed.append(("running-current", running_with_current))
        stopped_with_target = copy.deepcopy(valid)
        stopped_with_target.update({"state": "stopped", "target_active": False})
        malformed.append(("stopped-target", stopped_with_target))

        for case, payload in malformed:
            with self.subTest(case=case, phase="start"):
                bridge = MutatingAnalysisBridge({
                    "get_debug_state": self._replace_data(payload),
                })
                result = execute_agent_tool("status", {}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

        unknown_context = with_unknown(valid, "last_event")

        def final_context_bridge(command, params=None):
            if command == "evaluate":
                return ok({"value": "0x1", "success": True})
            if command == "get_debug_state":
                return ok(copy.deepcopy(unknown_context))
            return failure("UNKNOWN_METHOD", command)

        final = execute_agent_tool("evaluate", {"expression": "1"}, final_context_bridge)
        self.assertFalse(final["ok"], final)
        self.assertEqual(final["error"]["code"], "INVALID_RESPONSE")
        self.assertNotIn("unexpected", final["context"])

    def test_context_drift_discards_evidence_for_every_current_source(self):
        def drift_mutator(field):
            reads = 0

            def mutate(result, params):
                nonlocal reads
                _ = params
                reads += 1
                data = copy.deepcopy(result["data"])
                if reads >= 3:
                    if field == "thread_id":
                        data["thread_id"] = "10"
                    elif field == "last_event":
                        data["last_event"] = {
                            "name": "load_dll", "debug_event_code": "6",
                            "process_id": data["target_pid"], "thread_id": "9",
                        }
                    else:
                        data["current"]["ip"] = "0x700124"
                return ok(data)

            return mutate

        for field in ("thread_id", "last_event", "current"):
            with self.subTest(field=field):
                bridge = MutatingAnalysisBridge({
                    "get_debug_state": drift_mutator(field),
                })
                result = execute_agent_tool(
                    "examine", {"addr": "0x100000", "size": "16"}, bridge,
                )

                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")
                self.assertEqual(result["observations"], [])
                self.assertEqual(result["derivations"], [])
                self.assertEqual(result["signals"], [])

    def test_current_location_consumers_bind_register_rip_but_explicit_scopes_do_not(self):
        def mismatched_bridge():
            bridge = AnalysisBridge()
            bridge.regs["rip"] = "0x100000"
            bridge.function = {
                "ok": True, "start": "0x100000", "end": "0x100000", "size": "0x0",
            }
            bridge.instructions = [
                instruction(0x100000, "call", display="call send",
                            call=True, target=0x200100),
            ]
            bridge.labels["0x200100"] = "ws2_32.send"
            bridge.imports["0x100000"] = [import_record(0x100000, 0x1000, "send")]
            bridge.xrefs = [{"addr": "0x100000", "type": "call"}]
            return bridge

        for tool, arguments in (
                ("current_call_args", {"stack_args": "0"}),
                ("module_summary", {"count": "1"}),
                ("analyze_function", {"count": "1"}),
                ("state", {"include_threads": False, "include_breakpoints": False})):
            with self.subTest(tool=tool, scope="current"):
                result = execute_agent_tool(tool, arguments, mismatched_bridge())
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")
                self.assertEqual(result["observations"], [])
                self.assertEqual(result["derivations"], [])
                self.assertEqual(result["signals"], [])

        explicit_module = mismatched_bridge()
        summary = execute_agent_tool(
            "module_summary", {"module": "notepad.exe", "count": "1"}, explicit_module,
        )
        self.assertTrue(summary["ok"], summary)
        self.assertFalse(any(command == "get_registers" for command, _ in explicit_module.calls))

        explicit_function = mismatched_bridge()
        analysis = execute_agent_tool(
            "analyze_function", {"addr": "0x100000", "count": "1"}, explicit_function,
        )
        self.assertTrue(analysis["ok"], analysis)
        self.assertEqual(analysis["data"]["addr"], "0x100000")
        self.assertIsNone(analysis["data"]["current_call_args"])

    def test_event_name_code_mapping_and_nullable_current_facts(self):
        valid = AnalysisBridge()("get_debug_state")["data"]
        known_events = {
            "1": "exception", "2": "create_thread", "3": "create_process",
            "4": "exit_thread", "5": "exit_process", "6": "load_dll",
            "7": "unload_dll", "8": "output_debug_string", "9": "rip_event",
        }
        for code, name in known_events.items():
            with self.subTest(code=code, name=name, expected="accepted"):
                payload = copy.deepcopy(valid)
                payload["last_event"].update({"name": name, "debug_event_code": code})
                self.assertIsNone(_debug_context_payload_checked(payload, "context")[1])

        impossible = copy.deepcopy(valid)
        impossible["last_event"].update({"name": "exception", "debug_event_code": "6"})
        bridge = MutatingAnalysisBridge({
            "get_debug_state": self._replace_data(impossible),
        })
        rejected = execute_agent_tool("status", {}, bridge)
        self.assertFalse(rejected["ok"], rejected)
        self.assertEqual(rejected["error"]["code"], "INVALID_RESPONSE")

        no_current = copy.deepcopy(valid)
        no_current.pop("current")
        self.assertIsNone(_debug_context_payload_checked(no_current, "context")[1])
        bridge = MutatingAnalysisBridge({
            "get_debug_state": self._replace_data(no_current),
        })
        unavailable = execute_agent_tool(
            "state", {"include_threads": False, "include_breakpoints": False}, bridge,
        )
        self.assertFalse(unavailable["ok"], unavailable)
        self.assertEqual(unavailable["error"]["code"], "CURRENT_LOCATION_UNAVAILABLE")

    def test_selected_thread_binds_context_id_not_thread_number(self):
        def state_with(bridge):
            bridge.instructions = [instruction(0x700123, "nop", display="nop")]
            return execute_agent_tool(
                "state", {"include_breakpoints": False}, bridge,
            )

        control = AnalysisBridge()
        control.threads = [thread_record(number="0xDEAD", thread_id="0x9")]
        accepted = state_with(control)
        self.assertTrue(accepted["ok"], accepted)
        self.assertFalse(accepted["limitations"]["partial"])
        self.assertEqual(accepted["data"]["threads"]["list"][0]["id"], "0x9")

        mismatch = AnalysisBridge()
        mismatch.threads = [thread_record(number="0x9", thread_id="0xA")]
        rejected = state_with(mismatch)
        self.assertFalse(rejected["ok"], rejected)
        self.assertEqual(rejected["error"]["code"], "CONTEXT_CHANGED")
        self.assertEqual(rejected["observations"], [])

        def omit_context_thread(result, params):
            _ = params
            data = copy.deepcopy(result["data"])
            data["thread_id"] = None
            return ok(data)

        nullable = state_with(MutatingAnalysisBridge({
            "get_debug_state": omit_context_thread,
            "get_threads": self._replace_data({
                "threads": [thread_record(number="0x9", thread_id="0xA")],
                "current_thread": "0x0",
            }),
        }))
        self.assertTrue(nullable["ok"], nullable)
        self.assertTrue(nullable["limitations"]["partial"])
        self.assertIsNone(nullable["data"]["threads"])
        self.assertIn("get_threads:CURRENT_THREAD_UNAVAILABLE",
                      nullable["limitations"]["failed_sources"])

    def test_invalid_and_empty_current_thread_are_never_complete_observations(self):
        for tool, arguments in (("status", {}), ("state", {"include_breakpoints": False})):
            with self.subTest(tool=tool, case="invalid-index"):
                invalid = MutatingAnalysisBridge({
                    "get_threads": self._replace_data({
                        "threads": [thread_record(number="0x7")],
                        "current_thread": "0x1",
                    }),
                })
                result = execute_agent_tool(tool, arguments, invalid)
                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertIn("get_threads", result["limitations"]["failed_sources"])

            with self.subTest(tool=tool, case="empty-sentinel"):
                empty = MutatingAnalysisBridge({
                    "get_threads": self._replace_data({
                        "threads": [], "current_thread": "0x0",
                    }),
                })
                result = execute_agent_tool(tool, arguments, empty)
                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertIn(
                    "get_threads:EMPTY_UNVERIFIED",
                    result["limitations"]["failed_sources"],
                )

    def test_selected_module_identity_cannot_redirect_or_resize_scans(self):
        foreign = {
            "base": "0x200000", "size": "0x10000", "name": "user32.dll",
            "path": r"C:\Windows\System32\user32.dll",
        }
        cases = [
            ("foreign-base", {"get_module_info": self._replace_data(foreign)}),
            ("wrong-name", {"get_module_info": self._replace_data({
                "base": "0x100000", "size": "0x20020", "name": "renamed.exe",
                "path": r"C:\Windows\System32\notepad.exe",
            })}),
            ("wrong-size", {"get_module_info": self._replace_data({
                "base": "0x100000", "size": "0x20000", "name": "notepad.exe",
                "path": r"C:\Windows\System32\notepad.exe",
            })}),
        ]
        for case, mutators in cases:
            with self.subTest(case=case):
                bridge = MutatingAnalysisBridge(mutators)
                result = execute_agent_tool("strings", {"module": "notepad.exe"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertFalse(any(command == "read_memory" for command, _ in bridge.calls))

        for module_arg in ("0x100000", ""):
            with self.subTest(selection="base" if module_arg else "current-ip"):
                bridge = MutatingAnalysisBridge({"get_module_info": self._replace_data(foreign)})
                args = {"module": module_arg} if module_arg else {}
                result = execute_agent_tool("module_summary", args, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertFalse(any(command == "read_memory" for command, _ in bridge.calls))

        def selected_with_path(result, params):
            _ = params
            data = copy.deepcopy(result["data"])
            data["modules"][0]["path"] = r"C:\Windows\System32\notepad.exe"
            return ok(data)

        bridge = MutatingAnalysisBridge({
            "get_modules": selected_with_path,
            "get_module_info": self._replace_data({
                "base": "0x100000", "size": "0x20020", "name": "notepad.exe",
                "path": r"C:\Temp\redirected.exe",
            }),
        })
        result = execute_agent_tool("strings", {"module": "notepad.exe"}, bridge)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
        self.assertFalse(any(command == "read_memory" for command, _ in bridge.calls))

        control = AnalysisBridge()
        accepted = execute_agent_tool("strings", {"module": "notepad.exe", "count": "1"}, control)
        self.assertTrue(accepted["ok"], accepted)
        self.assertEqual(accepted["data"]["coverage"]["scope"]["base"], "0x100000")
        self.assertEqual(accepted["data"]["coverage"]["scope"]["size"], "0x20020")

    def test_function_info_is_bound_to_requested_address_and_inclusive_end(self):
        valid = AnalysisBridge()
        accepted = execute_agent_tool("analyze_function", {"addr": "0x100000"}, valid)
        self.assertTrue(accepted["ok"], accepted)
        self.assertEqual(accepted["data"]["function"]["source"], "x64dbg")

        cases = [
            {"ok": True, "start": "0x200000", "end": "0x200100", "size": "0x100"},
            {"ok": True, "start": "0X100000", "end": "0x100100", "size": "0x100"},
            {"ok": True, "start": "0x100000", "end": "0x100100"},
            {"ok": True, "start": "0x100000", "end": "0x100100", "size": "0xFF"},
            {"ok": True, "start": "0x100001", "end": "0x100100", "size": "0xFF"},
            {"ok": False, "start": "0x100000", "end": "0x100100", "size": "0x100"},
        ]
        for payload in cases:
            with self.subTest(payload=payload):
                bridge = MutatingAnalysisBridge({
                    "get_function_info": self._replace_data(payload),
                })
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertEqual(result["data"]["function"]["source"], "forward_window")
                self.assertTrue(any(source == "get_function_info:0x100000:INVALID_RESPONSE"
                                    for source in result["limitations"]["failed_sources"]))
                self.assertEqual(result["signals"], [])

    def test_inclusive_function_end_preserves_terminal_ret_and_single_byte_functions(self):
        multibyte_ret = instruction(0x100000, "ret", display="ret")
        multibyte_ret.update({
            "size": "0x2", "bytes": "C390", "bytes_text": "C3 90",
        })
        cases = (
            (
                "terminal-ret",
                {"ok": True, "start": "0x100000", "end": "0x100001", "size": "0x1"},
                [instruction(0x100000, "nop", display="nop"),
                 instruction(0x100001, "ret", display="ret")],
                "0x100002",
                "0x100001",
            ),
            (
                "single-byte",
                {"ok": True, "start": "0x100000", "end": "0x100000", "size": "0x0"},
                [instruction(0x100000, "ret", display="ret")],
                "0x100001",
                "0x100000",
            ),
            (
                "multibyte-terminal",
                {"ok": True, "start": "0x100000", "end": "0x100001", "size": "0x1"},
                [multibyte_ret],
                "0x100002",
                "0x100000",
            ),
        )
        for case, function, instructions, expected_end, return_addr in cases:
            with self.subTest(case=case):
                bridge = AnalysisBridge()
                bridge.function = function
                bridge.instructions = instructions
                bridge.xrefs = [{"addr": "0x100000", "type": "call"}]

                result = execute_agent_tool(
                    "analyze_function",
                    {"addr": "0x100000", "count": str(len(instructions))},
                    bridge,
                )

                self.assertTrue(result["ok"], result)
                self.assertEqual(result["data"]["function"]["source"], "x64dbg")
                self.assertFalse(result["limitations"]["partial"])
                self.assertFalse(result["limitations"]["truncated"])
                self.assertIn(
                    {"addr": return_addr, "mnemonic": "ret"},
                    result["data"]["returns"],
                )
                self._assert_native_function_observations(result)
                disasm_params = next(
                    params for command, params in bridge.calls if command == "disassemble"
                )
                self.assertEqual(disasm_params["end"], expected_end)

    def test_uint64_max_inclusive_function_omits_overflowing_exclusive_end(self):
        maximum = "0xFFFFFFFFFFFFFFFF"
        bridge = AnalysisBridge()
        bridge.function = {"ok": True, "start": maximum, "end": maximum, "size": "0x0"}
        bridge.instructions = [instruction(0xFFFFFFFFFFFFFFFF, "ret", display="ret")]
        bridge.modules = [{
            "base": maximum, "size": "0x1", "name": "edge.dll",
            "path": r"C:\fixture\edge.dll",
        }]
        bridge.xrefs = [{"addr": maximum, "type": "call"}]

        result = execute_agent_tool(
            "analyze_function", {"addr": maximum, "count": "1"}, bridge,
        )

        self.assertTrue(result["ok"], result)
        self.assertEqual(result["data"]["function"]["source"], "x64dbg")
        self.assertEqual(result["data"]["returns"], [{"addr": maximum, "mnemonic": "ret"}])
        self.assertFalse(result["limitations"]["partial"])
        self.assertFalse(result["limitations"]["truncated"])
        self._assert_native_function_observations(result)
        disasm_params = next(
            params for command, params in bridge.calls if command == "disassemble"
        )
        self.assertNotIn("end", disasm_params)

    def test_inclusive_function_uncovered_suffix_is_partial_and_truncated(self):
        undecoded_stop = instruction(0x100000, "", decoded=False)
        undecoded_stop["size"] = "0x0"
        for field in ("bytes_ok", "bytes", "bytes_text"):
            undecoded_stop.pop(field)

        two_byte_nop = instruction(0x100000, "nop", display="nop")
        two_byte_nop.update({
            "size": "0x2", "bytes": "6690", "bytes_text": "66 90",
        })
        cases = (
            (
                "count-cap-before-end",
                {"ok": True, "start": "0x100000", "end": "0x100002", "size": "0x2"},
                [instruction(0x100000, "nop"), instruction(0x100001, "nop")],
                "2",
            ),
            (
                "zero-size-decoder-stop",
                {"ok": True, "start": "0x100000", "end": "0x100001", "size": "0x1"},
                [undecoded_stop],
                "2",
            ),
            (
                "uncovered-suffix",
                {"ok": True, "start": "0x100000", "end": "0x100003", "size": "0x3"},
                [two_byte_nop],
                "4",
            ),
        )
        for case, function, instructions, count in cases:
            with self.subTest(case=case):
                bridge = AnalysisBridge()
                bridge.function = function
                bridge.instructions = instructions
                bridge.xrefs = [{"addr": "0x100000", "type": "call"}]

                result = execute_agent_tool(
                    "analyze_function", {"addr": "0x100000", "count": count}, bridge,
                )

                self.assertTrue(result["ok"], result)
                self.assertEqual(result["data"]["function"]["source"], "x64dbg")
                self.assertEqual(result["data"]["calls"], [])
                self.assertEqual(result["data"]["returns"], [])
                self.assertTrue(result["limitations"]["partial"])
                self.assertTrue(result["limitations"]["truncated"])

    def test_symbol_fallback_reports_only_observed_window_counts(self):
        decoded_call = instruction(
            0x100000, "call", display="call 0x200100", call=True, target=0x200100,
        )
        decoded_call.update({
            "size": "0x5", "bytes": "E8FB001000", "bytes_text": "E8 FB 00 10 00",
        })
        decoder_stop = instruction(0x100005, "", decoded=False)
        decoder_stop["size"] = "0x0"
        for field in ("bytes_ok", "bytes", "bytes_text"):
            decoder_stop.pop(field)

        complete = [copy.deepcopy(decoded_call)]
        complete.extend(instruction(address, "nop") for address in range(0x100005, 0x100010))
        cases = (
            ("complete-derived-window", complete, "20", False, None),
            ("instruction-cap", [decoded_call, instruction(0x100005, "nop")],
             "2", True, None),
            ("decoder-stop", [decoded_call, decoder_stop], "20", True,
             "disassemble:0x100005:DECODE_UNAVAILABLE"),
            ("uncovered-suffix", [decoded_call], "20", True, None),
        )
        for case, instructions, count, truncated, decode_failure in cases:
            with self.subTest(case=case):
                bridge = MutatingAnalysisBridge({
                    "get_function_info": self._normalized_function_miss,
                })
                bridge.symbols["0x100000"] = [
                    {"address": "0x100000", "undecorated": "entry", "type": "symbol"},
                    {"address": "0x100010", "undecorated": "next", "type": "symbol"},
                ]
                bridge.instructions = copy.deepcopy(instructions)
                bridge.labels["0x200100"] = "send"
                bridge.xrefs = [{"addr": "0x100000", "type": "call"}]

                result = execute_agent_tool(
                    "analyze_function", {"addr": "0x100000", "count": count}, bridge,
                )

                self.assertTrue(result["ok"], result)
                self.assertEqual(result["data"]["function"]["source"], "symbols")
                self.assertTrue(result["limitations"]["partial"])
                self.assertIs(result["limitations"]["truncated"], truncated)
                summary = result["data"]["summary"].casefold()
                self.assertTrue(
                    "observed" in summary and ("prefix" in summary or "window" in summary),
                    summary,
                )
                self._assert_fallback_function_observations(result)
                failed_sources = result["limitations"]["failed_sources"]
                self.assertEqual(len(failed_sources), len(set(failed_sources)))
                for signal in result["signals"]:
                    self.assertTrue(any(
                        "incomplete or unverified observed window" in limitation.casefold()
                        for limitation in signal["limitations"]
                    ), signal)
                if decode_failure:
                    self.assertIn(decode_failure, failed_sources)
                    self.assertTrue(any(
                        signal["rule_id"] == "api.network.socket"
                        for signal in result["signals"]
                    ))

    def test_forward_fallback_cap_and_decoder_stop_are_incomplete(self):
        decoded_call = instruction(
            0x100000, "call", display="call 0x200100", call=True, target=0x200100,
        )
        decoded_call.update({
            "size": "0x5", "bytes": "E8FB001000", "bytes_text": "E8 FB 00 10 00",
        })
        decoder_stop = instruction(0x100005, "", decoded=False)
        decoder_stop["size"] = "0x0"
        for field in ("bytes_ok", "bytes", "bytes_text"):
            decoder_stop.pop(field)
        no_decode = instruction(0x100000, "", decoded=False)
        no_decode["size"] = "0x0"
        for field in ("bytes_ok", "bytes", "bytes_text"):
            no_decode.pop(field)

        cases = (
            ("instruction-cap", [decoded_call, instruction(0x100005, "nop")],
             "2", None, True),
            ("decoder-stop", [decoded_call, decoder_stop], "20",
             "disassemble:0x100005:DECODE_UNAVAILABLE", True),
            ("no-decode", [no_decode], "20",
             "disassemble:0x100000:DECODE_UNAVAILABLE", False),
        )
        for case, instructions, count, decode_failure, expect_signal in cases:
            with self.subTest(case=case):
                bridge = MutatingAnalysisBridge({
                    "get_function_info": self._normalized_function_miss,
                })
                bridge.instructions = copy.deepcopy(instructions)
                bridge.labels["0x200100"] = "send"
                bridge.xrefs = [{"addr": "0x100000", "type": "call"}]

                result = execute_agent_tool(
                    "analyze_function", {"addr": "0x100000", "count": count}, bridge,
                )

                self.assertTrue(result["ok"], result)
                self.assertEqual(result["data"]["function"]["source"], "forward_window")
                self.assertTrue(result["limitations"]["partial"])
                self.assertTrue(result["limitations"]["truncated"])
                summary = result["data"]["summary"].casefold()
                self.assertTrue(
                    "observed" in summary and ("prefix" in summary or "window" in summary),
                    summary,
                )
                self._assert_fallback_function_observations(result)
                failed_sources = result["limitations"]["failed_sources"]
                self.assertEqual(len(failed_sources), len(set(failed_sources)))
                for signal in result["signals"]:
                    self.assertTrue(any(
                        "incomplete or unverified observed window" in limitation.casefold()
                        for limitation in signal["limitations"]
                    ), signal)
                if decode_failure:
                    self.assertIn(decode_failure, failed_sources)
                self.assertIs(
                    any(signal["rule_id"] == "api.network.socket"
                        for signal in result["signals"]),
                    expect_signal,
                )

    def test_required_disassembly_envelope_and_sequence_matrix(self):
        def mutation(case):
            def mutate(result, params):
                data = copy.deepcopy(result["data"])
                if case == "wrong-address":
                    data["address"] = "0x200000"
                elif case == "noncanonical-address":
                    data["address"] = "0X100000"
                elif case == "missing-count":
                    data.pop("count")
                elif case == "wrong-count":
                    data["count"] = "0x1"
                elif case == "foreign-first":
                    data["instructions"][0]["address"] = "0x200000"
                elif case == "noncanonical-first":
                    data["instructions"][0]["address"] = "0X100000"
                elif case == "gap":
                    data["instructions"] = [
                        instruction(0x100000, "nop"), instruction(0x100002, "nop"),
                    ]
                return ok(data)
            return mutate

        for case in ("wrong-address", "noncanonical-address", "missing-count", "wrong-count",
                     "foreign-first", "noncanonical-first", "gap"):
            with self.subTest(case=case):
                bridge = MutatingAnalysisBridge({"disassemble": mutation(case)})
                result = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")
                self.assertEqual(result["signals"], [])

        bridge = AnalysisBridge()
        bridge.function = {"ok": True, "start": "0x100000", "end": "0x100001", "size": "0x1"}
        bridge.instructions = [
            instruction(0x100000, "nop"), instruction(0x100001, "nop"),
            instruction(0x100002, "nop"),
        ]
        out_of_range = execute_agent_tool("analyze_function", {"addr": "0x100000"}, bridge)
        self.assertFalse(out_of_range["ok"], out_of_range)
        self.assertEqual(out_of_range["error"]["code"], "INVALID_RESPONSE")

        current = AnalysisBridge()
        current.current_ip = "0x100000"
        current.regs["rip"] = current.current_ip
        current.instructions = [instruction(0x100100, "call", call=True, target=0x200100)]
        wrong_current = execute_agent_tool("current_call_args", {"stack_args": "0"}, current)
        self.assertFalse(wrong_current["ok"], wrong_current)
        self.assertEqual(wrong_current["error"]["code"], "INVALID_RESPONSE")
        self.assertEqual(wrong_current["signals"], [])

    def test_xref_metadata_callstack_register_and_map_matrix(self):
        xref_cases = [
            {"addr": "0x200000", "count": "0x0", "xrefs": []},
            {"addr": "0x100000", "xrefs": []},
            {"addr": "0x100000", "count": "0x1",
             "xrefs": [{"addr": "0X100010", "type": "call"}]},
        ]
        for payload in xref_cases:
            with self.subTest(endpoint="get_xrefs", payload=payload):
                bridge = MutatingAnalysisBridge({"get_xrefs": self._replace_data(payload)})
                result = execute_agent_tool("xrefs", {"addr": "0x100000"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

        for command, field in (("get_label", "label"), ("get_comment", "comment")):
            with self.subTest(endpoint=command):
                bridge = MutatingAnalysisBridge({command: self._replace_data({
                    "addr": "0x200000", field: "forged", "ok": True,
                })})
                result = execute_agent_tool("examine", {"addr": "0x100000", "size": "16"}, bridge)
                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertIsNone(result["data"][field])
                self.assertTrue(any(source.startswith(f"{command}:0x100000:INVALID_RESPONSE")
                                    for source in result["limitations"]["failed_sources"]))

        def normalized_miss(field):
            def mutate(result, params):
                _ = result
                return failure("COMMAND_FAILED", "Bridge command failed", {
                    "addr": str(params["addr"]), field: "", "ok": False,
                })
            return mutate

        misses = MutatingAnalysisBridge({
            "get_label": normalized_miss("label"),
            "get_comment": normalized_miss("comment"),
        })
        no_metadata = execute_agent_tool("examine", {"addr": "0x100000", "size": "16"}, misses)
        self.assertTrue(no_metadata["ok"], no_metadata)
        self.assertFalse(no_metadata["limitations"]["partial"])

        valid_frame = {
            "addr": "0x800000", "from": "0x100000", "to": "0x100001",
            "index": 0, "current": True, "stack_addr": "0x800000",
            "return_to": "0x100001",
            "from_details": {"address": "0x100000", "display": "notepad.exe+0x0"},
            "to_details": {"address": "0x100001", "display": "notepad.exe+0x1"},
            "stack_words": [],
        }
        callstack_control = MutatingAnalysisBridge({
            "get_call_stack": self._replace_data({
                "total": 1, "stack_words": "0x0", "callstack": [valid_frame],
            }),
        })
        accepted_stack = execute_agent_tool("stack", {"count": "1"}, callstack_control)
        self.assertTrue(accepted_stack["ok"], accepted_stack)
        self.assertEqual(accepted_stack["data"]["frames"][0]["ret"], "0x100001")

        for payload in (
                {"total": 0, "stack_words": "0x1", "callstack": []},
                {"stack_words": "0x0", "callstack": []},
                {"total": 1, "stack_words": "0x0",
                 "callstack": [{key: value for key, value in valid_frame.items()
                                if key != "return_to"}]},
        ):
            with self.subTest(endpoint="get_call_stack", payload=payload):
                bridge = MutatingAnalysisBridge({
                    "get_call_stack": self._replace_data(payload),
                })
                result = execute_agent_tool("stack", {}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

        for register_mutation in (
                {"rip": "0x100000"},
                {"rip": "0X100000"},
                {"rip": "0x100000", "rcx": "0X1"},
                {"rip": "0x100000", "eip": "0x200000"},
                {"rcx": "0x1"},
        ):
            with self.subTest(endpoint="get_registers", payload=register_mutation):
                bridge = MutatingAnalysisBridge({
                    "get_registers": self._replace_data(register_mutation),
                })
                result = execute_agent_tool("current_call_args", {"stack_args": "0"}, bridge)
                self.assertFalse(result["ok"], result)
                self.assertEqual(result["error"]["code"], "INVALID_RESPONSE")

        def noncanonical_page(result, params):
            _ = params
            data = copy.deepcopy(result["data"])
            data["pages"][0]["base"] = "0X100000"
            return ok(data)

        bad_map = MutatingAnalysisBridge({"get_memory_map": noncanonical_page})
        map_result = execute_agent_tool("search", {"find": "bytes", "pattern": "90"}, bad_map)
        self.assertFalse(map_result["ok"], map_result)
        self.assertEqual(map_result["error"]["code"], "INVALID_RESPONSE")

        def noncanonical_module(result, params):
            _ = params
            data = copy.deepcopy(result["data"])
            data["modules"][0]["base"] = "0X100000"
            return ok(data)

        bad_modules = MutatingAnalysisBridge({"get_modules": noncanonical_module})
        module_result = execute_agent_tool("symbols", {"query": "send"}, bad_modules)
        self.assertFalse(module_result["ok"], module_result)
        self.assertEqual(module_result["error"]["code"], "INVALID_RESPONSE")

    def test_optional_disassembly_is_partial_and_context_changes_discard_results(self):
        bridge = AnalysisBridge()
        bridge.xrefs = [{"addr": "0x100010", "type": "call"}]
        bridge.instructions = [instruction(0x200000, "call", call=True, target=0x200100)]
        enriched = execute_agent_tool("xrefs", {"addr": "0x100000"}, bridge)
        self.assertTrue(enriched["ok"], enriched)
        self.assertTrue(enriched["limitations"]["partial"])
        self.assertIsNone(enriched["data"]["xrefs"][0]["instruction"])
        self.assertFalse(any(signal["rule_id"].startswith("api.") for signal in enriched["signals"]))

        changed = AnalysisBridge()
        changed.change_on_read = "event"
        result = execute_agent_tool("examine", {"addr": "0x100000", "size": "16"}, changed)
        self.assertFalse(result["ok"], result)
        self.assertEqual(result["error"]["code"], "CONTEXT_CHANGED")

    def test_thread_breakpoint_and_movement_watch_sources_are_checked(self):
        thread = thread_record(number="0x1")
        breakpoint = {
            "address": "0x700123", "enabled": True, "active": True,
            "singleshoot": False, "name": "entry", "module": "ntdll.dll",
            "slot": "0x0", "type_ex": "0x0", "hw_size": "0x0", "hit_count": "0x0",
            "fast_resume": False, "silent": False, "break_condition": "",
            "log_text": "", "log_condition": "", "command_text": "",
            "command_condition": "", "type": "normal",
        }
        control = MutatingAnalysisBridge({
            "get_threads": self._replace_data({"threads": [thread], "current_thread": "0x0"}),
            "get_breakpoints": self._replace_data([breakpoint]),
        })
        control.instructions = [instruction(0x700123, "nop")]
        accepted = execute_agent_tool("state", {}, control)
        self.assertTrue(accepted["ok"], accepted)
        self.assertEqual(accepted["data"]["threads"]["list"][0]["id"], "0x9")
        self.assertEqual(accepted["data"]["breakpoints"][0]["addr"], "0x700123")

        bad_thread = MutatingAnalysisBridge({
            "get_threads": self._replace_data({
                "threads": [{**thread, "cip": "0X700123"}], "current_thread": "0x0",
            }),
        })
        bad_thread.instructions = [instruction(0x700123, "nop")]
        thread_result = execute_agent_tool("state", {"include_breakpoints": False}, bad_thread)
        self.assertTrue(thread_result["ok"], thread_result)
        self.assertTrue(thread_result["limitations"]["partial"])
        self.assertIsNone(thread_result["data"]["threads"])
        self.assertIn("get_threads", thread_result["limitations"]["failed_sources"])

        bad_breakpoint = MutatingAnalysisBridge({
            "get_breakpoints": self._replace_data([{**breakpoint, "address": "0X700123"}]),
        })
        bad_breakpoint.instructions = [instruction(0x700123, "nop")]
        breakpoint_result = execute_agent_tool("state", {"include_threads": False}, bad_breakpoint)
        self.assertTrue(breakpoint_result["ok"], breakpoint_result)
        self.assertTrue(breakpoint_result["limitations"]["partial"])
        self.assertIsNone(breakpoint_result["data"]["breakpoints"])
        self.assertIn("get_breakpoints", breakpoint_result["limitations"]["failed_sources"])

        def foreign_read(result, params):
            data = copy.deepcopy(result["data"])
            data["addr"] = "0x200000"
            return ok(data)

        class StepBridge(MutatingAnalysisBridge):
            def __call__(self, command: str, params: dict | None = None):
                if command == "step_in":
                    self.calls.append((command, copy.deepcopy(params)))
                    self.current_ip = "0x100001"
                    self.regs["rip"] = self.current_ip
                    self.instructions = [instruction(0x100001, "nop")]
                    return ok({"state": "paused"})
                return super().__call__(command, params)

        movement = StepBridge({"read_memory": foreign_read})
        movement.current_ip = "0x100000"
        movement.regs["rip"] = movement.current_ip
        watched = execute_agent_tool(
            "step_into", {"watch_addrs": ["0x100000"], "include_disasm": False}, movement,
        )
        self.assertTrue(watched["ok"], watched)
        self.assertTrue(watched["limitations"]["partial"])
        self.assertIsNone(watched["data"]["watched_memory"]["0x100000"])
        self.assertTrue(any(source.endswith(":INVALID_RESPONSE")
                            for source in watched["limitations"]["failed_sources"]))

    def test_empty_xrefs_are_explicitly_uncertain_and_nonempty_xrefs_are_complete(self):
        for tool, args in (
                ("xrefs", {"addr": "0x100000"}),
                ("analyze_function", {"addr": "0x100000"}),
                ("info", {"addr": "0x100000", "include_xrefs": True}),
        ):
            with self.subTest(tool=tool):
                bridge = AnalysisBridge()
                result = execute_agent_tool(tool, args, bridge)
                self.assertTrue(result["ok"], result)
                self.assertTrue(result["limitations"]["partial"])
                self.assertIn(
                    "get_xrefs:0x100000:EMPTY_UNVERIFIED",
                    result["limitations"]["failed_sources"],
                )
                warning_text = " ".join(result["limitations"]["warnings"])
                self.assertIn("cannot distinguish no records", warning_text)
                self.assertIn("do not conclude", warning_text)

        bridge = AnalysisBridge()
        bridge.xrefs = [{"addr": "0x100000", "type": "call"}]
        complete = execute_agent_tool("xrefs", {"addr": "0x100000"}, bridge)
        self.assertTrue(complete["ok"], complete)
        self.assertFalse(complete["limitations"]["partial"])
        self.assertNotIn("EMPTY_UNVERIFIED", json.dumps(complete))


if __name__ == "__main__":
    unittest.main()
