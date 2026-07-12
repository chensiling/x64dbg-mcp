from pathlib import Path
import re
import unittest


ROOT = Path(__file__).resolve().parents[2]


def _function_body(source: str, signature: str) -> str:
    start = source.index(signature)
    opening = source.index("{", start)
    depth = 0
    quote = ""
    escaped = False
    line_comment = False
    block_comment = False
    index = opening
    while index < len(source):
        char = source[index]
        following = source[index + 1] if index + 1 < len(source) else ""
        if line_comment:
            if char == "\n":
                line_comment = False
        elif block_comment:
            if char == "*" and following == "/":
                block_comment = False
                index += 1
        elif quote:
            if escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = ""
        elif char == "/" and following == "/":
            line_comment = True
            index += 1
        elif char == "/" and following == "*":
            block_comment = True
            index += 1
        elif char in ('"', "'"):
            quote = char
        elif char == "{":
            depth += 1
        elif char == "}":
            depth -= 1
            if depth == 0:
                return source[opening : index + 1]
        index += 1
    raise AssertionError(f"unterminated C++ function: {signature}")


class BrokerCppSourceContractTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls) -> None:
        cls.broker = (ROOT / "bridge-plugin/src/transport/broker.cpp").read_text(encoding="utf-8")
        cls.owned_io = (ROOT / "bridge-plugin/src/transport/owned_socket_io.cpp").read_text(encoding="utf-8")
        cls.socket_owner = (ROOT / "bridge-plugin/src/transport/socket_owner.cpp").read_text(encoding="utf-8")
        cls.plugin = (ROOT / "bridge-plugin/src/plugin.cpp").read_text(encoding="utf-8")
        cls.lifecycle = (ROOT / "bridge-plugin/src/common/lifecycle_gate.cpp").read_text(encoding="utf-8")

    def test_connected_owner_gate_precedes_first_request_byte(self) -> None:
        request = _function_body(self.broker, "static bool broker_request_internal")
        connect = request.index("connect(sock")
        checked_prefix = request.index("send_owned_socket_prefix")
        body_send = request.index("broker_send_all")
        self.assertLess(connect, checked_prefix)
        self.assertLess(checked_prefix, body_send)
        self.assertNotIn("send(", request[connect:checked_prefix])

        owned_send = _function_body(self.owned_io, "bool send_owned_socket_prefix")
        owner_gate = owned_send.index("get_connected_server_pid")
        first_send = owned_send.index("send(socket")
        self.assertLess(owner_gate, first_send)
        self.assertGreaterEqual(owned_send.count("retained_process_matches"), 3)

        exact_owner = _function_body(self.socket_owner, "connected_socket_owner_result get_connected_server_pid")
        self.assertLess(exact_owner.index("getsockname"), exact_owner.index("GetExtendedTcpTable"))
        self.assertLess(exact_owner.index("getpeername"), exact_owner.index("GetExtendedTcpTable"))
        for field in ("dwLocalAddr", "dwLocalPort", "dwRemoteAddr", "dwRemotePort", "dwOwningPid"):
            self.assertIn(field, exact_owner)

    def test_every_managed_request_path_is_serialized_by_broker_lock(self) -> None:
        direct_calls = list(re.finditer(r"\bbroker_request_internal\(", self.broker))
        self.assertEqual(len(direct_calls), 4)

        request = _function_body(self.broker, "bool broker_request(")
        self.assertLess(request.index("lifecycle_acquire_lock_until"), request.index("broker_request_internal"))
        self.assertLess(request.index("broker_request_internal"), request.index("ReleaseSRWLockExclusive"))

        health = _function_body(self.broker, "bool broker_health_ok")
        self.assertLess(health.index("AcquireSRWLockExclusive"), health.index("probe_owned_broker_locked"))
        self.assertLess(health.index("probe_owned_broker_locked"), health.index("ReleaseSRWLockExclusive"))

        ensure = _function_body(self.broker, "broker_start_result ensure_owned_broker(")
        self.assertLess(ensure.index("AcquireSRWLockExclusive"), ensure.index("ensure_owned_broker_locked"))
        self.assertLess(ensure.index("ensure_owned_broker_locked"), ensure.index("ReleaseSRWLockExclusive"))

        shutdown = _function_body(self.broker, "bool shutdown_owned_broker_until")
        self.assertLess(shutdown.index("lifecycle_acquire_lock_until"), shutdown.index("shutdown_owned_broker_locked"))
        self.assertLess(shutdown.index("shutdown_owned_broker_locked"), shutdown.index("ReleaseSRWLockExclusive"))

    def test_launch_stop_gates_surround_create_assign_and_resume(self) -> None:
        launch = _function_body(self.broker, "static broker_start_result launch_owned_broker_locked")
        create = launch.index("CreateProcessA")
        assign = launch.index("AssignProcessToJobObject")
        resume = launch.index("ResumeThread")
        self.assertLess(create, assign)
        self.assertLess(assign, resume)
        self.assertIn("broker_stop_requested()", launch[:create])
        self.assertIn("broker_stop_requested()", launch[create:assign])
        self.assertIn("broker_stop_requested()", launch[assign:resume])

    def test_menu_operations_and_unload_cleanup_have_one_owner(self) -> None:
        start = _function_body(self.plugin, "void start_mcp_server()")
        stop = _function_body(self.plugin, "bool stop_mcp_server(bool unregisterSession)")
        for operation in (start, stop):
            self.assertLess(operation.index("lifecycle_try_begin_operation"), operation.index("lifecycle_end_operation"))

        plugstop = _function_body(self.plugin, 'extern "C" __declspec(dllexport) bool plugstop()')
        self.assertIn("InterlockedCompareExchange(&g_pluginUnloading, 1, 0)", plugstop)
        self.assertIn("SetEvent(g_hCleanupRequestEvent)", plugstop)
        self.assertNotIn("shutdown_owned_broker", plugstop)
        self.assertNotIn("CloseHandle(g_hWatchdogThread)", plugstop)

        coordinator = _function_body(self.plugin, "static DWORD WINAPI cleanup_coordinator_thread")
        operation_gate = coordinator.index("lifecycle_wait_operation_until")
        watchdog_join = coordinator.index("lifecycle_wait_handle_until(watchdog")
        broker_shutdown = coordinator.index("shutdown_owned_broker_until")
        self.assertLess(operation_gate, watchdog_join)
        self.assertLess(watchdog_join, broker_shutdown)
        self.assertIn("g_unloadDeadline", coordinator[operation_gate:broker_shutdown])

    def test_runtime_conflict_clears_state_and_notifies_once(self) -> None:
        transition = _function_body(self.broker, "static void transition_runtime_broker_conflict")
        for state in ("&g_mcpRunning", "&g_running", "&g_sessionRegistered", "&g_runtimeConflictLogged"):
            self.assertIn(state, transition)
        self.assertIn("if(firstNotification)", transition)

        state_change = _function_body(self.lifecycle, "bool lifecycle_transition_runtime_conflict")
        for state in ("mcpRunning", "bridgeRunning", "sessionRegistered"):
            self.assertIn(f"InterlockedExchange({state}, 0)", state_change)
        self.assertIn("InterlockedCompareExchange(notificationGate, 1, 0)", state_change)

        reset = _function_body(self.broker, "void reset_broker_notifications")
        self.assertIn("InterlockedExchange(&g_runtimeConflictLogged, 0)", reset)


if __name__ == "__main__":
    unittest.main()
