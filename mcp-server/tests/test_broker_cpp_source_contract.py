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
        cls.action_gate = (ROOT / "bridge-plugin/src/common/broker_action_gate.cpp").read_text(encoding="utf-8")
        cls.transactions = (ROOT / "bridge-plugin/src/common/broker_action_transactions.cpp").read_text(encoding="utf-8")
        cls.deadline_cleanup = (ROOT / "bridge-plugin/src/common/deadline_cleanup.cpp").read_text(encoding="utf-8")
        cls.emergency = (ROOT / "bridge-plugin/src/common/emergency_handle.cpp").read_text(encoding="utf-8")
        cls.listener_admission = (ROOT / "bridge-plugin/src/common/listener_admission.cpp").read_text(encoding="utf-8")
        cls.deferred = (ROOT / "bridge-plugin/src/common/deferred_cleanup.cpp").read_text(encoding="utf-8")
        cls.http = (ROOT / "bridge-plugin/src/transport/http_server.cpp").read_text(encoding="utf-8")
        cls.owned_handle = (ROOT / "bridge-plugin/src/common/owned_handle.cpp").read_text(encoding="utf-8")
        cls.owned_listener = (ROOT / "bridge-plugin/src/common/owned_listener.cpp").read_text(encoding="utf-8")
        cls.fixture = (ROOT / "bridge-plugin/tests/deferred_unload_fixture.cpp").read_text(encoding="utf-8")
        cls.lifecycle_harness = (ROOT / "bridge-plugin/tests/lifecycle_timing.cpp").read_text(encoding="utf-8")
        cls.contract_batch = (ROOT / "bridge-plugin/tests/run_contract_tests.bat").read_text(encoding="utf-8")
        cls.cmake = (ROOT / "bridge-plugin/CMakeLists.txt").read_text(encoding="utf-8")
        cls.build_bat = (ROOT / "bridge-plugin/build.bat").read_text(encoding="utf-8")
        cls.all_native_sources = "\n".join(
            path.read_text(encoding="utf-8")
            for path in (ROOT / "bridge-plugin").rglob("*")
            if path.suffix in {".cpp", ".h"}
        )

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
        self.assertLess(shutdown.index("lifecycle_acquire_lock_until"), shutdown.index("broker_run_shutdown_transaction"))
        self.assertLess(shutdown.index("broker_run_shutdown_transaction"), shutdown.index("ReleaseSRWLockExclusive"))

    def test_irreversible_actions_share_the_production_stop_gate(self) -> None:
        create = _function_body(self.broker, "static bool create_broker_process")
        assign = _function_body(self.broker, "static bool assign_broker_job")
        resume = _function_body(self.broker, "static bool resume_broker_process")
        publish = _function_body(self.broker, "static bool publish_broker_process")
        emergency_publish = _function_body(self.broker, "static bool publish_emergency_broker_process")
        self.assertIn("CreateProcessA", create)
        self.assertIn("AssignProcessToJobObject", assign)
        self.assertIn("ResumeThread", resume)
        self.assertIn("g_hBrokerProcess = context->process.hProcess", publish)
        self.assertIn("DuplicateHandle", emergency_publish)
        self.assertIn("emergency_handle_publish(&g_emergencyBroker", emergency_publish)
        self.assertIn("broker_stop_requested()", resume)
        self.assertIn("broker_stop_requested()", publish)
        rollback = _function_body(self.broker, "static void rollback_broker_process")
        self.assertIn("EMERGENCY_HANDLE_MISMATCH", publish)
        self.assertIn("CloseHandle(context->emergencyDuplicate)", publish)
        self.assertIn("CloseHandle(context->emergencyDuplicate)", rollback)
        self.assertIn("context->cleanupOwnsEmergency &&", rollback)
        self.assertIn(")) ||\n            (context->jobAssigned && InterlockedCompareExchange(&g_hardBrokerJobClosed", rollback)
        launch = _function_body(self.broker, "static broker_start_result launch_owned_broker_locked")
        self.assertIn("broker_run_launch_transaction(&g_brokerActionGate", launch)

        retained = _function_body(self.broker, "static bool run_retained_process_transaction")
        ensure = _function_body(self.broker, "static broker_start_result ensure_owned_broker_locked")
        self.assertIn("broker_run_retained_transaction(&g_brokerActionGate", retained)
        self.assertIn("run_retained_process_transaction(&retained)", ensure)
        for signature, action in (
            ("static bool retained_process_terminate", "TerminateProcess"),
            ("static bool retained_process_close", "CloseHandle(g_hBrokerProcess)"),
            ("static bool retained_process_replace", "g_hBrokerProcess = NULL"),
        ):
            self.assertIn(action, _function_body(self.broker, signature))

        launch_wrapper = _function_body(self.transactions, "bool broker_run_launch_transaction")
        retained_wrapper = _function_body(self.transactions, "bool broker_run_retained_transaction")
        launch_run = _function_body(self.transactions, "static bool run_launch")
        retained_run = _function_body(self.transactions, "static bool run_retained")
        self.assertIn("broker_action_gate_run(gate, run_launch", launch_wrapper)
        self.assertIn("broker_action_gate_run(gate, run_retained", retained_wrapper)
        for stage in ("create", "publishEmergency", "assignJob", "resume", "publish", "rollback"):
            self.assertIn(stage, launch_run)
        self.assertGreaterEqual(launch_run.count("broker_action_gate_stop_requested"), 3)
        for stage in ("probe", "terminate", "close", "replace"):
            self.assertIn(stage, retained_run)
        self.assertIn("broker_action_gate_stop_requested", retained_run)

        run = _function_body(self.action_gate, "bool broker_action_gate_run(")
        stop = _function_body(self.action_gate, "bool broker_action_gate_commit_stop_until")
        self.assertIn("AcquireSRWLockExclusive(&gate->lock)", run)
        self.assertIn("stopRequested", run)
        self.assertIn("acquire_until(&gate->lock", stop)
        self.assertEqual(self.broker.count("TerminateProcess("), 5)

        for production_file in ("broker_action_transactions.cpp", "deadline_cleanup.cpp",
                                "emergency_handle.cpp", "listener_admission.cpp",
                                "owned_handle.cpp", "owned_listener.cpp"):
            self.assertIn(production_file, self.cmake)
            self.assertIn(production_file, self.build_bat)
            self.assertIn(production_file, self.contract_batch)
        self.assertIn("broker_run_launch_transaction", self.lifecycle_harness)
        self.assertIn("broker_run_retained_transaction", self.lifecycle_harness)
        self.assertIn("deadline_cleanup_run", self.lifecycle_harness)
        self.assertIn("test_final_commit_miss_emergency_cleanup", self.lifecycle_harness)
        self.assertIn("test_listener_late_publish_is_sealed", self.lifecycle_harness)
        self.assertIn("test_info_metadata_action_is_seal_aware", self.lifecycle_harness)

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
        self.assertLess(plugstop.index("request_broker_action_stop"), plugstop.index("SetEvent(g_hCleanupRequestEvent)"))
        self.assertNotIn("commit_broker_action_stop_until", plugstop)

        coordinator = _function_body(self.plugin, "static DWORD WINAPI cleanup_coordinator_thread")
        self.assertIn("deferred_cleanup_run(&plan)", coordinator)
        owned_release = _function_body(self.plugin, "static void release_plugin_owned_resources")
        self.assertIn("deadline_cleanup_run(&plan", owned_release)
        self.assertNotIn("INFINITE", owned_release)

        graceful = _function_body(self.plugin, "static bool try_joined_graceful_cleanup_until")
        self.assertLess(graceful.index("lifecycle_wait_operation_until"), graceful.index("lifecycle_wait_handle_until"))
        self.assertLess(graceful.index("lifecycle_wait_handle_until"), graceful.index("shutdown_owned_broker_until"))
        self.assertNotIn("INFINITE", graceful)

        deadline_owned = _function_body(self.plugin, "static bool release_deadline_owned_resources")
        self.assertLess(deadline_owned.index("seal_http_listener_for_cleanup"),
                        deadline_owned.index("release_emergency_broker_for_cleanup"))
        self.assertLess(deadline_owned.index("release_emergency_broker_for_cleanup"),
                        deadline_owned.index("release_owned_broker_job_for_cleanup"))
        self.assertLess(deadline_owned.index("release_owned_broker_job_for_cleanup"),
                        deadline_owned.index("clear_http_listener_metadata_until"))
        hard = _function_body(self.deadline_cleanup, "bool deadline_cleanup_run")
        self.assertLess(hard.index("commitStopUntil(plan->context, softDeadline)"),
                        hard.index("result->graceful = plan->tryGracefulUntil"))
        self.assertLess(hard.index("commitStopUntil(plan->context, commitDeadline)"),
                        hard.index("if(!plan->releaseOwnedResources"))
        self.assertLess(hard.index("if(!plan->releaseOwnedResources"),
                        hard.index("plan->signalOwnedResourcesReleased(plan->context)"))
        self.assertNotIn("commitStopUntil(plan->context, plan->deadline)", hard)
        self.assertNotIn("if(!result->stopCommitted)", hard)
        self.assertNotIn("INFINITE", hard)

        late = _function_body(self.plugin, "static void drain_plugin_workers")
        late_commit = late.index("commit_broker_action_stop")
        active_wait = late.index("lifecycle_wait_operation")
        watchdog_wait = late.index("WaitForSingleObject(watchdog, INFINITE)")
        process_reap = late.index("force_shutdown_owned_broker_after_watchdog")
        http_wait = late.index("WaitForSingleObject(http, INFINITE)")
        worker_wait = late.index("wait_for_http_clients(INFINITE)")
        self.assertLess(late_commit, active_wait)
        self.assertLess(active_wait, watchdog_wait)
        self.assertLess(watchdog_wait, process_reap)
        self.assertLess(process_reap, http_wait)
        self.assertLess(http_wait, worker_wait)

        listener_release = _function_body(self.http, "bool release_http_listener_for_cleanup_until")
        self.assertIn("seal_http_listener_for_cleanup", listener_release)
        self.assertIn("clear_http_listener_metadata_until", listener_release)
        http_thread = _function_body(self.http, "DWORD WINAPI http_thread")
        self.assertLess(http_thread.index("listener_admission_begin_publish"), http_thread.index("socket(AF_INET"))
        self.assertIn("listener_admission_finish_publish(&g_httpAdmission", http_thread)
        self.assertIn("listener_admission_close_if(&g_httpAdmission", http_thread)
        self.assertNotIn("listener_admission_initialize", http_thread)

        admission_publish = _function_body(self.listener_admission, "bool listener_admission_finish_publish")
        admission_metadata = _function_body(self.listener_admission, "bool listener_admission_run_metadata")
        admission_seal = _function_body(self.listener_admission, "bool listener_admission_seal_until")
        admission_clear = _function_body(self.listener_admission, "bool listener_admission_clear_metadata_until")
        self.assertIn("metadataSealed", admission_publish)
        self.assertIn("owned_listener_publish", admission_publish)
        self.assertIn("listener_admission_begin_publish", admission_metadata)
        self.assertIn("AcquireSRWLockExclusive(&admission->metadataLock)", admission_metadata)
        self.assertIn("metadataSealed", admission_metadata)
        self.assertIn("OWNED_LISTENER_EMPTY", admission_metadata)
        self.assertIn("OWNED_LISTENER_HANDLE", admission_metadata)
        self.assertIn("listener_admission_cancel_publish", admission_metadata)
        self.assertIn("listener_admission_seal(admission)", admission_seal)
        self.assertIn("publishers", admission_clear)
        self.assertIn("acquire_until", admission_clear)

        metadata_writer = _function_body(self.http, "static void write_http_instance_metadata")
        listener_metadata = _function_body(self.http, "static void publish_http_listener_metadata")
        instance_info = _function_body(self.http, "void send_instance_info")
        self.assertIn("write_instance_file()", metadata_writer)
        self.assertIn("write_http_instance_metadata(NULL)", listener_metadata)
        self.assertIn("listener_admission_run_metadata(&g_httpAdmission", instance_info)
        self.assertIn("write_http_instance_metadata", instance_info)
        self.assertLess(instance_info.index("listener_admission_run_metadata"),
                        instance_info.index("build_instance_info_json"))
        self.assertIn("send_http_response", instance_info)
        self.assertNotIn("write_instance_file()", instance_info)
        self.assertEqual(self.http.count("write_instance_file();"), 1)
        self.assertEqual(self.all_native_sources.count("write_instance_file("), 3)

        job_release = _function_body(self.broker, "bool release_owned_broker_job_for_cleanup")
        self.assertIn("take_broker_job", job_release)
        emergency_release = _function_body(self.broker, "bool release_emergency_broker_for_cleanup")
        self.assertIn("emergency_handle_seal_take", emergency_release)
        self.assertIn("g_hardBrokerTerminationIssued", emergency_release)
        late_force = _function_body(self.broker, "static bool force_shutdown_broker_action")
        self.assertIn("!InterlockedCompareExchange(&g_hardBrokerTerminationIssued", late_force)
        self.assertEqual(self.plugin.count("release_http_listener_for_cleanup();"), 1)
        self.assertIn("release_http_listener_for_cleanup();", late)

        deferred = _function_body(self.deferred, "bool deferred_cleanup_run")
        self.assertLess(deferred.index("releaseOwnedResources"), deferred.index("drainWorkers"))
        self.assertLess(deferred.index("drainWorkers"), deferred.index("releaseFinalResources"))
        self.assertIn("deferred_cleanup_run(&plan)", self.fixture)
        self.assertNotIn("TerminateThread", self.all_native_sources)

    def test_runtime_conflict_clears_state_and_notifies_once(self) -> None:
        transition = _function_body(self.broker, "static void transition_runtime_broker_conflict")
        for state in ("&g_mcpRunning", "&g_running", "&g_sessionRegistered", "&g_conflictLogged"):
            self.assertIn(state, transition)
        self.assertIn("if(firstNotification)", transition)
        self.assertNotIn("g_runtimeConflictLogged", self.broker)

        state_change = _function_body(self.lifecycle, "bool lifecycle_transition_runtime_conflict")
        for state in ("mcpRunning", "bridgeRunning", "sessionRegistered"):
            self.assertIn(f"InterlockedExchange({state}, 0)", state_change)
        self.assertIn("InterlockedCompareExchange(notificationGate, 1, 0)", state_change)

        start = _function_body(self.plugin, "static void start_mcp_server_locked")
        stale_workers = start.index("if(g_hHttpThread || g_hWatchdogThread)")
        self.assertLess(start.index("load_broker_config()"), stale_workers)
        self.assertIn("cleanup in progress", start)
        stale_cleanup = start[stale_workers : start.index("if(InterlockedCompareExchange(&g_mcpRunning, 1", stale_workers)]
        self.assertEqual(stale_cleanup.count("stop_mcp_server_locked(false)"), 1)
        self.assertLess(stale_cleanup.index("http_clients_quiescent()"), stale_cleanup.index("reset_broker_action_stop()"))
        self.assertLess(stale_cleanup.index("stop_mcp_server_locked(false)"), stale_cleanup.index("reset_broker_action_stop()"))

        reset = _function_body(self.broker, "void reset_broker_notifications")
        self.assertIn("InterlockedExchange(&g_conflictLogged, 0)", reset)


if __name__ == "__main__":
    unittest.main()
