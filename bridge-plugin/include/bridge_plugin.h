#ifndef MCP_BRIDGE_PLUGIN_H
#define MCP_BRIDGE_PLUGIN_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <Windows.h>
#include <stdio.h>
#include <stdarg.h>

#include "bridgemain.h"
#include "_plugins.h"
#include "_dbgfunctions.h"
#include "_scriptapi_label.h"
#include "_scriptapi_comment.h"
#include "_scriptapi_module.h"
#include "_scriptapi_symbol.h"
#include "jansson.h"
#include "protocol.h"
#include "address_parser.h"
#include "instruction_facts.h"
#include "context_guard.h"
#include "memory_width.h"
#include "socket_owner.h"
#include "lifecycle_gate.h"
#include "module_lifetime.h"
#include "owned_socket_io.h"
#include "broker_action_gate.h"
#include "broker_action_transactions.h"
#include "deadline_cleanup.h"
#include "deferred_cleanup.h"
#include "owned_listener.h"
#include "owned_handle.h"
#include "emergency_handle.h"
#include "listener_admission.h"

// ---------------------------------------------------------------------------
// Global state
// ---------------------------------------------------------------------------
extern HANDLE g_hHttpThread;
extern HANDLE g_hWatchdogThread;
extern HANDLE g_hBrokerProcess;
extern HANDLE g_hStopEvent;
extern HANDLE g_hHttpReadyEvent;
extern volatile LONG g_running;
extern volatile LONG g_httpStartSucceeded;
extern int g_pluginHandle;
extern HMODULE g_hModule;
extern volatile LONG g_mcpRunning;
extern unsigned short g_httpPort;
extern char g_instanceFile[MAX_PATH];
extern volatile LONG g_sessionRegistered;

struct broker_config
{
    char brokerUrl[256];
    char pythonPath[MAX_PATH];
    char serverScript[MAX_PATH];
    char webRoot[MAX_PATH];
    DWORD watchdogIntervalMs;
    int failuresBeforeNotify;
    bool autoRestartBroker;
};

extern broker_config g_brokerConfig;

// ---------------------------------------------------------------------------
// Command handler type and dispatch
// ---------------------------------------------------------------------------
typedef void (*cmd_handler)(json_t* req, json_t* params, json_t** out_resp);

struct handler_entry
{
    const char* method;
    cmd_handler handler;
};

cmd_handler get_handler(const char* method);
void process_request(json_t* req, char* out_buf, size_t out_buf_size);

// ---------------------------------------------------------------------------
// Utility functions (src/common/util.cpp)
// ---------------------------------------------------------------------------
void hex_encode(const unsigned char* data, size_t len, char* out);
size_t hex_decode(const char* hex, unsigned char* out);
void log_msg(const char* format, ...);
bool get_addr_param(json_t* params, const char* key, duint* out);
bool require_addr_param(json_t* params, const char* key, const char* id, duint* out, json_t** out_resp);
bool get_int_param(json_t* params, const char* key, duint defaultVal, duint* out);
json_t* addr_json(duint value);
json_t* json_string_safe(const char* value);
char* json_escape(const char* src);
json_t* build_value_response(const char* id, json_t* data);
json_t* build_error_response_code(const char* id, const char* code, const char* msg);
json_t* build_error_response(const char* id, const char* msg);

// ---------------------------------------------------------------------------
// Debug state helpers (src/commands/debug.cpp)
// ---------------------------------------------------------------------------
const char* get_debug_state_string();
bool build_debug_context(json_t** outContext);
void mcp_debug_callback(CBTYPE cbType, void* callbackInfo);

// ---------------------------------------------------------------------------
// Breakpoint helpers (src/commands/breakpoints.cpp)
// ---------------------------------------------------------------------------
const char* bp_type_to_string(BPXTYPE type);
bool get_bp_type_param(json_t* params, BPXTYPE* out, char* err, size_t errSize);
bool resolve_bp_ref(duint addr, BPXTYPE requestedType, BP_REF* ref, BPXTYPE* actualType);

struct text_capture
{
    char* value;
    size_t valueSize;
};

void capture_text_callback(const char* text, void* userdata);
bool read_break_condition(duint addr, BPXTYPE requestedType, char* out, size_t outSize, BPXTYPE* actualType);
bool write_break_condition(duint addr, BPXTYPE requestedType, const char* condition, BPXTYPE* actualType, char* err, size_t errSize);

// ---------------------------------------------------------------------------
// Command handlers (src/commands/*.cpp)
// ---------------------------------------------------------------------------
void handle_read_memory(json_t* req, json_t* params, json_t** out_resp);
void handle_write_memory(json_t* req, json_t* params, json_t** out_resp);
json_t* describe_disasm_address(duint addr, char* outDisplay, size_t displaySize, char* outSymbol, size_t symbolSize);
void handle_disassemble(json_t* req, json_t* params, json_t** out_resp);
void handle_get_registers(json_t* req, json_t* params, json_t** out_resp);
void handle_set_register(json_t* req, json_t* params, json_t** out_resp);
void handle_get_breakpoints(json_t* req, json_t* params, json_t** out_resp);
void handle_set_breakpoint(json_t* req, json_t* params, json_t** out_resp);
void handle_delete_breakpoint(json_t* req, json_t* params, json_t** out_resp);
void handle_toggle_breakpoint(json_t* req, json_t* params, json_t** out_resp);
void handle_get_debug_state(json_t* req, json_t* params, json_t** out_resp);
void handle_run(json_t* req, json_t* params, json_t** out_resp);
void handle_pause(json_t* req, json_t* params, json_t** out_resp);
void handle_stop(json_t* req, json_t* params, json_t** out_resp);
void handle_step_in(json_t* req, json_t* params, json_t** out_resp);
void handle_step_over(json_t* req, json_t* params, json_t** out_resp);
void handle_step_out(json_t* req, json_t* params, json_t** out_resp);
void handle_get_modules(json_t* req, json_t* params, json_t** out_resp);
void handle_get_module_info(json_t* req, json_t* params, json_t** out_resp);
void handle_get_symbols(json_t* req, json_t* params, json_t** out_resp);
void handle_evaluate(json_t* req, json_t* params, json_t** out_resp);
void handle_get_memory_map(json_t* req, json_t* params, json_t** out_resp);
json_t* describe_stack_address(duint addr);
void handle_get_call_stack(json_t* req, json_t* params, json_t** out_resp);
void handle_get_label(json_t* req, json_t* params, json_t** out_resp);
void handle_set_label(json_t* req, json_t* params, json_t** out_resp);
void handle_get_comment(json_t* req, json_t* params, json_t** out_resp);
void handle_set_comment(json_t* req, json_t* params, json_t** out_resp);
void handle_assemble(json_t* req, json_t* params, json_t** out_resp);
void handle_get_threads(json_t* req, json_t* params, json_t** out_resp);
void handle_get_breakpoint_condition(json_t* req, json_t* params, json_t** out_resp);
void handle_set_breakpoint_condition(json_t* req, json_t* params, json_t** out_resp);
void handle_clear_breakpoint_condition(json_t* req, json_t* params, json_t** out_resp);
void handle_get_function_info(json_t* req, json_t* params, json_t** out_resp);
void handle_get_xrefs(json_t* req, json_t* params, json_t** out_resp);
void handle_enum_labels(json_t* req, json_t* params, json_t** out_resp);
void handle_enum_comments(json_t* req, json_t* params, json_t** out_resp);
void handle_enum_imports(json_t* req, json_t* params, json_t** out_resp);
void handle_enum_exports(json_t* req, json_t* params, json_t** out_resp);
void handle_cmd_exec(json_t* req, json_t* params, json_t** out_resp);

// ---------------------------------------------------------------------------
// HTTP server (src/transport/http_server.cpp)
// ---------------------------------------------------------------------------
bool send_all(SOCKET sock, const char* data, int len);
void send_http_response(SOCKET client, int status, const char* reason, const char* contentType, const char* body);
int get_http_content_length(const char* headers);
void send_instance_info(SOCKET client);
void handle_http_client(SOCKET client);
DWORD WINAPI http_client_thread(LPVOID param);
bool bind_http_socket(SOCKET listenSocket, unsigned short* outPort);
DWORD WINAPI http_thread(LPVOID param);
bool prepare_http_clients();
void interrupt_http_clients();
bool http_clients_quiescent();
bool wait_for_http_clients(DWORD timeoutMs);
void cleanup_http_transport();
bool initialize_http_listener_admission();
bool reset_http_listener_for_start();
bool seal_http_listener_for_cleanup();
bool clear_http_listener_metadata_until(ULONGLONG deadline);
bool release_http_listener_for_cleanup();
bool release_http_listener_for_cleanup_until(ULONGLONG deadline);

// ---------------------------------------------------------------------------
// Broker management (src/transport/broker.cpp)
// ---------------------------------------------------------------------------
void get_target_hint(char* out, size_t outSize);
bool get_plugin_config_dir(char* out, size_t outSize);
bool is_absolute_path(const char* path);
void resolve_relative_path(const char* baseDir, char* path, size_t pathSize);
void load_broker_config();
bool parse_http_url(const char* url, char* host, size_t hostSize, unsigned short* port, char* path, size_t pathSize);
bool broker_request(const char* method, const char* pathSuffix, const char* body, char* response, size_t responseSize);
bool broker_health_ok();
enum broker_start_result
{
    BROKER_START_OWNED_HEALTHY,
    BROKER_START_PORT_IN_USE,
    BROKER_START_IDENTITY_MISMATCH,
    BROKER_START_FAILED,
};
broker_start_result ensure_owned_broker(bool interactiveConflict);
void request_broker_action_stop();
bool commit_broker_action_stop_until(ULONGLONG deadline);
void commit_broker_action_stop();
void reset_broker_action_stop();
bool shutdown_owned_broker_until(ULONGLONG deadline);
void force_shutdown_owned_broker_after_watchdog();
bool release_owned_broker_job_for_cleanup();
bool release_emergency_broker_for_cleanup();
void notify_broker_down_once();
void reset_broker_notifications();
void register_or_unregister_session();
DWORD WINAPI watchdog_thread(LPVOID param);

// ---------------------------------------------------------------------------
// MCP server lifecycle (src/plugin.cpp)
// ---------------------------------------------------------------------------
#define MENU_ENTRY_START_MCP 1
#define MENU_ENTRY_STOP_MCP  2
void start_mcp_server();
bool stop_mcp_server(bool unregisterSession = true);

// ---------------------------------------------------------------------------
// Instance file management (src/transport/instance_file.cpp)
// ---------------------------------------------------------------------------
json_t* build_instance_info_json();
void delete_instance_file();
bool write_instance_file();

#endif // MCP_BRIDGE_PLUGIN_H
