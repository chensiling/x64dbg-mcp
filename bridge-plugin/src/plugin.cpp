#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Global state definitions
// ---------------------------------------------------------------------------
HANDLE g_hHttpThread = NULL;
HANDLE g_hWatchdogThread = NULL;
HANDLE g_hBrokerProcess = NULL;
HANDLE g_hStopEvent = NULL;
HANDLE g_hHttpReadyEvent = NULL;
volatile LONG g_running = 0;
volatile LONG g_httpStartSucceeded = 0;
int g_pluginHandle = 0;
HMODULE g_hModule = NULL;
unsigned short g_httpPort = 0;
char g_instanceFile[MAX_PATH] = {0};
volatile LONG g_sessionRegistered = 0;
volatile LONG g_mcpRunning = 0;

static HANDLE g_hCleanupRequestEvent = NULL;
static HANDLE g_hCleanupCompleteEvent = NULL;
static HANDLE g_hCleanupAcknowledgedEvent = NULL;
static volatile LONG g_pluginUnloading = 0;
static volatile LONG g_lifecycleOperationActive = 0;
static ULONGLONG g_unloadDeadline = 0;

#define UNLOAD_SOFT_FALLBACK_MARGIN_MS 750
#define UNLOAD_OWNED_RELEASE_RESERVE_MS 100

broker_config g_brokerConfig = {
    "http://127.0.0.1:21463",
    "python",
    "",
    "",
    3000,
    3,
    true,
};

// ---------------------------------------------------------------------------
// MCP server lifecycle
// ---------------------------------------------------------------------------

static DWORD remaining_before(ULONGLONG deadline)
{
    return lifecycle_deadline_remaining(deadline);
}

static void close_global_handle(HANDLE* handle)
{
    HANDLE value = (HANDLE)InterlockedExchangePointer((PVOID volatile*)handle, NULL);
    if(value)
        CloseHandle(value);
}

struct plugin_cleanup_context
{
    deadline_cleanup_result hardResult;
    volatile LONG cleanupCompleteSignaled;
};

static void signal_cleanup_complete(plugin_cleanup_context* context)
{
    if(InterlockedCompareExchange(&context->cleanupCompleteSignaled, 1, 0) == 0)
        SetEvent(g_hCleanupCompleteEvent);
}

static bool commit_cleanup_stop_until(void* context, ULONGLONG deadline)
{
    (void)context;
    return commit_broker_action_stop_until(deadline);
}

static bool try_joined_graceful_cleanup_until(void* context, ULONGLONG deadline)
{
    (void)context;
    if(!lifecycle_wait_operation_until(&g_lifecycleOperationActive, deadline))
        return false;
    HANDLE watchdog = g_hWatchdogThread;
    if(watchdog && !lifecycle_wait_handle_until(watchdog, deadline))
        return false;
    return shutdown_owned_broker_until(deadline);
}

static bool release_deadline_owned_resources(void* rawContext)
{
    (void)rawContext;
    bool listenerReleased = seal_http_listener_for_cleanup();
    bool emergencyReleased = release_emergency_broker_for_cleanup();
    bool jobReleased = release_owned_broker_job_for_cleanup();
    bool metadataCleared = clear_http_listener_metadata_until(g_unloadDeadline);
    InterlockedExchange(&g_sessionRegistered, 0);
    g_httpPort = 0;
    delete_instance_file();
    return listenerReleased && emergencyReleased && jobReleased && metadataCleared;
}

static void signal_deadline_owned_resources_released(void* rawContext)
{
    signal_cleanup_complete((plugin_cleanup_context*)rawContext);
}

static void release_plugin_owned_resources(void* rawContext)
{
    plugin_cleanup_context* context = (plugin_cleanup_context*)rawContext;
    deadline_cleanup_plan plan = {
        context,
        g_unloadDeadline,
        UNLOAD_SOFT_FALLBACK_MARGIN_MS,
        UNLOAD_OWNED_RELEASE_RESERVE_MS,
        commit_cleanup_stop_until,
        try_joined_graceful_cleanup_until,
        release_deadline_owned_resources,
        signal_deadline_owned_resources_released,
    };
    if(!deadline_cleanup_run(&plan, &context->hardResult))
        log_msg("[MCP Bridge] Hard cleanup missed the owned-resource deadline; cleanup continues under the module lifetime guard");
}

static void drain_plugin_workers(void* rawContext)
{
    plugin_cleanup_context* context = (plugin_cleanup_context*)rawContext;
    if(!context->hardResult.stopCommitted)
    {
        commit_broker_action_stop();
        context->hardResult.stopCommitted = true;
    }
    if(!context->hardResult.ownedResourcesReleased)
    {
        release_http_listener_for_cleanup();
        release_emergency_broker_for_cleanup();
        release_owned_broker_job_for_cleanup();
        InterlockedExchange(&g_sessionRegistered, 0);
        g_httpPort = 0;
        delete_instance_file();
        signal_cleanup_complete(context);
    }

    lifecycle_wait_operation(&g_lifecycleOperationActive);
    HANDLE watchdog = g_hWatchdogThread;
    if(watchdog)
    {
        WaitForSingleObject(watchdog, INFINITE);
        close_global_handle(&g_hWatchdogThread);
    }
    force_shutdown_owned_broker_after_watchdog();

    HANDLE http = g_hHttpThread;
    if(http)
    {
        WaitForSingleObject(http, INFINITE);
        close_global_handle(&g_hHttpThread);
    }
    wait_for_http_clients(INFINITE);
    cleanup_http_transport();
}

static void release_plugin_final_resources(void* context)
{
    (void)context;
    WaitForSingleObject(g_hCleanupAcknowledgedEvent, INFINITE);
    close_global_handle(&g_hStopEvent);
    close_global_handle(&g_hHttpReadyEvent);
    close_global_handle(&g_hCleanupRequestEvent);
    close_global_handle(&g_hCleanupCompleteEvent);
    close_global_handle(&g_hCleanupAcknowledgedEvent);
}

static DWORD WINAPI cleanup_coordinator_thread(LPVOID param)
{
    HMODULE moduleReference = (HMODULE)param;
    WaitForSingleObject(g_hCleanupRequestEvent, INFINITE);
    plugin_cleanup_context context = {{0}, 0};
    deferred_cleanup_plan plan = {
        &context,
        release_plugin_owned_resources,
        drain_plugin_workers,
        release_plugin_final_resources,
    };
    deferred_cleanup_run(&plan);
    release_module_and_exit_thread(moduleReference, 0);
    return 0;
}

static bool initialize_cleanup_coordinator()
{
    g_hStopEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_hHttpReadyEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_hCleanupRequestEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_hCleanupCompleteEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    g_hCleanupAcknowledgedEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!g_hStopEvent || !g_hHttpReadyEvent || !g_hCleanupRequestEvent ||
        !g_hCleanupCompleteEvent || !g_hCleanupAcknowledgedEvent)
    {
        close_global_handle(&g_hStopEvent);
        close_global_handle(&g_hHttpReadyEvent);
        close_global_handle(&g_hCleanupRequestEvent);
        close_global_handle(&g_hCleanupCompleteEvent);
        close_global_handle(&g_hCleanupAcknowledgedEvent);
        return false;
    }

    HMODULE moduleReference = NULL;
    if(!retain_module_for_address((const void*)&cleanup_coordinator_thread, &moduleReference))
    {
        close_global_handle(&g_hStopEvent);
        close_global_handle(&g_hHttpReadyEvent);
        close_global_handle(&g_hCleanupRequestEvent);
        close_global_handle(&g_hCleanupCompleteEvent);
        close_global_handle(&g_hCleanupAcknowledgedEvent);
        return false;
    }
    HANDLE thread = CreateThread(NULL, 0, cleanup_coordinator_thread, moduleReference, 0, NULL);
    if(!thread)
    {
        FreeLibrary(moduleReference);
        close_global_handle(&g_hStopEvent);
        close_global_handle(&g_hHttpReadyEvent);
        close_global_handle(&g_hCleanupRequestEvent);
        close_global_handle(&g_hCleanupCompleteEvent);
        close_global_handle(&g_hCleanupAcknowledgedEvent);
        return false;
    }
    CloseHandle(thread);
    return true;
}

static bool plugin_unloading()
{
    return InterlockedCompareExchange(&g_pluginUnloading, 0, 0) != 0;
}

static bool stop_mcp_server_locked(bool unregisterSession);

static void start_mcp_server_locked()
{
    if(plugin_unloading())
        return;
    if(InterlockedCompareExchange(&g_mcpRunning, 0, 0))
    {
        log_msg("[MCP Bridge] MCP server is already running");
        return;
    }

    load_broker_config();
    if(g_hHttpThread || g_hWatchdogThread)
    {
        if(!stop_mcp_server_locked(false))
        {
            log_msg("[MCP Bridge] MCP startup rejected: cleanup in progress; retry Start after the previous workers drain");
            return;
        }
    }
    if(!http_clients_quiescent())
    {
        log_msg("[MCP Bridge] MCP startup rejected: cleanup in progress; retry Start after the previous workers drain");
        return;
    }
    if(!reset_http_listener_for_start())
    {
        log_msg("[MCP Bridge] MCP startup rejected: cleanup in progress; retry Start after the previous listener drains");
        return;
    }
    reset_broker_action_stop();
    if(InterlockedCompareExchange(&g_mcpRunning, 1, 0) != 0)
    {
        log_msg("[MCP Bridge] MCP server is already running");
        return;
    }

    reset_broker_notifications();

    if(!g_hStopEvent || !g_hHttpReadyEvent || !prepare_http_clients())
    {
        log_msg("[MCP Bridge] MCP startup failed: unable to initialize lifecycle events");
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }

    if(plugin_unloading())
    {
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }
    ResetEvent(g_hStopEvent);
    ResetEvent(g_hHttpReadyEvent);
    InterlockedExchange(&g_httpStartSucceeded, 0);
    if(plugin_unloading())
    {
        SetEvent(g_hStopEvent);
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }

    broker_start_result brokerResult = ensure_owned_broker(true);
    if(brokerResult != BROKER_START_OWNED_HEALTHY)
    {
        InterlockedExchange(&g_mcpRunning, 0);
        log_msg("[MCP Bridge] MCP server was not started because the broker is unavailable");
        return;
    }
    if(plugin_unloading())
    {
        InterlockedExchange(&g_mcpRunning, 0);
        log_msg("[MCP Bridge] MCP startup cancelled because plugin cleanup has started");
        return;
    }

    InterlockedExchange(&g_running, 1);
    if(plugin_unloading())
    {
        InterlockedExchange(&g_running, 0);
        SetEvent(g_hStopEvent);
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }
    g_hHttpThread = CreateThread(NULL, 0, http_thread, NULL, 0, NULL);
    if(!g_hHttpThread)
    {
        log_msg("[MCP Bridge] MCP startup failed: unable to create HTTP server thread (error %lu)", GetLastError());
        InterlockedExchange(&g_running, 0);
        SetEvent(g_hStopEvent);
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }

    DWORD ready = WaitForSingleObject(g_hHttpReadyEvent, 3000);
    if(ready != WAIT_OBJECT_0 || !InterlockedCompareExchange(&g_httpStartSucceeded, 0, 0))
    {
        log_msg("[MCP Bridge] MCP startup failed: local HTTP server did not become ready");
        stop_mcp_server_locked(true);
        return;
    }
    if(plugin_unloading())
    {
        log_msg("[MCP Bridge] MCP startup cancelled before watchdog creation");
        stop_mcp_server_locked(false);
        return;
    }

    g_hWatchdogThread = CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    if(!g_hWatchdogThread)
    {
        log_msg("[MCP Bridge] MCP startup failed: unable to create watchdog thread (error %lu)", GetLastError());
        stop_mcp_server_locked(true);
        return;
    }
    log_msg("[MCP Bridge] MCP server started");
}

void start_mcp_server()
{
    if(!lifecycle_try_begin_operation(&g_lifecycleOperationActive, &g_pluginUnloading))
    {
        log_msg(plugin_unloading() ?
            "[MCP Bridge] MCP startup rejected while plugin cleanup is in progress" :
            "[MCP Bridge] MCP startup rejected because another lifecycle operation is active");
        return;
    }
    start_mcp_server_locked();
    lifecycle_end_operation(&g_lifecycleOperationActive);
}

static bool stop_mcp_server_locked(bool unregisterSession)
{
    ULONGLONG stopDeadline = GetTickCount64() + (unregisterSession ? 3000 : 1500);
    request_broker_action_stop();
    bool wasRunning = InterlockedExchange(&g_mcpRunning, 0) != 0;
    bool hadThreads = g_hHttpThread != NULL || g_hWatchdogThread != NULL;
    if(!wasRunning && !hadThreads)
    {
        log_msg("[MCP Bridge] MCP server is not running");
        return commit_broker_action_stop_until(stopDeadline) && http_clients_quiescent();
    }

    InterlockedExchange(&g_running, 0);
    if(g_hStopEvent)
        SetEvent(g_hStopEvent);
    interrupt_http_clients();
    unsigned short stoppedPort = g_httpPort;
    bool listenerReleased = release_http_listener_for_cleanup_until(stopDeadline);

    bool quiescent = listenerReleased;
    if(!commit_broker_action_stop_until(stopDeadline))
    {
        log_msg("[MCP Bridge] Broker recovery action did not stop within the teardown deadline");
        quiescent = false;
    }
    bool watchdogStopped = true;
    if(g_hWatchdogThread)
    {
        DWORD waited = WaitForSingleObject(g_hWatchdogThread, remaining_before(stopDeadline));
        if(waited != WAIT_OBJECT_0)
        {
            log_msg("[MCP Bridge] Watchdog did not stop within the teardown deadline");
            quiescent = false;
            watchdogStopped = false;
        }
        else
        {
            CloseHandle(g_hWatchdogThread);
            g_hWatchdogThread = NULL;
        }
    }

    if(unregisterSession && watchdogStopped && InterlockedCompareExchange(&g_sessionRegistered, 0, 0))
    {
        char pluginId[64] = {0};
        snprintf(pluginId, sizeof(pluginId), "%lu:%u", GetCurrentProcessId(), (unsigned int)stoppedPort);
        json_t* root = json_object();
        json_object_set_new(root, "plugin_id", json_string(pluginId));
        char* body = json_dumps(root, JSON_COMPACT);
        json_decref(root);
        if(body)
        {
            broker_request("POST", "/api/unregister_session", body, NULL, 0);
            free(body);
        }
        InterlockedExchange(&g_sessionRegistered, 0);
    }
    else if(!unregisterSession)
    {
        InterlockedExchange(&g_sessionRegistered, 0);
    }

    if(g_hHttpThread)
    {
        DWORD waited = WaitForSingleObject(g_hHttpThread, remaining_before(stopDeadline));
        if(waited != WAIT_OBJECT_0)
        {
            log_msg("[MCP Bridge] HTTP server did not stop within the teardown deadline");
            quiescent = false;
        }
        else
        {
            CloseHandle(g_hHttpThread);
            g_hHttpThread = NULL;
        }
    }
    if(!http_clients_quiescent())
        quiescent = false;

    delete_instance_file();
    if(watchdogStopped || !unregisterSession)
        g_httpPort = 0;
    if(quiescent)
        log_msg("[MCP Bridge] MCP server stopped");
    else
        log_msg("[MCP Bridge] MCP stop is incomplete; plugin unload is blocked until workers exit");
    return quiescent;
}

bool stop_mcp_server(bool unregisterSession)
{
    if(!lifecycle_try_begin_operation(&g_lifecycleOperationActive, &g_pluginUnloading))
    {
        log_msg(plugin_unloading() ?
            "[MCP Bridge] MCP stop is already owned by plugin cleanup" :
            "[MCP Bridge] MCP stop rejected because another lifecycle operation is active");
        return false;
    }
    bool result = stop_mcp_server_locked(unregisterSession);
    lifecycle_end_operation(&g_lifecycleOperationActive);
    return result;
}

static void mcp_menu_callback(CBTYPE cbType, void* callbackInfo)
{
    (void)cbType;
    PLUG_CB_MENUENTRY* info = (PLUG_CB_MENUENTRY*)callbackInfo;
    if(info->hEntry == MENU_ENTRY_START_MCP)
        start_mcp_server();
    else if(info->hEntry == MENU_ENTRY_STOP_MCP)
        stop_mcp_server();
}

// ---------------------------------------------------------------------------
// Plugin lifecycle (x64dbg entry points)
// ---------------------------------------------------------------------------

extern "C" __declspec(dllexport) bool pluginit(PLUG_INITSTRUCT* initStruct)
{
    if(InterlockedCompareExchange(&g_pluginUnloading, 0, 0))
        return false;
    initStruct->sdkVersion = PLUG_SDKVERSION;
    initStruct->pluginVersion = 1;
    strncpy(initStruct->pluginName, "MCP Bridge Plugin", 256);
    g_pluginHandle = initStruct->pluginHandle;
    if(!initialize_cleanup_coordinator())
        return false;
    if(!initialize_http_listener_admission())
        return false;
    return true;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    if(InterlockedCompareExchange(&g_pluginUnloading, 1, 0) != 0)
        return true;
    g_unloadDeadline = GetTickCount64() + 2750;
    request_broker_action_stop();
    InterlockedExchange(&g_mcpRunning, 0);
    InterlockedExchange(&g_running, 0);
    if(g_hStopEvent)
        SetEvent(g_hStopEvent);
    interrupt_http_clients();
    SetEvent(g_hCleanupRequestEvent);
    WaitForSingleObject(g_hCleanupCompleteEvent, remaining_before(g_unloadDeadline));
    SetEvent(g_hCleanupAcknowledgedEvent);
    return true;
}

extern "C" __declspec(dllexport) void plugsetup(PLUG_SETUPSTRUCT* setupStruct)
{
    load_broker_config();

    _plugin_menuaddentry(setupStruct->hMenu, MENU_ENTRY_START_MCP, "启动MCP服务器");
    _plugin_menuaddentry(setupStruct->hMenu, MENU_ENTRY_STOP_MCP, "关闭MCP服务器");

    _plugin_registercallback(g_pluginHandle, CB_MENUENTRY, mcp_menu_callback);
    _plugin_registercallback(g_pluginHandle, CB_INITDEBUG, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_CREATEPROCESS, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_ATTACH, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_DEBUGEVENT, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_PAUSEDEBUG, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_RESUMEDEBUG, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_STEPPED, mcp_debug_callback);
    _plugin_registercallback(g_pluginHandle, CB_STOPDEBUG, mcp_debug_callback);
    log_msg("[MCP Bridge] Plugin loaded successfully. Use Plugins menu to start/stop MCP server.");
}

BOOL APIENTRY DllMain(HMODULE hModule, DWORD ul_reason_for_call, LPVOID lpReserved)
{
    (void)lpReserved;
    if(ul_reason_for_call == DLL_PROCESS_ATTACH)
        g_hModule = hModule;
    if(ul_reason_for_call == DLL_PROCESS_DETACH)
    {
        InterlockedExchange(&g_mcpRunning, 0);
        InterlockedExchange(&g_running, 0);
        delete_instance_file();
    }
    return TRUE;
}

