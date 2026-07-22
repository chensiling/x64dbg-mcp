#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Global state definitions
// ---------------------------------------------------------------------------
HANDLE g_hHttpThread = NULL;
HANDLE g_hStopEvent = NULL;
HANDLE g_hHttpReadyEvent = NULL;
volatile LONG g_running = 0;
volatile LONG g_httpStartSucceeded = 0;
int g_pluginHandle = 0;
HMODULE g_hModule = NULL;
unsigned short g_httpPort = 0;
char g_instanceFile[MAX_PATH] = {0};
volatile LONG g_mcpRunning = 0;

static HANDLE g_hCleanupRequestEvent = NULL;
static HANDLE g_hCleanupCompleteEvent = NULL;
static HANDLE g_hCleanupAcknowledgedEvent = NULL;
static volatile LONG g_pluginUnloading = 0;
static volatile LONG g_lifecycleOperationActive = 0;
static ULONGLONG g_unloadDeadline = 0;

#define UNLOAD_SOFT_FALLBACK_MARGIN_MS 750
#define UNLOAD_OWNED_RELEASE_RESERVE_MS 100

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
    (void)deadline;
    InterlockedExchange(&g_mcpRunning, 0);
    InterlockedExchange(&g_running, 0);
    if(g_hStopEvent)
        SetEvent(g_hStopEvent);
    interrupt_http_clients();
    return true;
}

static bool try_joined_graceful_cleanup_until(void* context, ULONGLONG deadline)
{
    (void)context;
    if(!lifecycle_wait_operation_until(&g_lifecycleOperationActive, deadline))
        return false;
    HANDLE http = g_hHttpThread;
    return !http || lifecycle_wait_handle_until(http, deadline);
}

static bool release_deadline_owned_resources(void* rawContext)
{
    (void)rawContext;
    bool listenerReleased = seal_http_listener_for_cleanup();
    bool metadataCleared = clear_http_listener_metadata_until(g_unloadDeadline);
    g_httpPort = 0;
    delete_instance_file();
    return listenerReleased && metadataCleared;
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
        commit_cleanup_stop_until(NULL, ~(ULONGLONG)0);
        context->hardResult.stopCommitted = true;
    }
    if(!context->hardResult.ownedResourcesReleased)
    {
        release_http_listener_for_cleanup();
        g_httpPort = 0;
        delete_instance_file();
        signal_cleanup_complete(context);
    }

    lifecycle_wait_operation(&g_lifecycleOperationActive);
    HANDLE http = g_hHttpThread;
    if(http)
    {
        WaitForSingleObject(http, INFINITE);
        close_global_handle(&g_hHttpThread);
    }
    wait_for_http_clients(INFINITE);
    cleanup_http_transport();
    native_mcp_reset_runtime();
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

static bool stop_mcp_server_locked(bool resetRuntime);

static void start_mcp_server_locked()
{
    if(plugin_unloading())
        return;
    if(InterlockedCompareExchange(&g_mcpRunning, 0, 0))
    {
        log_msg("[MCP Bridge] MCP server is already running");
        return;
    }

    if(g_hHttpThread)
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
    if(InterlockedCompareExchange(&g_mcpRunning, 1, 0) != 0)
    {
        log_msg("[MCP Bridge] MCP server is already running");
        return;
    }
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

    native_mcp_reset_runtime();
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
        log_msg("[MCP Bridge] MCP startup cancelled because plugin cleanup has started");
        stop_mcp_server_locked(false);
        return;
    }
    log_msg("[MCP Bridge] Native MCP server started at http://%s:%u", HTTP_HOST, (unsigned int)g_httpPort);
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

static bool stop_mcp_server_locked(bool resetRuntime)
{
    ULONGLONG stopDeadline = GetTickCount64() + 3000;
    bool wasRunning = InterlockedExchange(&g_mcpRunning, 0) != 0;
    bool hadThread = g_hHttpThread != NULL;
    if(!wasRunning && !hadThread)
    {
        if(resetRuntime)
            native_mcp_reset_runtime();
        log_msg("[MCP Bridge] MCP server is not running");
        return http_clients_quiescent();
    }

    InterlockedExchange(&g_running, 0);
    if(g_hStopEvent)
        SetEvent(g_hStopEvent);
    interrupt_http_clients();
    bool quiescent = release_http_listener_for_cleanup_until(stopDeadline);

    if(g_hHttpThread)
    {
        DWORD waited = WaitForSingleObject(g_hHttpThread, remaining_before(stopDeadline));
        if(waited != WAIT_OBJECT_0)
        {
            log_msg("[MCP Bridge] HTTP server did not stop within the teardown deadline");
            quiescent = false;
        }
        else
            close_global_handle(&g_hHttpThread);
    }
    if(!wait_for_http_clients(remaining_before(stopDeadline)))
        quiescent = false;
    cleanup_http_transport();

    delete_instance_file();
    g_httpPort = 0;
    if(resetRuntime && quiescent)
        native_mcp_reset_runtime();
    if(quiescent)
        log_msg("[MCP Bridge] Native MCP server stopped");
    else
        log_msg("[MCP Bridge] MCP stop is incomplete; plugin unload is blocked until workers exit");
    return quiescent;
}

bool stop_mcp_server(bool resetRuntime)
{
    if(!lifecycle_try_begin_operation(&g_lifecycleOperationActive, &g_pluginUnloading))
    {
        log_msg(plugin_unloading() ?
            "[MCP Bridge] MCP stop is already owned by plugin cleanup" :
            "[MCP Bridge] MCP stop rejected because another lifecycle operation is active");
        return false;
    }
    bool result = stop_mcp_server_locked(resetRuntime);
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
    log_msg("[MCP Bridge] Native MCP plugin loaded. Use Plugins menu to start/stop the server.");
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

