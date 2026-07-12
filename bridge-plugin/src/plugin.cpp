#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Global state definitions
// ---------------------------------------------------------------------------
HANDLE g_hHttpThread = NULL;
HANDLE g_hWatchdogThread = NULL;
HANDLE g_hBrokerProcess = NULL;
HANDLE g_hStopEvent = NULL;
HANDLE g_hHttpReadyEvent = NULL;
SOCKET g_listenSocket = INVALID_SOCKET;
volatile LONG g_running = 0;
volatile LONG g_httpStartSucceeded = 0;
int g_pluginHandle = 0;
HMODULE g_hModule = NULL;
unsigned short g_httpPort = 0;
char g_instanceFile[MAX_PATH] = {0};
volatile LONG g_sessionRegistered = 0;
volatile LONG g_mcpRunning = 0;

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
    ULONGLONG now = GetTickCount64();
    return now < deadline ? (DWORD)(deadline - now) : 0;
}

void start_mcp_server()
{
    if(InterlockedCompareExchange(&g_mcpRunning, 1, 0) != 0)
    {
        log_msg("[MCP Bridge] MCP server is already running");
        return;
    }
    if(g_hHttpThread || g_hWatchdogThread)
    {
        log_msg("[MCP Bridge] MCP startup blocked: previous server threads have not finished stopping");
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }

    if(!g_hStopEvent)
        g_hStopEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!g_hHttpReadyEvent)
        g_hHttpReadyEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!g_hStopEvent || !g_hHttpReadyEvent || !prepare_http_clients())
    {
        log_msg("[MCP Bridge] MCP startup failed: unable to initialize lifecycle events");
        InterlockedExchange(&g_mcpRunning, 0);
        return;
    }

    ResetEvent(g_hStopEvent);
    ResetEvent(g_hHttpReadyEvent);
    InterlockedExchange(&g_httpStartSucceeded, 0);

    broker_start_result brokerResult = ensure_owned_broker(true);
    if(brokerResult != BROKER_START_OWNED_HEALTHY)
    {
        InterlockedExchange(&g_mcpRunning, 0);
        log_msg("[MCP Bridge] MCP server was not started because the broker is unavailable");
        return;
    }

    InterlockedExchange(&g_running, 1);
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
        stop_mcp_server();
        return;
    }

    g_hWatchdogThread = CreateThread(NULL, 0, watchdog_thread, NULL, 0, NULL);
    if(!g_hWatchdogThread)
    {
        log_msg("[MCP Bridge] MCP startup failed: unable to create watchdog thread (error %lu)", GetLastError());
        stop_mcp_server();
        return;
    }
    log_msg("[MCP Bridge] MCP server started");
}

bool stop_mcp_server(bool unregisterSession)
{
    bool wasRunning = InterlockedExchange(&g_mcpRunning, 0) != 0;
    bool hadThreads = g_hHttpThread != NULL || g_hWatchdogThread != NULL;
    if(!wasRunning && !hadThreads)
    {
        log_msg("[MCP Bridge] MCP server is not running");
        return http_clients_quiescent();
    }

    InterlockedExchange(&g_running, 0);
    if(g_hStopEvent)
        SetEvent(g_hStopEvent);
    interrupt_http_clients();

    ULONGLONG stopDeadline = GetTickCount64() + (unregisterSession ? 3000 : 1500);
    bool quiescent = true;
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
        snprintf(pluginId, sizeof(pluginId), "%lu:%u", GetCurrentProcessId(), (unsigned int)g_httpPort);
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
    initStruct->sdkVersion = PLUG_SDKVERSION;
    initStruct->pluginVersion = 1;
    strncpy(initStruct->pluginName, "MCP Bridge Plugin", 256);
    g_pluginHandle = initStruct->pluginHandle;
    return true;
}

extern "C" __declspec(dllexport) bool plugstop()
{
    ULONGLONG teardownDeadline = GetTickCount64() + 2750;
    bool quiescent = stop_mcp_server(false);
    shutdown_owned_broker(remaining_before(teardownDeadline));
    if(!quiescent)
        return false;

    if(g_hHttpReadyEvent)
    {
        CloseHandle(g_hHttpReadyEvent);
        g_hHttpReadyEvent = NULL;
    }
    if(g_hStopEvent)
    {
        CloseHandle(g_hStopEvent);
        g_hStopEvent = NULL;
    }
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

