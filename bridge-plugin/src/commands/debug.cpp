#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Debug state helpers
// ---------------------------------------------------------------------------

static SRWLOCK g_debugContextLock = SRWLOCK_INIT;
static unsigned long long g_targetGeneration = 0;
static unsigned long long g_eventSequence = 0;
static DWORD g_targetProcessId = 0;
static DWORD g_lastEventCode = 0;
static DWORD g_lastEventProcessId = 0;
static DWORD g_lastEventThreadId = 0;
static char g_targetImage[MAX_PATH * 4] = {0};
static char g_lastEventName[64] = "plugin_loaded";

struct debug_context_snapshot
{
    unsigned long long targetGeneration;
    unsigned long long eventSequence;
    DWORD targetProcessId;
    DWORD lastEventCode;
    DWORD lastEventProcessId;
    DWORD lastEventThreadId;
    char targetImage[MAX_PATH * 4];
    char lastEventName[64];
};

static const char* windows_debug_event_name(DWORD eventCode)
{
    switch(eventCode)
    {
    case EXCEPTION_DEBUG_EVENT:
        return "exception";
    case CREATE_THREAD_DEBUG_EVENT:
        return "create_thread";
    case CREATE_PROCESS_DEBUG_EVENT:
        return "create_process";
    case EXIT_THREAD_DEBUG_EVENT:
        return "exit_thread";
    case EXIT_PROCESS_DEBUG_EVENT:
        return "exit_process";
    case LOAD_DLL_DEBUG_EVENT:
        return "load_dll";
    case UNLOAD_DLL_DEBUG_EVENT:
        return "unload_dll";
    case OUTPUT_DEBUG_STRING_EVENT:
        return "output_debug_string";
    case RIP_EVENT:
        return "rip_event";
    default:
        return "debug_event";
    }
}

static void record_event_locked(const char* name, DWORD code, DWORD processId, DWORD threadId)
{
    g_eventSequence++;
    g_lastEventCode = code;
    g_lastEventProcessId = processId;
    g_lastEventThreadId = threadId;
    snprintf(g_lastEventName, sizeof(g_lastEventName), "%s", name ? name : "unknown");
}

static bool query_target_image(char* out, size_t outSize)
{
    if(!out || outSize < 2)
        return false;
    out[0] = '\0';
    HANDLE process = DbgGetProcessHandle();
    if(!process)
        return false;

    wchar_t widePath[32768] = {0};
    DWORD length = DWORD(sizeof(widePath) / sizeof(widePath[0]));
    if(!QueryFullProcessImageNameW(process, 0, widePath, &length) || !length)
        return false;
    int written = WideCharToMultiByte(CP_UTF8, 0, widePath, int(length), out, int(outSize - 1), NULL, NULL);
    if(written <= 0)
        return false;
    out[written] = '\0';
    return true;
}

void mcp_debug_callback(CBTYPE cbType, void* callbackInfo)
{
    DWORD callbackThreadId = 0;
    if(cbType == CB_PAUSEDEBUG || cbType == CB_RESUMEDEBUG || cbType == CB_STEPPED)
        callbackThreadId = DbgGetThreadId();

    AcquireSRWLockExclusive(&g_debugContextLock);
    switch(cbType)
    {
    case CB_INITDEBUG:
    {
        const PLUG_CB_INITDEBUG* info = (const PLUG_CB_INITDEBUG*)callbackInfo;
        g_targetGeneration++;
        g_targetProcessId = 0;
        g_targetImage[0] = '\0';
        if(info && info->szFileName)
            snprintf(g_targetImage, sizeof(g_targetImage), "%s", info->szFileName);
        record_event_locked("init_debug", 0, 0, 0);
        break;
    }
    case CB_CREATEPROCESS:
    {
        const PLUG_CB_CREATEPROCESS* info = (const PLUG_CB_CREATEPROCESS*)callbackInfo;
        DWORD processId = info && info->fdProcessInfo ? info->fdProcessInfo->dwProcessId : 0;
        DWORD threadId = info && info->fdProcessInfo ? info->fdProcessInfo->dwThreadId : 0;
        if(processId)
            g_targetProcessId = processId;
        if(info && info->DebugFileName && info->DebugFileName[0])
            snprintf(g_targetImage, sizeof(g_targetImage), "%s", info->DebugFileName);
        record_event_locked("create_process", CREATE_PROCESS_DEBUG_EVENT, processId, threadId);
        break;
    }
    case CB_ATTACH:
    {
        const PLUG_CB_ATTACH* info = (const PLUG_CB_ATTACH*)callbackInfo;
        DWORD processId = info ? info->dwProcessId : 0;
        if(processId)
            g_targetProcessId = processId;
        record_event_locked("attach", 0, processId, 0);
        break;
    }
    case CB_DEBUGEVENT:
    {
        const PLUG_CB_DEBUGEVENT* info = (const PLUG_CB_DEBUGEVENT*)callbackInfo;
        const DEBUG_EVENT* event = info ? info->DebugEvent : NULL;
        if(event)
        {
            if(event->dwProcessId)
                g_targetProcessId = event->dwProcessId;
            record_event_locked(windows_debug_event_name(event->dwDebugEventCode), event->dwDebugEventCode,
                event->dwProcessId, event->dwThreadId);
        }
        else
            record_event_locked("debug_event", 0, 0, 0);
        break;
    }
    case CB_PAUSEDEBUG:
        record_event_locked("paused", 0, g_targetProcessId, callbackThreadId);
        break;
    case CB_RESUMEDEBUG:
        record_event_locked("resumed", 0, g_targetProcessId, callbackThreadId);
        break;
    case CB_STEPPED:
        record_event_locked("stepped", 0, g_targetProcessId, callbackThreadId);
        break;
    case CB_STOPDEBUG:
        record_event_locked("stop_debug", 0, g_targetProcessId, 0);
        g_targetProcessId = 0;
        g_targetImage[0] = '\0';
        break;
    default:
        break;
    }
    ReleaseSRWLockExclusive(&g_debugContextLock);
}

const char* get_debug_state_string()
{
    if(!DbgIsDebugging())
        return "stopped";
    return DbgIsRunning() ? "running" : "paused";
}

static json_t* decimal_json(unsigned long long value)
{
    char text[32] = {0};
    snprintf(text, sizeof(text), "%llu", value);
    return json_string(text);
}

json_t* build_debug_context()
{
    const char* state = get_debug_state_string();
    bool active = strcmp(state, "stopped") != 0;
    DWORD processId = active ? DbgGetProcessId() : 0;
    DWORD threadId = active ? DbgGetThreadId() : 0;
    char queriedImage[MAX_PATH * 4] = {0};
    if(active)
        query_target_image(queriedImage, sizeof(queriedImage));

    debug_context_snapshot snapshot = {0};
    AcquireSRWLockExclusive(&g_debugContextLock);
    if(active && g_targetGeneration == 0)
        g_targetGeneration = 1;
    if(processId)
        g_targetProcessId = processId;
    if(active && queriedImage[0])
        snprintf(g_targetImage, sizeof(g_targetImage), "%s", queriedImage);
    snapshot.targetGeneration = g_targetGeneration;
    snapshot.eventSequence = g_eventSequence;
    snapshot.targetProcessId = g_targetProcessId;
    snapshot.lastEventCode = g_lastEventCode;
    snapshot.lastEventProcessId = g_lastEventProcessId;
    snapshot.lastEventThreadId = g_lastEventThreadId;
    snprintf(snapshot.targetImage, sizeof(snapshot.targetImage), "%s", g_targetImage);
    snprintf(snapshot.lastEventName, sizeof(snapshot.lastEventName), "%s", g_lastEventName);
    ReleaseSRWLockExclusive(&g_debugContextLock);

    char pluginId[64] = {0};
    snprintf(pluginId, sizeof(pluginId), "%lu:%u", GetCurrentProcessId(), (unsigned int)g_httpPort);

    json_t* context = json_object();
    json_object_set_new(context, "state", json_string(state));
    json_object_set_new(context, "plugin_id", json_string(pluginId));
    json_object_set_new(context, "target_active", json_boolean(active));
    if(active && snapshot.targetProcessId)
        json_object_set_new(context, "target_pid", decimal_json(snapshot.targetProcessId));
    else
        json_object_set_new(context, "target_pid", json_null());
    if(active && snapshot.targetImage[0])
        json_object_set_new(context, "target_image", json_string(snapshot.targetImage));
    else
        json_object_set_new(context, "target_image", json_null());
    json_object_set_new(context, "target_generation", decimal_json(snapshot.targetGeneration));
    json_object_set_new(context, "event_seq", decimal_json(snapshot.eventSequence));
    if(active && threadId)
        json_object_set_new(context, "thread_id", decimal_json(threadId));
    else
        json_object_set_new(context, "thread_id", json_null());

    json_t* lastEvent = json_object();
    json_object_set_new(lastEvent, "name", json_string(snapshot.lastEventName));
    json_object_set_new(lastEvent, "debug_event_code", decimal_json(snapshot.lastEventCode));
    json_object_set_new(lastEvent, "process_id", decimal_json(snapshot.lastEventProcessId));
    json_object_set_new(lastEvent, "thread_id", decimal_json(snapshot.lastEventThreadId));
    json_object_set_new(context, "last_event", lastEvent);

    if(active && strcmp(state, "paused") == 0)
    {
        REGDUMP_AVX512 regdump = {0};
        if(DbgGetRegDumpEx(&regdump, sizeof(regdump)))
        {
            duint ip = regdump.regcontext.cip;
            json_t* current = json_object();
            json_object_set_new(current, "ip", addr_json(ip));
            const DBGFUNCTIONS* funcs = DbgFunctions();
            if(funcs && funcs->ModNameFromAddr)
            {
                char module[MAX_MODULE_SIZE] = {0};
                if(funcs->ModNameFromAddr(ip, module, true) && module[0])
                    json_object_set_new(current, "module", json_string(module));
            }
            if(funcs && funcs->ModPathFromAddr)
            {
                char modulePath[MAX_PATH * 4] = {0};
                if(funcs->ModPathFromAddr(ip, modulePath, sizeof(modulePath)) && modulePath[0])
                    json_object_set_new(current, "module_path", json_string(modulePath));
            }
            json_object_set_new(context, "current", current);
        }
    }
    return context;
}

// ---------------------------------------------------------------------------
// Debug control
// ---------------------------------------------------------------------------

void handle_get_debug_state(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    json_t* data = build_debug_context();
    *out_resp = build_value_response(id, data);
}

void handle_run(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));
    bool commandOk = DbgCmdExec("run");
    if(!commandOk)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "Run command failed");
        return;
    }
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(get_debug_state_string()));
    *out_resp = build_value_response(id, data);
}

void handle_pause(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    json_t* data = json_object();
    const char* before = get_debug_state_string();

    if(strcmp(before, "stopped") == 0)
    {
        json_object_set_new(data, "ok", json_false());
        json_object_set_new(data, "requested", json_false());
        json_object_set_new(data, "state", json_string(before));
        json_object_set_new(data, "error", json_string("Debugger is not active"));
        *out_resp = build_value_response(id, data);
        return;
    }

    if(strcmp(before, "paused") == 0)
    {
        json_object_set_new(data, "ok", json_true());
        json_object_set_new(data, "requested", json_false());
        json_object_set_new(data, "state", json_string(before));
        *out_resp = build_value_response(id, data);
        return;
    }

    bool commandOk = DbgCmdExec("pause");
    const char* after = get_debug_state_string();
    json_object_set_new(data, "ok", json_boolean(commandOk));
    json_object_set_new(data, "requested", json_boolean(commandOk));
    json_object_set_new(data, "state", json_string(after));
    if(!commandOk)
        json_object_set_new(data, "error", json_string("Pause command failed"));
    *out_resp = build_value_response(id, data);
}

void handle_stop(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));
    bool commandOk = DbgCmdExec("StopDebug");
    if(!commandOk)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "Stop command failed");
        return;
    }
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    *out_resp = build_value_response(id, data);
}

void handle_step_in(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));
    bool commandOk = DbgCmdExec("StepInto");
    if(!commandOk)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "Step command failed");
        return;
    }
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(get_debug_state_string()));
    *out_resp = build_value_response(id, data);
}

void handle_step_over(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));
    bool commandOk = DbgCmdExec("StepOver");
    if(!commandOk)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "Step command failed");
        return;
    }
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(get_debug_state_string()));
    *out_resp = build_value_response(id, data);
}

void handle_step_out(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));
    bool commandOk = DbgCmdExec("StepOut");
    if(!commandOk)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "Step command failed");
        return;
    }
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(get_debug_state_string()));
    *out_resp = build_value_response(id, data);
}
