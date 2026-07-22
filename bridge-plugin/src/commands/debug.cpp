#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Debug state helpers
// ---------------------------------------------------------------------------

static SRWLOCK g_debugContextLock = SRWLOCK_INIT;
static unsigned long long g_targetGeneration = 0;
static unsigned long long g_identityRevision = 0;
static unsigned long long g_eventSequence = 0;
static bool g_targetActive = false;
static bool g_targetIdentityReady = false;
static DWORD g_targetProcessId = 0;
static DWORD g_lastEventCode = 0;
static DWORD g_lastEventProcessId = 0;
static DWORD g_lastEventThreadId = 0;
static char g_targetImage[MAX_PATH * 4] = {0};
static char g_lastEventName[64] = "plugin_loaded";

struct debug_context_snapshot
{
    unsigned long long targetGeneration;
    unsigned long long identityRevision;
    unsigned long long eventSequence;
    bool targetActive;
    DWORD targetProcessId;
    DWORD lastEventCode;
    DWORD lastEventProcessId;
    DWORD lastEventThreadId;
    char targetImage[MAX_PATH * 4];
    char lastEventName[64];
};

struct debug_engine_sample
{
    char state[16];
    bool active;
    DWORD processId;
    DWORD threadId;
    char targetImage[MAX_PATH * 4];
    bool hasCurrent;
    duint currentIp;
    char currentModule[MAX_MODULE_SIZE];
    char currentModulePath[MAX_PATH * 4];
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

static debug_context_guard capture_context_guard_locked()
{
    debug_context_guard guard = {
        g_targetGeneration,
        g_identityRevision,
        g_eventSequence,
        g_targetActive,
    };
    return guard;
}

static void capture_context_snapshot_locked(debug_context_snapshot* snapshot)
{
    snapshot->targetGeneration = g_targetGeneration;
    snapshot->identityRevision = g_identityRevision;
    snapshot->eventSequence = g_eventSequence;
    snapshot->targetActive = g_targetActive;
    snapshot->targetProcessId = g_targetProcessId;
    snapshot->lastEventCode = g_lastEventCode;
    snapshot->lastEventProcessId = g_lastEventProcessId;
    snapshot->lastEventThreadId = g_lastEventThreadId;
    snprintf(snapshot->targetImage, sizeof(snapshot->targetImage), "%s", g_targetImage);
    snprintf(snapshot->lastEventName, sizeof(snapshot->lastEventName), "%s", g_lastEventName);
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
        g_identityRevision++;
        g_targetActive = true;
        g_targetIdentityReady = false;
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
        if(!g_targetActive)
        {
            g_targetGeneration++;
            g_targetActive = true;
        }
        if(processId)
        {
            g_targetProcessId = processId;
            g_targetIdentityReady = true;
        }
        if(!g_targetImage[0] && info && info->DebugFileName && info->DebugFileName[0])
            snprintf(g_targetImage, sizeof(g_targetImage), "%s", info->DebugFileName);
        g_identityRevision++;
        record_event_locked("create_process", CREATE_PROCESS_DEBUG_EVENT, processId, threadId);
        break;
    }
    case CB_ATTACH:
    {
        const PLUG_CB_ATTACH* info = (const PLUG_CB_ATTACH*)callbackInfo;
        DWORD processId = info ? info->dwProcessId : 0;
        if(!g_targetActive)
        {
            g_targetGeneration++;
            g_targetActive = true;
        }
        if(processId)
        {
            g_targetProcessId = processId;
            g_targetIdentityReady = true;
        }
        g_identityRevision++;
        record_event_locked("attach", 0, processId, 0);
        break;
    }
    case CB_DEBUGEVENT:
    {
        const PLUG_CB_DEBUGEVENT* info = (const PLUG_CB_DEBUGEVENT*)callbackInfo;
        const DEBUG_EVENT* event = info ? info->DebugEvent : NULL;
        if(event)
        {
            if(!g_targetProcessId && event->dwProcessId)
            {
                g_targetProcessId = event->dwProcessId;
                g_targetIdentityReady = true;
                g_identityRevision++;
            }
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
        g_identityRevision++;
        g_targetActive = false;
        g_targetIdentityReady = false;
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

// Polls the debug state until it matches expected or the timeout expires.
// Always reports the last observed state, never a fabricated one.
static void wait_for_debug_state(const char* expected, char* out, size_t outSize, bool* reached)
{
    *reached = false;
    const int pollMs = 50;
    const int maxWaitMs = 2000;
    int waited = 0;
    for(;;)
    {
        const char* state = get_debug_state_string();
        snprintf(out, outSize, "%s", state);
        if(strcmp(state, expected) == 0)
        {
            *reached = true;
            return;
        }
        if(waited >= maxWaitMs)
            return;
        Sleep(pollMs);
        waited += pollMs;
    }
}

static json_t* decimal_json(unsigned long long value)
{
    char text[32] = {0};
    snprintf(text, sizeof(text), "%llu", value);
    return json_string(text);
}

static void collect_debug_engine_sample(debug_engine_sample* sample)
{
    const char* state = get_debug_state_string();
    snprintf(sample->state, sizeof(sample->state), "%s", state);
    sample->active = strcmp(state, "stopped") != 0;
    if(!sample->active)
        return;

    sample->processId = DbgGetProcessId();
    sample->threadId = DbgGetThreadId();
    query_target_image(sample->targetImage, sizeof(sample->targetImage));

    if(strcmp(state, "paused") != 0)
        return;

    REGDUMP_AVX512 regdump = {0};
    if(!DbgGetRegDumpEx(&regdump, sizeof(regdump)))
        return;
    sample->hasCurrent = true;
    sample->currentIp = regdump.regcontext.cip;
    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(funcs && funcs->ModNameFromAddr)
        funcs->ModNameFromAddr(sample->currentIp, sample->currentModule, true);
    if(funcs && funcs->ModPathFromAddr)
        funcs->ModPathFromAddr(sample->currentIp, sample->currentModulePath, int(sizeof(sample->currentModulePath)));
}

bool build_debug_context(json_t** outContext)
{
    if(!outContext)
        return false;
    *outContext = NULL;

    debug_engine_sample sample = {0};
    debug_context_snapshot snapshot = {0};
    bool consistent = false;
    for(int attempt = 0; attempt < 4 && !consistent; attempt++)
    {
        debug_context_guard before = {0};
        AcquireSRWLockShared(&g_debugContextLock);
        before = capture_context_guard_locked();
        ReleaseSRWLockShared(&g_debugContextLock);

        memset(&sample, 0, sizeof(sample));
        collect_debug_engine_sample(&sample);

        AcquireSRWLockExclusive(&g_debugContextLock);
        debug_context_guard after = capture_context_guard_locked();
        if(!debug_context_guard_matches(before, after))
        {
            ReleaseSRWLockExclusive(&g_debugContextLock);
            Sleep(0);
            continue;
        }

        bool allowFallbackIdentity = false;
        if(sample.active != g_targetActive)
        {
            if(sample.active && !g_targetActive && g_targetGeneration == 0)
            {
                g_targetGeneration = 1;
                g_identityRevision++;
                g_targetActive = true;
                g_targetIdentityReady = false;
                allowFallbackIdentity = true;
            }
            else
            {
                ReleaseSRWLockExclusive(&g_debugContextLock);
                Sleep(0);
                continue;
            }
        }

        if(sample.active)
        {
            if(!g_targetIdentityReady && !allowFallbackIdentity)
            {
                ReleaseSRWLockExclusive(&g_debugContextLock);
                Sleep(0);
                continue;
            }
            if(!sample.processId || (g_targetIdentityReady && g_targetProcessId != sample.processId))
            {
                ReleaseSRWLockExclusive(&g_debugContextLock);
                Sleep(0);
                continue;
            }
            if(allowFallbackIdentity)
            {
                g_targetProcessId = sample.processId;
                g_targetIdentityReady = true;
                if(sample.targetImage[0])
                    snprintf(g_targetImage, sizeof(g_targetImage), "%s", sample.targetImage);
                g_identityRevision++;
            }
            else if(sample.targetImage[0] && g_targetImage[0] && _stricmp(g_targetImage, sample.targetImage) != 0)
            {
                ReleaseSRWLockExclusive(&g_debugContextLock);
                Sleep(0);
                continue;
            }
            else if(sample.targetImage[0] && !g_targetImage[0])
            {
                snprintf(g_targetImage, sizeof(g_targetImage), "%s", sample.targetImage);
                g_identityRevision++;
            }
        }
        capture_context_snapshot_locked(&snapshot);
        ReleaseSRWLockExclusive(&g_debugContextLock);
        consistent = true;
    }

    if(!consistent)
        return false;

    char pluginId[64] = {0};
    snprintf(pluginId, sizeof(pluginId), "%lu:%u", GetCurrentProcessId(), (unsigned int)g_httpPort);

    json_t* context = json_object();
    json_object_set_new(context, "state", json_string(sample.state));
    json_object_set_new(context, "plugin_id", json_string(pluginId));
    json_object_set_new(context, "target_active", json_boolean(snapshot.targetActive));
    if(snapshot.targetActive && snapshot.targetProcessId)
        json_object_set_new(context, "target_pid", decimal_json(snapshot.targetProcessId));
    else
        json_object_set_new(context, "target_pid", json_null());
    if(snapshot.targetActive && snapshot.targetImage[0])
        json_object_set_new(context, "target_image", json_string(snapshot.targetImage));
    else
        json_object_set_new(context, "target_image", json_null());
    json_object_set_new(context, "target_generation", decimal_json(snapshot.targetGeneration));
    json_object_set_new(context, "event_seq", decimal_json(snapshot.eventSequence));
    if(snapshot.targetActive && sample.threadId)
        json_object_set_new(context, "thread_id", decimal_json(sample.threadId));
    else
        json_object_set_new(context, "thread_id", json_null());

    json_t* lastEvent = json_object();
    json_object_set_new(lastEvent, "name", json_string(snapshot.lastEventName));
    json_object_set_new(lastEvent, "debug_event_code", decimal_json(snapshot.lastEventCode));
    json_object_set_new(lastEvent, "process_id", decimal_json(snapshot.lastEventProcessId));
    json_object_set_new(lastEvent, "thread_id", decimal_json(snapshot.lastEventThreadId));
    json_object_set_new(context, "last_event", lastEvent);

    if(snapshot.targetActive && strcmp(sample.state, "paused") == 0 && sample.hasCurrent)
    {
        json_t* current = json_object();
        json_object_set_new(current, "ip", addr_json(sample.currentIp));
        if(sample.currentModule[0])
            json_object_set_new(current, "module", json_string(sample.currentModule));
        if(sample.currentModulePath[0])
            json_object_set_new(current, "module_path", json_string(sample.currentModulePath));
        json_object_set_new(context, "current", current);
    }
    *outContext = context;
    return true;
}

// ---------------------------------------------------------------------------
// Debug control
// ---------------------------------------------------------------------------

void handle_get_debug_state(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    json_t* data = NULL;
    if(!build_debug_context(&data))
    {
        *out_resp = build_error_response_code(id, "CONTEXT_CHANGED", "target changed while debugger context was sampled; retry the request");
        return;
    }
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
    char state[16] = {0};
    bool stateReached = false;
    wait_for_debug_state("running", state, sizeof(state), &stateReached);
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(state));
    json_object_set_new(data, "state_reached", json_boolean(stateReached));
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
        json_object_set_new(data, "state_reached", json_false());
        json_object_set_new(data, "error", json_string("Debugger is not active"));
        *out_resp = build_value_response(id, data);
        return;
    }

    if(strcmp(before, "paused") == 0)
    {
        json_object_set_new(data, "ok", json_true());
        json_object_set_new(data, "requested", json_false());
        json_object_set_new(data, "state", json_string(before));
        json_object_set_new(data, "state_reached", json_true());
        *out_resp = build_value_response(id, data);
        return;
    }

    bool commandOk = DbgCmdExec("pause");
    if(commandOk)
    {
        char state[16] = {0};
        bool stateReached = false;
        wait_for_debug_state("paused", state, sizeof(state), &stateReached);
        json_object_set_new(data, "ok", json_true());
        json_object_set_new(data, "requested", json_true());
        json_object_set_new(data, "state", json_string(state));
        json_object_set_new(data, "state_reached", json_boolean(stateReached));
    }
    else
    {
        json_object_set_new(data, "ok", json_false());
        json_object_set_new(data, "requested", json_false());
        json_object_set_new(data, "state", json_string(get_debug_state_string()));
        json_object_set_new(data, "state_reached", json_false());
        json_object_set_new(data, "error", json_string("Pause command failed"));
    }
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
    char state[16] = {0};
    bool stateReached = false;
    wait_for_debug_state("paused", state, sizeof(state), &stateReached);
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(state));
    json_object_set_new(data, "state_reached", json_boolean(stateReached));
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
    char state[16] = {0};
    bool stateReached = false;
    wait_for_debug_state("paused", state, sizeof(state), &stateReached);
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(state));
    json_object_set_new(data, "state_reached", json_boolean(stateReached));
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
    char state[16] = {0};
    bool stateReached = false;
    wait_for_debug_state("paused", state, sizeof(state), &stateReached);
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "requested", json_true());
    json_object_set_new(data, "state", json_string(state));
    json_object_set_new(data, "state_reached", json_boolean(stateReached));
    *out_resp = build_value_response(id, data);
}
