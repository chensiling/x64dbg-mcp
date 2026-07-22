#include "bridge_plugin.h"

const char* bp_type_to_string(BPXTYPE type)
{
    switch(type)
    {
    case bp_normal: return "normal";
    case bp_hardware: return "hardware";
    case bp_memory: return "memory";
    case bp_dll: return "dll";
    case bp_exception: return "exception";
    default: return "unknown";
    }
}

bool get_bp_type_param(json_t* params, BPXTYPE* out, char* err, size_t errSize)
{
    json_t* typeValue = json_object_get(params, "type");
    if(!typeValue)
    {
        *out = bp_none;
        return true;
    }
    if(!json_is_string(typeValue))
    {
        snprintf(err, errSize, "type must be auto, normal, hardware, memory, dll, or exception");
        return false;
    }

    const char* type = json_string_value(typeValue);
    if(!type || !type[0] || _stricmp(type, "auto") == 0)
        *out = bp_none;
    else if(_stricmp(type, "normal") == 0)
        *out = bp_normal;
    else if(_stricmp(type, "hardware") == 0)
        *out = bp_hardware;
    else if(_stricmp(type, "memory") == 0)
        *out = bp_memory;
    else if(_stricmp(type, "dll") == 0)
        *out = bp_dll;
    else if(_stricmp(type, "exception") == 0)
        *out = bp_exception;
    else
    {
        snprintf(err, errSize, "type must be auto, normal, hardware, memory, dll, or exception");
        return false;
    }
    return true;
}

bool resolve_bp_ref(duint addr, BPXTYPE requestedType, BP_REF* ref, BPXTYPE* actualType)
{
    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->BpRefVa)
        return false;

    if(requestedType != bp_none)
    {
        memset(ref, 0, sizeof(*ref));
        if(funcs->BpRefVa(ref, requestedType, addr))
        {
            if(actualType)
                *actualType = requestedType;
            return true;
        }
        return false;
    }

    static const BPXTYPE preferredTypes[] = {
        bp_normal, bp_hardware, bp_memory, bp_dll, bp_exception
    };
    for(size_t i = 0; i < sizeof(preferredTypes) / sizeof(preferredTypes[0]); i++)
    {
        memset(ref, 0, sizeof(*ref));
        if(funcs->BpRefVa(ref, preferredTypes[i], addr))
        {
            if(actualType)
                *actualType = preferredTypes[i];
            return true;
        }
    }
    return false;
}

void capture_text_callback(const char* text, void* userdata)
{
    text_capture* capture = (text_capture*)userdata;
    if(!capture || !capture->value || capture->valueSize == 0)
        return;
    snprintf(capture->value, capture->valueSize, "%s", text ? text : "");
}

bool read_break_condition(duint addr, BPXTYPE requestedType, char* out, size_t outSize, BPXTYPE* actualType)
{
    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->BpGetFieldText)
        return false;

    BP_REF ref = {0};
    BPXTYPE foundType = bp_none;
    if(!resolve_bp_ref(addr, requestedType, &ref, &foundType))
        return false;

    out[0] = '\0';
    text_capture capture = { out, outSize };
    if(!funcs->BpGetFieldText(&ref, bpf_breakcondition, capture_text_callback, &capture))
        return false;

    if(actualType)
        *actualType = foundType;
    return true;
}

bool write_break_condition(duint addr, BPXTYPE requestedType, const char* condition, BPXTYPE* actualType, char* err, size_t errSize)
{
    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->BpSetFieldText)
    {
        snprintf(err, errSize, "breakpoint field API is unavailable");
        return false;
    }

    BP_REF ref = {0};
    BPXTYPE foundType = bp_none;
    if(!resolve_bp_ref(addr, requestedType, &ref, &foundType))
    {
        snprintf(err, errSize, "breakpoint not found at address");
        return false;
    }

    if(!funcs->BpSetFieldText(&ref, bpf_breakcondition, condition ? condition : ""))
    {
        snprintf(err, errSize, "failed to set breakpoint condition");
        return false;
    }

    GuiUpdateBreakpointsView();
    if(actualType)
        *actualType = foundType;
    return true;
}

// ---------------------------------------------------------------------------
// Breakpoints
// ---------------------------------------------------------------------------

void handle_get_breakpoints(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    json_t* bps = json_array();

    BPMAP bpMap = {0};
    int count = DbgGetBpList(bp_none, &bpMap);
    if(count > 0 && bpMap.bp)
    {
        for(int i = 0; i < count; i++)
        {
            json_t* bp = json_object();
            json_object_set_new(bp, "address", addr_json(bpMap.bp[i].addr));
            json_object_set_new(bp, "enabled", json_boolean(bpMap.bp[i].enabled));
            json_object_set_new(bp, "active", json_boolean(bpMap.bp[i].active));
            json_object_set_new(bp, "singleshoot", json_boolean(bpMap.bp[i].singleshoot));
            json_object_set_new(bp, "name", json_string(bpMap.bp[i].name));
            json_object_set_new(bp, "module", json_string(bpMap.bp[i].mod));
            json_object_set_new(bp, "slot", quantity_json((duint)bpMap.bp[i].slot));
            json_object_set_new(bp, "type_ex", quantity_json((duint)bpMap.bp[i].typeEx));
            json_object_set_new(bp, "hw_size", quantity_json((duint)bpMap.bp[i].hwSize));
            json_object_set_new(bp, "hit_count", quantity_json((duint)bpMap.bp[i].hitCount));
            json_object_set_new(bp, "fast_resume", json_boolean(bpMap.bp[i].fastResume));
            json_object_set_new(bp, "silent", json_boolean(bpMap.bp[i].silent));
            json_object_set_new(bp, "break_condition", json_string(bpMap.bp[i].breakCondition));
            json_object_set_new(bp, "log_text", json_string(bpMap.bp[i].logText));
            json_object_set_new(bp, "log_condition", json_string(bpMap.bp[i].logCondition));
            json_object_set_new(bp, "command_text", json_string(bpMap.bp[i].commandText));
            json_object_set_new(bp, "command_condition", json_string(bpMap.bp[i].commandCondition));

            const char* type_str = "unknown";
            switch(bpMap.bp[i].type)
            {
            case bp_normal:    type_str = "normal"; break;
            case bp_hardware:  type_str = "hardware"; break;
            case bp_memory:    type_str = "memory"; break;
            case bp_dll:       type_str = "dll"; break;
            case bp_exception: type_str = "exception"; break;
            }
            json_object_set_new(bp, "type", json_string(type_str));
            json_array_append_new(bps, bp);
        }
        BridgeFree(bpMap.bp);
    }

    json_t* data = json_object();
    json_object_set_new(data, "breakpoints", bps);
    *out_resp = build_value_response(id, data);
}

void handle_set_breakpoint(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;
    BPXTYPE requestedType = bp_none;
    char error[256] = {0};
    if(!get_bp_type_param(params, &requestedType, error, sizeof(error)))
    {
        *out_resp = build_error_response_code(id, "INVALID_PARAM", error);
        return;
    }
    if(requestedType != bp_none && requestedType != bp_normal &&
        requestedType != bp_hardware && requestedType != bp_memory)
    {
        *out_resp = build_error_response_code(id, "UNSUPPORTED", "breakpoint type cannot be set by this bridge");
        return;
    }

    bool ok = false;
    if(requestedType == bp_hardware)
    {
        const char* hwType = json_string_value(json_object_get(params, "hw_type"));
        const char* hwSize = json_string_value(json_object_get(params, "hw_size"));
        if(!hwType) hwType = "execute";
        if(!hwSize) hwSize = "dword";

        char cmd[256];
        snprintf(cmd, sizeof(cmd), "bphws %llX, %s, %s",
            (unsigned long long)addr, hwType, hwSize);
        ok = DbgCmdExecDirect(cmd);
    }
    else if(requestedType == bp_memory)
    {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "bpm %llX", (unsigned long long)addr);
        ok = DbgCmdExecDirect(cmd);
    }
    else
    {
        char cmd[512];
        snprintf(cmd, sizeof(cmd), "bp %llX", (unsigned long long)addr);
        ok = DbgCmdExecDirect(cmd);
    }

    if(!ok)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "failed to set breakpoint");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    *out_resp = build_value_response(id, data);
}

void handle_delete_breakpoint(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    BPXTYPE requestedType = bp_none;
    char error[256] = {0};
    if(!get_bp_type_param(params, &requestedType, error, sizeof(error)))
    {
        *out_resp = build_error_response_code(id, "INVALID_PARAM", error);
        return;
    }
    BP_REF ref = {0};
    BPXTYPE actualType = bp_none;
    if(!resolve_bp_ref(addr, requestedType, &ref, &actualType))
    {
        *out_resp = build_error_response_code(id, "NOT_FOUND", "breakpoint not found at address");
        return;
    }

    const char* command = NULL;
    switch(actualType)
    {
    case bp_normal: command = "bc"; break;
    case bp_hardware: command = "bphwc"; break;
    case bp_memory: command = "bpmc"; break;
    default:
        *out_resp = build_error_response_code(id, "UNSUPPORTED", "breakpoint type cannot be deleted by this bridge");
        return;
    }

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s %llX", command, (unsigned long long)addr);
    bool ok = DbgCmdExecDirect(cmd);
    if(!ok)
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "failed to delete breakpoint");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "type", json_string(bp_type_to_string(actualType)));
    *out_resp = build_value_response(id, data);
}

void handle_toggle_breakpoint(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->BpGetFieldNumber)
    {
        *out_resp = build_error_response_code(id, "UNSUPPORTED", "breakpoint field API is unavailable");
        return;
    }

    BPXTYPE requestedType = bp_none;
    char error[256] = {0};
    if(!get_bp_type_param(params, &requestedType, error, sizeof(error)))
    {
        *out_resp = build_error_response_code(id, "INVALID_PARAM", error);
        return;
    }

    BP_REF ref = {0};
    BPXTYPE actualType = bp_none;
    if(!resolve_bp_ref(addr, requestedType, &ref, &actualType))
    {
        *out_resp = build_error_response_code(id, "NOT_FOUND", "breakpoint not found at address");
        return;
    }

    duint enabled = 0;
    if(!funcs->BpGetFieldNumber(&ref, bpf_enabled, &enabled))
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "failed to read breakpoint enabled state");
        return;
    }

    const char* command = NULL;
    switch(actualType)
    {
    case bp_normal:
        command = enabled ? "bpd" : "bpe";
        break;
    case bp_hardware:
        command = enabled ? "bphd" : "bphe";
        break;
    case bp_memory:
        command = enabled ? "bpmd" : "bpme";
        break;
    default:
        *out_resp = build_error_response_code(id, "UNSUPPORTED", "breakpoint type cannot be toggled by this bridge");
        return;
    }

    char cmd[256];
    snprintf(cmd, sizeof(cmd), "%s %llX", command, (unsigned long long)addr);
    if(!DbgCmdExecDirect(cmd))
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "failed to toggle breakpoint");
        return;
    }

    GuiUpdateBreakpointsView();
    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "enabled", json_boolean(!enabled));
    json_object_set_new(data, "type", json_string(bp_type_to_string(actualType)));
    *out_resp = build_value_response(id, data);
}

// ---------------------------------------------------------------------------
// Breakpoint condition lifecycle
// ---------------------------------------------------------------------------

void handle_get_breakpoint_condition(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    BPXTYPE requestedType = bp_none;
    char error[256] = {0};
    if(!get_bp_type_param(params, &requestedType, error, sizeof(error)))
    {
        *out_resp = build_error_response(id, error);
        return;
    }

    char condition[MAX_CONDITIONAL_EXPR_SIZE] = {0};
    BPXTYPE actualType = bp_none;
    if(!read_break_condition(addr, requestedType, condition, sizeof(condition), &actualType))
    {
        *out_resp = build_error_response(id, "breakpoint not found at address");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "type", json_string(bp_type_to_string(actualType)));
    json_object_set_new(data, "condition", json_string(condition));
    json_object_set_new(data, "has_condition", json_boolean(condition[0] != '\0'));
    *out_resp = build_value_response(id, data);
}

void handle_set_breakpoint_condition(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    BPXTYPE requestedType = bp_none;
    char error[256] = {0};
    if(!get_bp_type_param(params, &requestedType, error, sizeof(error)))
    {
        *out_resp = build_error_response(id, error);
        return;
    }

    json_t* conditionValue = json_object_get(params, "condition");
    if(!json_is_string(conditionValue))
    {
        *out_resp = build_error_response(id, "set_breakpoint_condition requires condition (string)");
        return;
    }
    const char* condition = json_string_value(conditionValue);
    if(!condition)
        condition = "";
    if(strlen(condition) >= MAX_CONDITIONAL_EXPR_SIZE)
    {
        *out_resp = build_error_response(id, "condition is too long");
        return;
    }

    char previous[MAX_CONDITIONAL_EXPR_SIZE] = {0};
    BPXTYPE actualType = bp_none;
    if(!read_break_condition(addr, requestedType, previous, sizeof(previous), &actualType))
    {
        *out_resp = build_error_response(id, "breakpoint not found at address");
        return;
    }

    if(!write_break_condition(addr, actualType, condition, &actualType, error, sizeof(error)))
    {
        *out_resp = build_error_response(id, error);
        return;
    }

    log_msg("[BP Condition] Set %s breakpoint condition on %llX -> %s",
        bp_type_to_string(actualType), (unsigned long long)addr, condition);

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "type", json_string(bp_type_to_string(actualType)));
    json_object_set_new(data, "condition", json_string(condition));
    json_object_set_new(data, "previous_condition", json_string(previous));
    json_object_set_new(data, "has_condition", json_boolean(condition[0] != '\0'));
    *out_resp = build_value_response(id, data);
}

void handle_clear_breakpoint_condition(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    BPXTYPE requestedType = bp_none;
    char error[256] = {0};
    if(!get_bp_type_param(params, &requestedType, error, sizeof(error)))
    {
        *out_resp = build_error_response(id, error);
        return;
    }

    char previous[MAX_CONDITIONAL_EXPR_SIZE] = {0};
    BPXTYPE actualType = bp_none;
    if(!read_break_condition(addr, requestedType, previous, sizeof(previous), &actualType))
    {
        *out_resp = build_error_response(id, "breakpoint not found at address");
        return;
    }

    if(!write_break_condition(addr, actualType, "", &actualType, error, sizeof(error)))
    {
        *out_resp = build_error_response(id, error);
        return;
    }

    log_msg("[BP Condition] Clear %s breakpoint condition on %llX",
        bp_type_to_string(actualType), (unsigned long long)addr);

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "type", json_string(bp_type_to_string(actualType)));
    json_object_set_new(data, "condition", json_string(""));
    json_object_set_new(data, "previous_condition", json_string(previous));
    json_object_set_new(data, "has_condition", json_false());
    *out_resp = build_value_response(id, data);
}
