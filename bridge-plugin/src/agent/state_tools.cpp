#include "bridge_plugin.h"

#include <limits.h>

static json_t* copy_json(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static json_t* call_no_params(const char* method, const char* operation, json_t** outError)
{
    json_t* result = invoke_bridge_command(method);
    if(!bridge_result_ok(result))
    {
        *outError = agent_error_from_bridge(result, operation);
        json_decref(result);
        return NULL;
    }
    return result;
}

static bool collection_count(json_t* result, const char* field, size_t* outCount)
{
    json_t* data = bridge_result_data(result);
    json_t* collection = json_is_object(data) ? json_object_get(data, field) : NULL;
    if(!json_is_array(collection) || !outCount)
        return false;
    *outCount = json_array_size(collection);
    return true;
}

static const char* context_state(json_t* data)
{
    return json_is_object(data) ? json_string_value(json_object_get(data, "state")) : NULL;
}

json_t* agent_handle_status(json_t* arguments, json_t* effective)
{
    (void)arguments;
    (void)effective;
    json_t* error = NULL;
    json_t* stateResult = call_no_params(CMD_GET_DEBUG_STATE, "status", &error);
    if(!stateResult)
        return error;
    json_t* stateData = bridge_result_data(stateResult);
    const char* state = context_state(stateData);
    if(!state)
    {
        json_decref(stateResult);
        return agent_core_error("INVALID_RESPONSE", "get_debug_state omitted state");
    }

    json_t* data = json_object();
    json_object_set_new(data, "state", json_string(state));
    json_t* target = json_object();
    const char* targetFields[] = {"target_pid", "target_image", "target_generation"};
    const char* targetNames[] = {"pid", "image", "generation"};
    for(size_t i = 0; i < 3; i++)
    {
        json_t* value = json_object_get(stateData, targetFields[i]);
        json_object_set_new(target, targetNames[i], copy_json(value));
    }
    json_object_set_new(data, "target", target);
    json_object_set_new(data, "current", copy_json(json_object_get(stateData, "current")));
    json_object_set_new(data, "event", copy_json(json_object_get(stateData, "last_event")));

    char summary[256] = {0};
    json_t* current = json_object_get(stateData, "current");
    const char* ip = json_is_object(current) ? json_string_value(json_object_get(current, "ip")) : NULL;
    if(ip)
        snprintf(summary, sizeof(summary), "Debugger %s at %s", state, ip);
    else
        snprintf(summary, sizeof(summary), "Debugger %s", state);
    json_t* result = agent_core_ok(summary, data);

    struct optional_source
    {
        const char* method;
        const char* field;
        const char* output;
    };
    static const optional_source sources[] = {
        {CMD_GET_MODULES, "modules", "module_count"},
        {CMD_GET_THREADS, "threads", "thread_count"},
        {CMD_GET_BREAKPOINTS, "breakpoints", "breakpoint_count"},
    };
    for(size_t i = 0; i < sizeof(sources) / sizeof(sources[0]); i++)
    {
        json_t* sourceResult = invoke_bridge_command(sources[i].method);
        size_t sourceCount = 0;
        if(bridge_result_ok(sourceResult) && collection_count(sourceResult, sources[i].field, &sourceCount))
        {
            char count[32] = {0};
            snprintf(count, sizeof(count), "%llu", (unsigned long long)sourceCount);
            json_object_set_new(data, sources[i].output, json_string(count));
        }
        else
        {
            char warning[192] = {0};
            snprintf(warning, sizeof(warning), bridge_result_ok(sourceResult) ?
                "Optional status source returned malformed data: %s" :
                "Optional status source failed: %s", sources[i].method);
            agent_add_warning(result, warning, sources[i].method);
            json_object_set_new(data, sources[i].output, json_null());
        }
        json_decref(sourceResult);
    }

    json_t* observation = json_object();
    json_object_set_new(observation, "type", json_string("debugger_state"));
    json_object_set_new(observation, "state", json_string(state));
    if(ip)
        json_object_set_new(observation, "ip", json_string(ip));
    json_array_append_new(json_object_get(result, "observations"), observation);
    json_decref(stateResult);
    return result;
}

static unsigned long long effective_quantity(json_t* effective, const char* name, unsigned long long fallback)
{
    unsigned long long value = fallback;
    agent_parse_quantity(json_object_get(effective, name), fallback, 0, ULLONG_MAX, &value);
    return value;
}

json_t* agent_handle_pause(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* stateResult = invoke_bridge_command(CMD_GET_DEBUG_STATE);
    if(!bridge_result_ok(stateResult))
    {
        json_t* error = agent_error_from_bridge(stateResult, "pause precondition");
        json_decref(stateResult);
        return error;
    }
    const char* state = context_state(bridge_result_data(stateResult));
    if(!state || strcmp(state, "stopped") == 0)
    {
        json_decref(stateResult);
        return agent_core_error("DEBUGGER_STOPPED", "no debug target is loaded");
    }
    if(strcmp(state, "running") == 0)
    {
        json_t* pauseResult = invoke_bridge_command(CMD_PAUSE);
        if(!bridge_result_ok(pauseResult))
        {
            json_t* error = agent_error_from_bridge(pauseResult, "pause");
            json_decref(pauseResult);
            json_decref(stateResult);
            return error;
        }
        json_decref(pauseResult);
    }
    json_decref(stateResult);

    unsigned long long timeout = effective_quantity(effective, "timeout_ms", 5000);
    ULONGLONG deadline = GetTickCount64() + timeout;
    json_t* finalState = NULL;
    for(;;)
    {
        if(finalState)
            json_decref(finalState);
        finalState = invoke_bridge_command(CMD_GET_DEBUG_STATE);
        if(!bridge_result_ok(finalState))
        {
            json_t* error = agent_error_from_bridge(finalState, "pause state readback");
            json_decref(finalState);
            return error;
        }
        const char* observed = context_state(bridge_result_data(finalState));
        if(!observed || strcmp(observed, "running") != 0 || GetTickCount64() >= deadline)
            break;
        Sleep(25);
    }

    json_t* observedData = bridge_result_data(finalState);
    const char* observedState = context_state(observedData);
    bool timedOut = observedState && strcmp(observedState, "running") == 0;
    json_t* current = json_object_get(observedData, "current");
    const char* ip = json_is_object(current) ? json_string_value(json_object_get(current, "ip")) : NULL;
    json_t* data = json_object();
    json_object_set_new(data, "state", json_string(observedState ? observedState : "unknown"));
    json_object_set_new(data, "ip", ip ? json_string(ip) : json_null());
    json_object_set_new(data, "timed_out", json_boolean(timedOut));
    json_object_set_new(data, "current", copy_json(current));
    json_object_set_new(data, "event", copy_json(json_object_get(observedData, "last_event")));
    char summary[256] = {0};
    if(timedOut)
        snprintf(summary, sizeof(summary), "Pause timed out; debuggee is still running");
    else if(ip)
        snprintf(summary, sizeof(summary), "Debugger paused at %s", ip);
    else
        snprintf(summary, sizeof(summary), "Debugger %s", observedState ? observedState : "unknown");
    json_t* result = agent_core_ok(summary, data);
    if(timedOut)
        agent_add_warning(result, "x64dbg still reports running; paused-only tools will fail", "pause:timeout");
    json_decref(finalState);
    return result;
}

static json_t* call_with_params(const char* method, json_t* params, const char* operation, json_t** outError)
{
    json_t* result = invoke_bridge_command(method, params);
    json_decref(params);
    if(!bridge_result_ok(result))
    {
        *outError = agent_error_from_bridge(result, operation);
        json_decref(result);
        return NULL;
    }
    return result;
}

json_t* agent_handle_state(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;

    json_t* error = NULL;
    json_t* registersResult = call_no_params(CMD_GET_REGISTERS, "state registers", &error);
    if(!registersResult)
        return error;
    json_t* registers = bridge_result_data(registersResult);
    const char* ip = json_string_value(json_object_get(registers, "rip"));
    if(!ip)
        ip = json_string_value(json_object_get(registers, "eip"));
    if(!ip)
    {
        json_decref(registersResult);
        return agent_core_error("INVALID_RESPONSE", "register snapshot omitted the instruction pointer");
    }

    json_t* data = json_object();
    json_object_set_new(data, "state", json_string("paused"));
    json_object_set_new(data, "ip", json_string(ip));
    json_object_set_new(data, "regs", copy_json(registers));
    json_t* result = agent_core_ok("Debugger paused", data);

    unsigned long long disasmCount = effective_quantity(effective, "disasm_count", 12);
    json_t* disasmParams = json_object();
    json_object_set_new(disasmParams, "addr", json_string(ip));
    char countText[32] = {0};
    snprintf(countText, sizeof(countText), "%llu", disasmCount);
    json_object_set_new(disasmParams, "count", json_string(countText));
    json_t* disasmResult = invoke_bridge_command(CMD_DISASSEMBLE, disasmParams);
    json_decref(disasmParams);
    json_t* instructions = bridge_result_ok(disasmResult) ?
        json_object_get(bridge_result_data(disasmResult), "instructions") : NULL;
    if(json_is_array(instructions))
        json_object_set_new(data, "disasm", copy_json(instructions));
    else
    {
        agent_add_warning(result, "Optional state source failed: disassemble", "disassemble");
        json_object_set_new(data, "disasm", json_null());
    }
    json_decref(disasmResult);

    unsigned long long stackFrames = effective_quantity(effective, "stack_frames", 5);
    json_t* stackParams = json_object();
    json_object_set_new(stackParams, "stack_words", json_string("0"));
    json_t* stackResult = invoke_bridge_command(CMD_GET_CALL_STACK, stackParams);
    json_decref(stackParams);
    json_t* raw = bridge_result_ok(stackResult) ?
        json_object_get(bridge_result_data(stackResult), "callstack") : NULL;
    if(json_is_array(raw))
    {
        json_t* compact = json_array();
        size_t limit = json_array_size(raw) < stackFrames ? json_array_size(raw) : (size_t)stackFrames;
        for(size_t i = 0; i < limit; i++)
        {
            json_t* frame = json_array_get(raw, i);
            json_t* item = json_object();
            json_object_set_new(item, "index", json_integer((json_int_t)i));
            json_object_set_new(item, "current", json_boolean(i == 0));
            json_object_set_new(item, "ret", copy_json(json_object_get(frame, "return_to")));
            json_t* details = json_object_get(frame, "to_details");
            json_object_set_new(item, "symbol", copy_json(json_is_object(details) ? json_object_get(details, "display") : NULL));
            json_array_append_new(compact, item);
        }
        json_object_set_new(data, "callstack", compact);
    }
    else
    {
        agent_add_warning(result, "Optional state source failed: get_call_stack", "get_call_stack");
        json_object_set_new(data, "callstack", json_null());
    }
    json_decref(stackResult);

    bool includeThreads = json_is_true(json_object_get(effective, "include_threads"));
    if(includeThreads)
    {
        json_t* threadsResult = invoke_bridge_command(CMD_GET_THREADS);
        json_t* threadsData = bridge_result_ok(threadsResult) ? bridge_result_data(threadsResult) : NULL;
        if(json_is_object(threadsData) && json_is_array(json_object_get(threadsData, "threads")))
            json_object_set_new(data, "threads", copy_json(bridge_result_data(threadsResult)));
        else
        {
            agent_add_warning(result, "Optional state source failed: get_threads", "get_threads");
            json_object_set_new(data, "threads", json_null());
        }
        json_decref(threadsResult);
    }
    else
        json_object_set_new(data, "threads", json_null());

    bool includeBreakpoints = json_is_true(json_object_get(effective, "include_breakpoints"));
    if(includeBreakpoints)
    {
        json_t* breakpointsResult = invoke_bridge_command(CMD_GET_BREAKPOINTS);
        json_t* breakpoints = bridge_result_ok(breakpointsResult) ?
            json_object_get(bridge_result_data(breakpointsResult), "breakpoints") : NULL;
        if(json_is_array(breakpoints))
            json_object_set_new(data, "breakpoints", copy_json(breakpoints));
        else
        {
            agent_add_warning(result, "Optional state source failed: get_breakpoints", "get_breakpoints");
            json_object_set_new(data, "breakpoints", json_null());
        }
        json_decref(breakpointsResult);
    }
    else
        json_object_set_new(data, "breakpoints", json_null());

    json_t* moduleParams = json_object();
    json_object_set_new(moduleParams, "addr", json_string(ip));
    json_t* moduleResult = invoke_bridge_command(CMD_GET_MODULE_INFO, moduleParams);
    json_decref(moduleParams);
    if(bridge_result_ok(moduleResult))
        json_object_set_new(data, "module", copy_json(bridge_result_data(moduleResult)));
    else
        agent_add_warning(result, "Optional state source failed: get_module_info", "get_module_info");
    json_decref(moduleResult);

    const char* metadataMethods[] = {CMD_GET_LABEL, CMD_GET_COMMENT};
    const char* metadataFields[] = {"label", "comment"};
    for(size_t i = 0; i < 2; i++)
    {
        json_t* params = json_object();
        json_object_set_new(params, "addr", json_string(ip));
        json_t* metadataResult = invoke_bridge_command(metadataMethods[i], params);
        json_decref(params);
        if(bridge_result_ok(metadataResult))
            json_object_set_new(data, metadataFields[i], copy_json(json_object_get(bridge_result_data(metadataResult), metadataFields[i])));
        else
        {
            char warning[192] = {0};
            snprintf(warning, sizeof(warning), "Optional state source failed: %s", metadataMethods[i]);
            agent_add_warning(result, warning, metadataMethods[i]);
        }
        json_decref(metadataResult);
    }

    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "Debugger paused at %s", ip);
    json_object_set_new(data, "summary", json_string(summary));
    json_t* observation = json_object();
    json_object_set_new(observation, "type", json_string("current_location"));
    json_object_set_new(observation, "ip", json_string(ip));
    json_array_append_new(json_object_get(result, "observations"), observation);
    json_decref(registersResult);
    return result;
}
