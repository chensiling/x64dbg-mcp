#include "bridge_plugin.h"

#include <limits.h>

static json_t* movement_copy(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static unsigned long long movement_quantity(json_t* effective, const char* name, unsigned long long fallback)
{
    unsigned long long value = fallback;
    agent_parse_quantity(json_object_get(effective, name), fallback, 0, ULLONG_MAX, &value);
    return value;
}

static json_t* read_registers_or_error(json_t** outError)
{
    json_t* result = invoke_bridge_command(CMD_GET_REGISTERS);
    if(!bridge_result_ok(result))
    {
        *outError = agent_error_from_bridge(result, "get_registers");
        json_decref(result);
        return NULL;
    }
    json_t* data = bridge_result_data(result);
    const char* ip = json_string_value(json_object_get(data, "rip"));
    if(!ip)
        ip = json_string_value(json_object_get(data, "eip"));
    if(!ip)
    {
        json_decref(result);
        *outError = agent_core_error("INVALID_RESPONSE", "register snapshot is missing the instruction pointer");
        return NULL;
    }
    return result;
}

static const char* register_ip(json_t* result)
{
    json_t* data = bridge_result_data(result);
    const char* ip = json_string_value(json_object_get(data, "rip"));
    return ip ? ip : json_string_value(json_object_get(data, "eip"));
}

static json_t* changed_registers(json_t* beforeResult, json_t* afterResult)
{
    json_t* changes = json_object();
    json_t* before = bridge_result_data(beforeResult);
    json_t* after = bridge_result_data(afterResult);
    if(!json_is_object(before) || !json_is_object(after))
        return changes;
    const char* name = NULL;
    json_t* oldValue = NULL;
    json_object_foreach(before, name, oldValue)
    {
        if(!json_is_string(oldValue))
            continue;
        json_t* newValue = json_object_get(after, name);
        if(!json_is_string(newValue) || json_equal(oldValue, newValue))
            continue;
        json_t* change = json_object();
        json_object_set_new(change, "before", movement_copy(oldValue));
        json_object_set_new(change, "after", movement_copy(newValue));
        json_object_set_new(changes, name, change);
    }
    return changes;
}

static json_t* read_watch_values(json_t* watchAddresses)
{
    json_t* values = json_object();
    if(!json_is_array(watchAddresses))
        return values;
    size_t index = 0;
    json_t* address = NULL;
    json_array_foreach(watchAddresses, index, address)
    {
        const char* text = json_string_value(address);
        json_t* params = json_object();
        json_object_set_new(params, "addr", json_string(text));
        json_object_set_new(params, "size", json_string("8"));
        json_t* read = invoke_bridge_command(CMD_READ_MEMORY, params);
        json_decref(params);
        if(bridge_result_ok(read))
            json_object_set_new(values, text, movement_copy(json_object_get(bridge_result_data(read), "data")));
        else
            json_object_set_new(values, text, json_null());
        json_decref(read);
    }
    return values;
}

static json_t* diff_watch_values(json_t* before, json_t* after)
{
    json_t* changes = json_object();
    const char* address = NULL;
    json_t* oldValue = NULL;
    json_object_foreach(before, address, oldValue)
    {
        json_t* newValue = json_object_get(after, address);
        json_t* item = json_object();
        json_object_set_new(item, "before", movement_copy(oldValue));
        json_object_set_new(item, "after", movement_copy(newValue));
        json_object_set_new(item, "changed", json_boolean(!json_equal(oldValue, newValue)));
        json_object_set_new(changes, address, item);
    }
    return changes;
}

struct movement_wait_result
{
    json_t* stateResult;
    json_t* registersResult;
    bool timedOut;
};

static movement_wait_result wait_for_movement(const char* oldIp, unsigned long long timeoutMs)
{
    movement_wait_result wait = {NULL, NULL, false};
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    bool observedRunning = false;
    Sleep(10);
    for(;;)
    {
        if(wait.stateResult)
        {
            json_decref(wait.stateResult);
            wait.stateResult = NULL;
        }
        wait.stateResult = invoke_bridge_command(CMD_GET_DEBUG_STATE);
        if(!bridge_result_ok(wait.stateResult))
            return wait;
        const char* state = json_string_value(json_object_get(bridge_result_data(wait.stateResult), "state"));
        if(state && strcmp(state, "running") == 0)
            observedRunning = true;

        if(state && strcmp(state, "paused") == 0)
        {
            if(wait.registersResult)
            {
                json_decref(wait.registersResult);
                wait.registersResult = NULL;
            }
            wait.registersResult = invoke_bridge_command(CMD_GET_REGISTERS);
            const char* newIp = bridge_result_ok(wait.registersResult) ? register_ip(wait.registersResult) : NULL;
            if(observedRunning || !oldIp || (newIp && _stricmp(oldIp, newIp) != 0))
                return wait;
        }
        else if(state && strcmp(state, "stopped") == 0)
            return wait;

        if(GetTickCount64() >= deadline)
        {
            wait.timedOut = true;
            return wait;
        }
        Sleep(25);
    }
}

static void release_wait_result(movement_wait_result* wait)
{
    if(wait->stateResult)
        json_decref(wait->stateResult);
    if(wait->registersResult)
        json_decref(wait->registersResult);
    wait->stateResult = NULL;
    wait->registersResult = NULL;
}

static json_t* movement_stop_reason(json_t* stateResult, const char* ip)
{
    json_t* reason = json_object();
    json_t* stateData = bridge_result_data(stateResult);
    const char* state = json_string_value(json_object_get(stateData, "state"));
    json_t* event = json_object_get(stateData, "last_event");
    const char* eventName = json_is_object(event) ? json_string_value(json_object_get(event, "name")) : NULL;
    const char* type = state && strcmp(state, "stopped") == 0 ? "stopped" :
        eventName && strcmp(eventName, "exception") == 0 ? "exception" :
        eventName && strcmp(eventName, "stepped") == 0 ? "step" : "debug_event";

    if(ip)
    {
        json_t* breakpoints = invoke_bridge_command(CMD_GET_BREAKPOINTS);
        json_t* items = bridge_result_ok(breakpoints) ? json_object_get(bridge_result_data(breakpoints), "breakpoints") : NULL;
        if(json_is_array(items))
        {
            size_t index = 0;
            json_t* item = NULL;
            json_array_foreach(items, index, item)
            {
                const char* address = json_string_value(json_object_get(item, "address"));
                if(address && _stricmp(address, ip) == 0 && json_is_true(json_object_get(item, "enabled")))
                {
                    type = "breakpoint";
                    json_object_set_new(reason, "breakpoint", movement_copy(item));
                    break;
                }
            }
        }
        json_decref(breakpoints);
    }
    json_object_set_new(reason, "type", json_string(type));
    if(event)
        json_object_set_new(reason, "event", movement_copy(event));
    return reason;
}

static json_t* compact_snapshot(json_t* stateResult, json_t* registersResult, const char* ip, bool includeDisasm)
{
    json_t* snapshot = json_object();
    const char* state = stateResult && bridge_result_ok(stateResult) ?
        json_string_value(json_object_get(bridge_result_data(stateResult), "state")) : NULL;
    json_object_set_new(snapshot, "state", state ? json_string(state) : json_null());
    json_object_set_new(snapshot, "ip", ip ? json_string(ip) : json_null());
    json_object_set_new(snapshot, "regs", registersResult && bridge_result_ok(registersResult) ?
        movement_copy(bridge_result_data(registersResult)) : json_null());
    json_t* current = stateResult && bridge_result_ok(stateResult) ?
        json_object_get(bridge_result_data(stateResult), "current") : NULL;
    json_object_set_new(snapshot, "current", movement_copy(current));
    if(includeDisasm && ip && state && strcmp(state, "paused") == 0)
    {
        json_t* params = json_object();
        json_object_set_new(params, "addr", json_string(ip));
        json_object_set_new(params, "count", json_string("8"));
        json_t* disasm = invoke_bridge_command(CMD_DISASSEMBLE, params);
        json_decref(params);
        if(bridge_result_ok(disasm))
            json_object_set_new(snapshot, "disasm", movement_copy(json_object_get(bridge_result_data(disasm), "instructions")));
        else
            json_object_set_new(snapshot, "disasm", json_null());
        json_decref(disasm);
    }
    return snapshot;
}

static json_t* movement_result(const char* mode, const char* oldIp, const char* newIp, const char* target,
    json_t* beforeRegisters, movement_wait_result* wait, json_t* beforeWatch, json_t* afterWatch,
    bool includeDisasm)
{
    json_t* data = json_object();
    json_object_set_new(data, "kind", json_string("movement"));
    json_object_set_new(data, "mode", json_string(mode));
    json_object_set_new(data, "from", oldIp ? json_string(oldIp) : json_null());
    json_object_set_new(data, "to", newIp ? json_string(newIp) : json_null());
    json_object_set_new(data, "target", target ? json_string(target) : json_null());
    const char* state = wait->stateResult && bridge_result_ok(wait->stateResult) ?
        json_string_value(json_object_get(bridge_result_data(wait->stateResult), "state")) : NULL;
    json_object_set_new(data, "state", state ? json_string(state) : json_null());
    json_object_set_new(data, "timed_out", json_boolean(wait->timedOut));
    json_object_set_new(data, "changed_regs", wait->registersResult && bridge_result_ok(wait->registersResult) ?
        changed_registers(beforeRegisters, wait->registersResult) : json_object());
    json_object_set_new(data, "watched_memory", diff_watch_values(beforeWatch, afterWatch));
    json_object_set_new(data, "stop_reason", wait->stateResult && bridge_result_ok(wait->stateResult) ?
        movement_stop_reason(wait->stateResult, newIp) : json_null());
    json_object_set_new(data, "snapshot", compact_snapshot(wait->stateResult, wait->registersResult, newIp, includeDisasm));

    char summary[256] = {0};
    if(wait->timedOut)
        snprintf(summary, sizeof(summary), "%s wait timed out; debugger state is %s", mode, state ? state : "unknown");
    else if(newIp)
        snprintf(summary, sizeof(summary), "%s moved from %s to %s", mode, oldIp ? oldIp : "?", newIp);
    else
        snprintf(summary, sizeof(summary), "%s completed", mode);
    json_t* result = agent_core_ok(summary, data);
    if(wait->timedOut)
        agent_add_warning(result, "The MCP wait timed out; the debuggee was not paused by the tool", "movement:timeout");
    if(!wait->stateResult || !bridge_result_ok(wait->stateResult))
        agent_add_warning(result, "Post-movement debugger state is unavailable", "get_debug_state:post_movement");
    if(!wait->registersResult || !bridge_result_ok(wait->registersResult))
        agent_add_warning(result, "Post-movement register snapshot is unavailable", "get_registers:post_movement");
    return result;
}

static json_t* step_and_report(json_t* effective, const char* mode, const char* command)
{
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* error = NULL;
    json_t* beforeRegisters = read_registers_or_error(&error);
    if(!beforeRegisters)
        return error;
    const char* oldIpValue = register_ip(beforeRegisters);
    char oldIp[32] = {0};
    snprintf(oldIp, sizeof(oldIp), "%s", oldIpValue);
    json_t* watchAddresses = json_object_get(effective, "watch_addrs");
    json_t* beforeWatch = read_watch_values(watchAddresses);

    json_t* commandResult = invoke_bridge_command(command);
    if(!bridge_result_ok(commandResult))
    {
        json_t* commandError = agent_error_from_bridge(commandResult, mode);
        json_decref(commandResult);
        json_decref(beforeWatch);
        json_decref(beforeRegisters);
        return commandError;
    }
    json_decref(commandResult);

    movement_wait_result wait = wait_for_movement(oldIp, 5000);
    const char* newIpValue = wait.registersResult && bridge_result_ok(wait.registersResult) ? register_ip(wait.registersResult) : NULL;
    char newIp[32] = {0};
    if(newIpValue)
        snprintf(newIp, sizeof(newIp), "%s", newIpValue);
    json_t* afterWatch = read_watch_values(watchAddresses);
    bool includeDisasm = json_is_true(json_object_get(effective, "include_disasm"));
    json_t* result = movement_result(mode, oldIp, newIpValue ? newIp : NULL, NULL,
        beforeRegisters, &wait, beforeWatch, afterWatch, includeDisasm);
    json_decref(beforeWatch);
    json_decref(afterWatch);
    json_decref(beforeRegisters);
    release_wait_result(&wait);
    return result;
}

json_t* agent_handle_step_into(json_t* arguments, json_t* effective)
{
    (void)arguments;
    return step_and_report(effective, "step_into", CMD_STEP_IN);
}

json_t* agent_handle_step_over(json_t* arguments, json_t* effective)
{
    (void)arguments;
    return step_and_report(effective, "step_over", CMD_STEP_OVER);
}

json_t* agent_handle_step_out(json_t* arguments, json_t* effective)
{
    (void)arguments;
    return step_and_report(effective, "step_out", CMD_STEP_OUT);
}

static json_t* find_breakpoint(json_t* items, const char* addr)
{
    if(!json_is_array(items))
        return NULL;
    size_t index = 0;
    json_t* item = NULL;
    json_array_foreach(items, index, item)
    {
        const char* address = json_string_value(json_object_get(item, "address"));
        if(address && _stricmp(address, addr) == 0)
            return item;
    }
    return NULL;
}

static json_t* breakpoint_items(json_t* result)
{
    if(!bridge_result_ok(result))
        return NULL;
    json_t* items = json_object_get(bridge_result_data(result), "breakpoints");
    return json_is_array(items) ? items : NULL;
}

struct go_to_cleanup
{
    bool attempted;
    bool matched;
    json_t* command;
    json_t* readback;
};

static go_to_cleanup restore_go_to_breakpoint(const char* target, bool created, bool initiallyEnabled)
{
    go_to_cleanup cleanup = {false, true, NULL, NULL};
    if(!created && initiallyEnabled)
        return cleanup;
    cleanup.readback = invoke_bridge_command(CMD_GET_BREAKPOINTS);
    json_t* initialItems = breakpoint_items(cleanup.readback);
    json_t* initial = initialItems ? find_breakpoint(initialItems, target) : NULL;
    bool alreadyRestored = initialItems && (created ? initial == NULL :
        initial != NULL && json_is_true(json_object_get(initial, "enabled")) == initiallyEnabled);
    if(alreadyRestored)
        return cleanup;

    cleanup.attempted = true;
    json_t* params = json_object();
    json_object_set_new(params, "addr", json_string(target));
    cleanup.command = invoke_bridge_command(created ? CMD_DELETE_BREAKPOINT : CMD_TOGGLE_BREAKPOINT, params);
    json_decref(params);
    json_decref(cleanup.readback);
    cleanup.readback = invoke_bridge_command(CMD_GET_BREAKPOINTS);
    json_t* items = breakpoint_items(cleanup.readback);
    json_t* observed = items ? find_breakpoint(items, target) : NULL;
    cleanup.matched = items && (created ? observed == NULL :
        observed != NULL && json_is_true(json_object_get(observed, "enabled")) == initiallyEnabled);
    return cleanup;
}

static json_t* go_to_cleanup_json(const go_to_cleanup& cleanup)
{
    json_t* value = json_object();
    json_object_set_new(value, "attempted", json_boolean(cleanup.attempted));
    json_object_set_new(value, "command_ok", json_boolean(!cleanup.attempted || bridge_result_ok(cleanup.command)));
    json_object_set_new(value, "readback_ok", json_boolean(!cleanup.attempted || breakpoint_items(cleanup.readback) != NULL));
    json_object_set_new(value, "matched", json_boolean(cleanup.matched));
    return value;
}

static void release_go_to_cleanup(go_to_cleanup* cleanup)
{
    if(cleanup->command)
        json_decref(cleanup->command);
    if(cleanup->readback)
        json_decref(cleanup->readback);
    cleanup->command = NULL;
    cleanup->readback = NULL;
}

json_t* agent_handle_go_to(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* target = json_string_value(json_object_get(effective, "addr"));
    json_t* error = NULL;
    json_t* beforeRegisters = read_registers_or_error(&error);
    if(!beforeRegisters)
        return error;
    const char* oldIpValue = register_ip(beforeRegisters);
    char oldIp[32] = {0};
    snprintf(oldIp, sizeof(oldIp), "%s", oldIpValue);
    json_t* watchAddresses = json_object_get(effective, "watch_addrs");
    json_t* beforeWatch = read_watch_values(watchAddresses);

    json_t* breakpointList = invoke_bridge_command(CMD_GET_BREAKPOINTS);
    if(!bridge_result_ok(breakpointList))
    {
        json_t* listError = agent_error_from_bridge(breakpointList, "go_to breakpoint snapshot");
        json_decref(breakpointList);
        json_decref(beforeWatch);
        json_decref(beforeRegisters);
        return listError;
    }
    json_t* beforeItems = breakpoint_items(breakpointList);
    if(!beforeItems)
    {
        json_decref(breakpointList);
        json_decref(beforeWatch);
        json_decref(beforeRegisters);
        return agent_core_error("INVALID_RESPONSE", "go_to breakpoint snapshot omitted breakpoints");
    }
    json_t* existing = find_breakpoint(beforeItems, target);
    bool created = existing == NULL;
    bool enabled = existing && json_is_true(json_object_get(existing, "enabled"));
    json_t* mutationParams = json_object();
    json_object_set_new(mutationParams, "addr", json_string(target));
    json_t* mutation = NULL;
    if(created)
    {
        json_object_set_new(mutationParams, "type", json_string("normal"));
        json_object_set_new(mutationParams, "hw_type", json_string("execute"));
        json_object_set_new(mutationParams, "hw_size", json_string("dword"));
        mutation = invoke_bridge_command(CMD_SET_BREAKPOINT, mutationParams);
    }
    else if(!enabled)
        mutation = invoke_bridge_command(CMD_TOGGLE_BREAKPOINT, mutationParams);
    json_decref(mutationParams);
    if(mutation && !bridge_result_ok(mutation))
    {
        json_t* mutationError = agent_error_from_bridge(mutation, "go_to temporary breakpoint");
        go_to_cleanup cleanup = restore_go_to_breakpoint(target, created, enabled);
        json_t* verification = json_object();
        json_object_set_new(verification, "rollback", go_to_cleanup_json(cleanup));
        agent_core_set_verification(mutationError, verification);
        if(!cleanup.matched)
            agent_add_warning(mutationError, "Temporary breakpoint rollback failed independent readback verification",
                "go_to:breakpoint_cleanup");
        release_go_to_cleanup(&cleanup);
        json_decref(mutation);
        json_decref(breakpointList);
        json_decref(beforeWatch);
        json_decref(beforeRegisters);
        return mutationError;
    }
    if(mutation)
        json_decref(mutation);

    if(created || !enabled)
    {
        json_t* verificationList = invoke_bridge_command(CMD_GET_BREAKPOINTS);
        json_t* verificationItems = breakpoint_items(verificationList);
        json_t* verified = verificationItems ? find_breakpoint(verificationItems, target) : NULL;
        bool matched = verified && json_is_true(json_object_get(verified, "enabled"));
        if(!matched)
        {
            json_t* verificationError = NULL;
            if(!bridge_result_ok(verificationList))
                verificationError = agent_error_from_bridge(verificationList, "go_to breakpoint verification");
            else if(!verificationItems)
                verificationError = agent_core_error("INVALID_RESPONSE", "go_to breakpoint verification omitted breakpoints");
            else
                verificationError = agent_core_error("VERIFICATION_FAILED", "go_to breakpoint was not enabled after mutation");
            go_to_cleanup cleanup = restore_go_to_breakpoint(target, created, enabled);
            json_t* verification = json_object();
            json_object_set_new(verification, "method", json_string("get_breakpoints"));
            json_object_set_new(verification, "observed", movement_copy(verified));
            json_object_set_new(verification, "matched", json_false());
            json_object_set_new(verification, "rollback", go_to_cleanup_json(cleanup));
            agent_core_set_verification(verificationError, verification);
            if(!cleanup.matched)
                agent_add_warning(verificationError, "Temporary breakpoint rollback failed independent readback verification",
                    "go_to:breakpoint_cleanup");
            release_go_to_cleanup(&cleanup);
            json_decref(verificationList);
            json_decref(breakpointList);
            json_decref(beforeWatch);
            json_decref(beforeRegisters);
            return verificationError;
        }
        json_decref(verificationList);
    }

    json_t* runResult = invoke_bridge_command(CMD_RUN);
    if(!bridge_result_ok(runResult))
    {
        json_t* runError = agent_error_from_bridge(runResult, "go_to run");
        go_to_cleanup cleanup = restore_go_to_breakpoint(target, created, enabled);
        json_t* verification = json_object();
        json_object_set_new(verification, "breakpoint_cleanup", go_to_cleanup_json(cleanup));
        agent_core_set_verification(runError, verification);
        if(!cleanup.matched)
            agent_add_warning(runError, "Temporary breakpoint cleanup failed independent readback verification",
                "go_to:breakpoint_cleanup");
        release_go_to_cleanup(&cleanup);
        json_decref(runResult);
        json_decref(breakpointList);
        json_decref(beforeWatch);
        json_decref(beforeRegisters);
        return runError;
    }
    json_decref(runResult);
    movement_wait_result wait = wait_for_movement(oldIp, 30000);
    const char* newIpValue = wait.registersResult && bridge_result_ok(wait.registersResult) ? register_ip(wait.registersResult) : NULL;
    char newIp[32] = {0};
    if(newIpValue)
        snprintf(newIp, sizeof(newIp), "%s", newIpValue);
    json_t* afterWatch = read_watch_values(watchAddresses);

    go_to_cleanup cleanup = restore_go_to_breakpoint(target, created, enabled);

    json_t* result = movement_result("go_to", oldIp, newIpValue ? newIp : NULL, target,
        beforeRegisters, &wait, beforeWatch, afterWatch, true);
    json_t* resultData = json_object_get(result, "data");
    if(json_is_object(resultData))
        json_object_set_new(resultData, "breakpoint_cleanup", go_to_cleanup_json(cleanup));
    if(!cleanup.matched)
        agent_add_warning(result, "Temporary breakpoint cleanup failed independent readback verification",
            "go_to:breakpoint_cleanup");
    if(newIpValue && _stricmp(newIpValue, target) != 0 && !wait.timedOut)
        agent_add_warning(result, "Execution stopped before the requested target", "go_to:target_not_reached");

    release_go_to_cleanup(&cleanup);
    json_decref(breakpointList);
    json_decref(beforeWatch);
    json_decref(afterWatch);
    json_decref(beforeRegisters);
    release_wait_result(&wait);
    return result;
}

json_t* agent_handle_run(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* error = NULL;
    json_t* beforeRegisters = read_registers_or_error(&error);
    if(!beforeRegisters)
        return error;
    const char* oldIpValue = register_ip(beforeRegisters);
    char oldIp[32] = {0};
    snprintf(oldIp, sizeof(oldIp), "%s", oldIpValue);
    json_t* beforeWatch = json_object();

    json_t* command = invoke_bridge_command(CMD_RUN);
    if(!bridge_result_ok(command))
    {
        json_t* commandError = agent_error_from_bridge(command, "run");
        json_decref(command);
        json_decref(beforeWatch);
        json_decref(beforeRegisters);
        return commandError;
    }
    json_decref(command);
    movement_wait_result wait = wait_for_movement(oldIp, movement_quantity(effective, "timeout_ms", 30000));
    const char* newIpValue = wait.registersResult && bridge_result_ok(wait.registersResult) ? register_ip(wait.registersResult) : NULL;
    char newIp[32] = {0};
    if(newIpValue)
        snprintf(newIp, sizeof(newIp), "%s", newIpValue);
    json_t* afterWatch = json_object();
    json_t* result = movement_result("run", oldIp, newIpValue ? newIp : NULL, NULL,
        beforeRegisters, &wait, beforeWatch, afterWatch, true);
    json_decref(beforeWatch);
    json_decref(afterWatch);
    json_decref(beforeRegisters);
    release_wait_result(&wait);
    return result;
}
