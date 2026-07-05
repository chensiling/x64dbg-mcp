#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Debug state helpers
// ---------------------------------------------------------------------------

const char* get_debug_state_string()
{
    if(!DbgIsDebugging())
        return "stopped";
    return DbgIsRunning() ? "running" : "paused";
}

// ---------------------------------------------------------------------------
// Debug control
// ---------------------------------------------------------------------------

void handle_get_debug_state(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    json_t* data = json_object();
    json_object_set_new(data, "state", json_string(get_debug_state_string()));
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
