#include "bridge_plugin.h"

void handle_cmd_exec(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    if(!json_is_string(json_object_get(params, "command")))
    {
        *out_resp = build_error_response(id, "cmd_exec requires command (string)");
        return;
    }
    const char* command = json_string_value(json_object_get(params, "command"));

    bool ok = DbgCmdExecDirect(command);

    json_t* data = json_object();
    json_object_set_new(data, "command", json_string(command));
    json_object_set_new(data, "ok", json_boolean(ok));
    *out_resp = build_value_response(id, data);
}

