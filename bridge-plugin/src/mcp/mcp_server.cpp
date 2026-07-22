#include "bridge_plugin.h"

static const char* SERVER_INSTRUCTIONS =
    "Operate only when exactly one active debugger target is unambiguous. "
    "Confirm the debuggee target identity before reporting debugger facts. "
    "Treat observations as direct facts, derivations as reproducible calculations, and signals as rule matches only. "
    "Check limitations and failed_sources before claiming that a search or collection is empty or complete. "
    "An empty DbgXrefGet result is partial with EMPTY_UNVERIFIED and must not be reported as no xrefs. "
    "Use tool-returned canonical values and derivations for address or quantity calculations. "
    "Obtain user authorization before mutations, execution, stepping, or breakpoint changes. "
    "Report a mutation as successful only when verification.matched is true and include before, requested, and observed values.";

const char* native_mcp_server_instructions()
{
    return SERVER_INSTRUCTIONS;
}

static json_t* clone_json(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static json_t* response_id(json_t* request)
{
    json_t* id = json_is_object(request) ? json_object_get(request, "id") : NULL;
    if(json_is_string(id) || json_is_integer(id) || json_is_null(id))
        return clone_json(id);
    return json_null();
}

static json_t* jsonrpc_result(json_t* request, json_t* result)
{
    json_t* response = json_object();
    json_object_set_new(response, "jsonrpc", json_string("2.0"));
    json_object_set_new(response, "id", response_id(request));
    json_object_set_new(response, "result", result ? result : json_object());
    return response;
}

static json_t* jsonrpc_error(json_t* request, int code, const char* message, json_t* data = NULL)
{
    json_t* response = json_object();
    json_object_set_new(response, "jsonrpc", json_string("2.0"));
    json_object_set_new(response, "id", response_id(request));
    json_t* error = json_object();
    json_object_set_new(error, "code", json_integer(code));
    json_object_set_new(error, "message", json_string(message ? message : "JSON-RPC error"));
    if(data)
        json_object_set_new(error, "data", data);
    json_object_set_new(response, "error", error);
    return response;
}

static bool protocol_version_supported(const char* version)
{
    static const char* versions[] = {
        "2024-11-05", "2025-03-26", "2025-06-18", "2025-11-25"
    };
    if(!version)
        return false;
    for(size_t i = 0; i < sizeof(versions) / sizeof(versions[0]); i++)
    {
        if(strcmp(version, versions[i]) == 0)
            return true;
    }
    return false;
}

static json_t* handle_initialize(json_t* request, json_t* params)
{
    const char* requestedVersion = params ? json_string_value(json_object_get(params, "protocolVersion")) : NULL;
    const char* selectedVersion = protocol_version_supported(requestedVersion) ? requestedVersion : MCP_PROTOCOL_VERSION;

    json_t* result = json_object();
    json_object_set_new(result, "protocolVersion", json_string(selectedVersion));
    json_t* capabilities = json_object();
    json_t* tools = json_object();
    json_object_set_new(tools, "listChanged", json_false());
    json_object_set_new(capabilities, "tools", tools);
    json_object_set_new(result, "capabilities", capabilities);
    json_t* serverInfo = json_object();
    json_object_set_new(serverInfo, "name", json_string(MCP_SERVER_NAME));
    json_object_set_new(serverInfo, "version", json_string(MCP_SERVER_VERSION));
    json_object_set_new(result, "serverInfo", serverInfo);
    json_object_set_new(result, "instructions", json_string(native_mcp_server_instructions()));
    return jsonrpc_result(request, result);
}

static json_t* handle_tools_list(json_t* request, json_t* params)
{
    json_t* cursor = params ? json_object_get(params, "cursor") : NULL;
    if(cursor && (!json_is_string(cursor) || json_string_length(cursor) != 0))
        return jsonrpc_error(request, -32602, "tools/list cursor is invalid");
    json_t* result = json_object();
    json_object_set_new(result, "tools", native_mcp_tool_list());
    return jsonrpc_result(request, result);
}

static json_t* handle_tools_call(json_t* request, json_t* params)
{
    if(!json_is_object(params))
        return jsonrpc_error(request, -32602, "tools/call params must be an object");
    const char* name = json_string_value(json_object_get(params, "name"));
    json_t* arguments = json_object_get(params, "arguments");
    if(!name || !name[0] || (arguments && !json_is_object(arguments)))
        return jsonrpc_error(request, -32602, "tools/call requires name and object arguments");

    json_t* structured = native_mcp_execute_tool(name, arguments);
    if(!structured)
        return jsonrpc_error(request, -32603, "native tool execution returned no result");
    bool isError = !json_is_true(json_object_get(structured, "ok"));
    char* rendered = json_dumps(structured, JSON_INDENT(2) | JSON_ENSURE_ASCII);

    json_t* result = json_object();
    json_t* content = json_array();
    json_t* text = json_object();
    json_object_set_new(text, "type", json_string("text"));
    json_object_set_new(text, "text", json_string(rendered ? rendered : "{}"));
    json_array_append_new(content, text);
    json_object_set_new(result, "content", content);
    json_object_set_new(result, "structuredContent", structured);
    json_object_set_new(result, "isError", json_boolean(isError));
    if(rendered)
        free(rendered);
    return jsonrpc_result(request, result);
}

json_t* native_mcp_process_message(json_t* request, bool* outNotification)
{
    if(outNotification)
        *outNotification = false;
    if(!json_is_object(request))
        return jsonrpc_error(NULL, -32600, "Invalid Request");

    const char* jsonrpc = json_string_value(json_object_get(request, "jsonrpc"));
    const char* method = json_string_value(json_object_get(request, "method"));
    json_t* id = json_object_get(request, "id");
    json_t* params = json_object_get(request, "params");
    if(!jsonrpc || strcmp(jsonrpc, "2.0") != 0 || !method || !method[0] ||
        (id && !json_is_string(id) && !json_is_integer(id) && !json_is_null(id)) ||
        (params && !json_is_object(params)))
        return jsonrpc_error(request, -32600, "Invalid Request");

    bool notification = id == NULL;
    if(outNotification)
        *outNotification = notification;
    if(notification)
    {
        // Notifications never receive a JSON-RPC response, including unknown notifications.
        return NULL;
    }

    if(strcmp(method, "initialize") == 0)
        return handle_initialize(request, params);
    if(strcmp(method, "ping") == 0)
        return jsonrpc_result(request, json_object());
    if(strcmp(method, "tools/list") == 0)
        return handle_tools_list(request, params);
    if(strcmp(method, "tools/call") == 0)
        return handle_tools_call(request, params);
    if(strcmp(method, "logging/setLevel") == 0)
        return jsonrpc_result(request, json_object());

    return jsonrpc_error(request, -32601, "Method not found");
}
