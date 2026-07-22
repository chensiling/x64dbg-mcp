#include "bridge_plugin.h"

#include <set>
#include <string>

static int g_failures = 0;

static void expect(bool condition, const char* message)
{
    if(condition)
        return;
    fprintf(stderr, "[FAIL] %s\n", message);
    g_failures++;
}

#define STUB_HANDLER(name) \
    json_t* name(json_t* arguments, json_t* effective) \
    { \
        (void)arguments; \
        (void)effective; \
        return agent_core_ok("contract stub", json_object()); \
    }

STUB_HANDLER(agent_handle_status)
STUB_HANDLER(agent_handle_pause)
STUB_HANDLER(agent_handle_state)
STUB_HANDLER(agent_handle_step_into)
STUB_HANDLER(agent_handle_step_over)
STUB_HANDLER(agent_handle_step_out)
STUB_HANDLER(agent_handle_go_to)
STUB_HANDLER(agent_handle_run)
STUB_HANDLER(agent_handle_examine)
STUB_HANDLER(agent_handle_stack)
STUB_HANDLER(agent_handle_xrefs)
STUB_HANDLER(agent_handle_info)
STUB_HANDLER(agent_handle_module_summary)
STUB_HANDLER(agent_handle_analyze_function)
STUB_HANDLER(agent_handle_current_call_args)
STUB_HANDLER(agent_handle_set)
STUB_HANDLER(agent_handle_patch)
STUB_HANDLER(agent_handle_undo)
STUB_HANDLER(agent_handle_breakpoint)
STUB_HANDLER(agent_handle_search)
STUB_HANDLER(agent_handle_symbols)
STUB_HANDLER(agent_handle_strings)
STUB_HANDLER(agent_handle_evaluate)
STUB_HANDLER(agent_handle_labels)
STUB_HANDLER(agent_handle_comments)

void agent_reset_undo_history()
{
}

bool build_debug_context(json_t** outContext)
{
    if(!outContext)
        return false;
    json_t* context = json_object();
    json_object_set_new(context, "state", json_string("paused"));
    json_object_set_new(context, "plugin_id", json_string("contract:21463"));
    json_object_set_new(context, "target_pid", json_string("1234"));
    json_object_set_new(context, "target_image", json_string("contract.exe"));
    json_object_set_new(context, "target_generation", json_string("1"));
    json_object_set_new(context, "thread_id", json_string("7"));
    json_object_set_new(context, "event_seq", json_string("9"));
    *outContext = context;
    return true;
}

static void contract_bridge_handler(json_t* request, json_t* params, json_t** outResponse)
{
    (void)params;
    json_t* response = json_object();
    json_object_set_new(response, "id", json_deep_copy(json_object_get(request, "id")));
    json_t* data = json_object();
    json_object_set_new(data, "value", json_string("0x2A"));
    json_object_set_new(response, "result", data);
    *outResponse = response;
}

cmd_handler get_handler(const char* method)
{
    return method && strcmp(method, "contract_bridge") == 0 ? contract_bridge_handler : NULL;
}

static json_t* make_request(const char* method, bool includeId = true)
{
    json_t* request = json_object();
    json_object_set_new(request, "jsonrpc", json_string("2.0"));
    if(includeId)
        json_object_set_new(request, "id", json_string("contract-1"));
    json_object_set_new(request, "method", json_string(method));
    return request;
}

static json_t* response_result(json_t* response)
{
    return json_is_object(response) ? json_object_get(response, "result") : NULL;
}

static int response_error_code(json_t* response)
{
    json_t* error = json_is_object(response) ? json_object_get(response, "error") : NULL;
    return (int)json_integer_value(json_object_get(error, "code"));
}

static const char* tool_error_code(json_t* result)
{
    json_t* error = json_is_object(result) ? json_object_get(result, "error") : NULL;
    return json_is_object(error) ? json_string_value(json_object_get(error, "code")) : NULL;
}

static bool schema_has_numeric_type(json_t* value)
{
    if(json_is_object(value))
    {
        json_t* type = json_object_get(value, "type");
        if(json_is_string(type))
        {
            const char* name = json_string_value(type);
            if(strcmp(name, "integer") == 0 || strcmp(name, "number") == 0)
                return true;
        }
        else if(json_is_array(type))
        {
            size_t index = 0;
            json_t* item = NULL;
            json_array_foreach(type, index, item)
            {
                const char* name = json_string_value(item);
                if(name && (strcmp(name, "integer") == 0 || strcmp(name, "number") == 0))
                    return true;
            }
        }
        void* iterator = json_object_iter(value);
        while(iterator)
        {
            if(schema_has_numeric_type(json_object_iter_value(iterator)))
                return true;
            iterator = json_object_iter_next(value, iterator);
        }
    }
    else if(json_is_array(value))
    {
        size_t index = 0;
        json_t* item = NULL;
        json_array_foreach(value, index, item)
        {
            if(schema_has_numeric_type(item))
                return true;
        }
    }
    return false;
}

static void test_tool_catalog()
{
    static const char* expected[] = {
        "status", "pause", "state", "step_into", "step_over", "step_out", "go_to", "run",
        "examine", "stack", "xrefs", "info", "module_summary", "analyze_function",
        "current_call_args", "set", "patch", "undo", "breakpoint", "search", "symbols",
        "strings", "evaluate", "labels", "comments"
    };
    json_t* tools = native_mcp_tool_list();
    expect(json_is_array(tools), "tool catalog must be an array");
    expect(json_array_size(tools) == sizeof(expected) / sizeof(expected[0]), "tool catalog must contain 25 tools");
    std::set<std::string> names;
    for(size_t i = 0; i < json_array_size(tools); i++)
    {
        json_t* tool = json_array_get(tools, i);
        const char* name = json_string_value(json_object_get(tool, "name"));
        expect(name != NULL, "every tool must have a string name");
        if(name)
        {
            names.insert(name);
            if(i < sizeof(expected) / sizeof(expected[0]))
                expect(strcmp(name, expected[i]) == 0, "tool order/name drifted from the public contract");
        }
        expect(json_is_string(json_object_get(tool, "description")), "every tool must have a description");
        json_t* input = json_object_get(tool, "inputSchema");
        json_t* output = json_object_get(tool, "outputSchema");
        json_t* annotations = json_object_get(tool, "annotations");
        expect(json_is_object(input), "every tool must have an input schema");
        expect(json_is_object(output), "every tool must have an output schema");
        expect(json_is_false(json_object_get(input, "additionalProperties")), "input schemas must reject unknown fields");
        expect(!schema_has_numeric_type(input), "MCP input quantities and addresses must not use JSON numeric types");
        expect(json_is_boolean(json_object_get(annotations, "readOnlyHint")), "readOnlyHint must be boolean");
        expect(json_is_boolean(json_object_get(annotations, "destructiveHint")), "destructiveHint must be boolean");
        expect(json_is_boolean(json_object_get(annotations, "idempotentHint")), "idempotentHint must be boolean");
        expect(json_is_boolean(json_object_get(annotations, "openWorldHint")), "openWorldHint must be boolean");
    }
    expect(names.size() == sizeof(expected) / sizeof(expected[0]), "tool names must be unique");
    json_decref(tools);
}

static void test_initialize()
{
    json_t* request = make_request("initialize");
    json_t* params = json_object();
    json_object_set_new(params, "protocolVersion", json_string("2025-03-26"));
    json_object_set_new(request, "params", params);
    bool notification = true;
    json_t* response = native_mcp_process_message(request, &notification);
    json_t* result = response_result(response);
    expect(!notification, "initialize request must not be classified as a notification");
    expect(result != NULL, "initialize must return a result");
    expect(strcmp(json_string_value(json_object_get(result, "protocolVersion")), "2025-03-26") == 0,
        "initialize must retain a supported client protocol version");
    expect(json_is_object(json_object_get(result, "capabilities")), "initialize must advertise capabilities");
    expect(json_is_string(json_object_get(result, "instructions")), "initialize must provide server instructions");
    json_decref(response);
    json_decref(request);

    request = make_request("initialize");
    params = json_object();
    json_object_set_new(params, "protocolVersion", json_string("unsupported"));
    json_object_set_new(request, "params", params);
    response = native_mcp_process_message(request, NULL);
    result = response_result(response);
    expect(strcmp(json_string_value(json_object_get(result, "protocolVersion")), MCP_PROTOCOL_VERSION) == 0,
        "initialize must fall back to the native protocol version");
    json_decref(response);
    json_decref(request);
}

static void test_message_routing()
{
    json_t* request = make_request("tools/list");
    json_t* response = native_mcp_process_message(request, NULL);
    json_t* tools = json_object_get(response_result(response), "tools");
    expect(json_is_array(tools) && json_array_size(tools) == 25, "tools/list must return all native tools");
    json_decref(response);
    json_decref(request);

    request = make_request("tools/call");
    json_t* params = json_object();
    json_object_set_new(params, "name", json_string("status"));
    json_object_set_new(params, "arguments", json_object());
    json_object_set_new(request, "params", params);
    response = native_mcp_process_message(request, NULL);
    json_t* result = response_result(response);
    expect(json_is_array(json_object_get(result, "content")), "tools/call must include compatibility content");
    expect(json_is_object(json_object_get(result, "structuredContent")), "tools/call must include structuredContent");
    expect(json_is_false(json_object_get(result, "isError")), "successful tools/call must set isError=false");
    json_decref(response);
    json_decref(request);

    request = make_request("unknown/method");
    response = native_mcp_process_message(request, NULL);
    expect(response_error_code(response) == -32601, "unknown methods must return Method not found");
    json_decref(response);
    json_decref(request);

    request = make_request("tools/list");
    params = json_object();
    json_object_set_new(params, "cursor", json_string("unexpected"));
    json_object_set_new(request, "params", params);
    response = native_mcp_process_message(request, NULL);
    expect(response_error_code(response) == -32602, "invalid tools/list cursors must be rejected");
    json_decref(response);
    json_decref(request);

    request = make_request("ping");
    json_object_set_new(request, "params", json_array());
    response = native_mcp_process_message(request, NULL);
    expect(response_error_code(response) == -32600, "non-object params must return Invalid Request");
    json_decref(response);
    json_decref(request);

    request = make_request("notifications/initialized", false);
    bool notification = false;
    response = native_mcp_process_message(request, &notification);
    expect(notification && response == NULL, "notifications must not receive JSON-RPC responses");
    json_decref(request);
}

static void test_native_runtime_validation()
{
    json_t* arguments = json_object();
    json_object_set_new(arguments, "unexpected", json_true());
    json_t* result = native_mcp_execute_tool("status", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "unknown tool arguments must be rejected by the runtime");
    expect(tool_error_code(result) && strcmp(tool_error_code(result), "INVALID_PARAM") == 0,
        "unknown tool arguments must return INVALID_PARAM");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "addr", json_string("1000"));
    result = native_mcp_execute_tool("go_to", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "bare addresses must be rejected before handler execution");
    expect(tool_error_code(result) && strcmp(tool_error_code(result), "INVALID_ADDRESS") == 0,
        "bare addresses must return INVALID_ADDRESS");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "timeout_ms", json_string("600001"));
    result = native_mcp_execute_tool("run", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "out-of-range quantities must be rejected");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "addr", json_string("0x1000"));
    json_object_set_new(arguments, "bytes", json_string("90"));
    json_object_set_new(arguments, "nop_count", json_string("1"));
    result = native_mcp_execute_tool("patch", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "patch must require exactly one mutation form");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "action", json_string("set"));
    json_object_set_new(arguments, "addr", json_string("0x1000"));
    json_object_set_new(arguments, "condition", json_string("rax == 1"));
    json_t* conditions = json_array();
    json_array_append_new(conditions, json_string("rbx == 2"));
    json_object_set_new(arguments, "conditions", conditions);
    result = native_mcp_execute_tool("breakpoint", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "breakpoint set must reject condition plus conditions");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "action", json_string("set"));
    json_object_set_new(arguments, "addr", json_string("0x1000"));
    json_object_set_new(arguments, "type", json_string("exception"));
    result = native_mcp_execute_tool("breakpoint", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "unsupported breakpoint types must be rejected");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "action", json_string("condition"));
    json_object_set_new(arguments, "addr", json_string("0x1000"));
    conditions = json_array();
    json_array_append_new(conditions, json_true());
    json_object_set_new(arguments, "conditions", conditions);
    result = native_mcp_execute_tool("breakpoint", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "breakpoint conditions must contain strings");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    json_object_set_new(arguments, "action", json_string("condition"));
    json_object_set_new(arguments, "addr", json_string("0x1000"));
    conditions = json_array();
    std::string longCondition(125, '1');
    json_array_append_new(conditions, json_string(longCondition.c_str()));
    json_array_append_new(conditions, json_string(longCondition.c_str()));
    json_object_set_new(arguments, "conditions", conditions);
    result = native_mcp_execute_tool("breakpoint", arguments);
    expect(json_is_false(json_object_get(result, "ok")), "combined breakpoint conditions must respect the engine limit");
    json_decref(result);
    json_decref(arguments);

    arguments = json_object();
    result = native_mcp_execute_tool("run", arguments);
    json_t* effective = json_object_get(json_object_get(result, "request"), "effective");
    expect(json_is_true(json_object_get(result, "ok")), "valid native tool calls must reach their handler");
    expect(effective && strcmp(json_string_value(json_object_get(effective, "timeout_ms")), "30000") == 0,
        "runtime defaults must be represented in request.effective");
    json_decref(result);
    json_decref(arguments);

    json_t* bridge = invoke_bridge_command("contract_bridge");
    expect(bridge_result_ok(bridge), "in-process primitive dispatch must normalize a successful response");
    expect(strcmp(json_string_value(json_object_get(bridge_result_data(bridge), "value")), "0x2A") == 0,
        "in-process primitive dispatch must preserve response data");
    json_decref(bridge);
}

int main()
{
    test_tool_catalog();
    test_initialize();
    test_message_routing();
    test_native_runtime_validation();
    if(g_failures)
    {
        fprintf(stderr, "[FAIL] native MCP contract: %d failure(s)\n", g_failures);
        return 1;
    }
    puts("[OK] native MCP catalog and JSON-RPC contracts passed");
    return 0;
}
