#include "bridge_plugin.h"

static json_t* query_copy(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

json_t* agent_handle_evaluate(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* expression = json_string_value(json_object_get(effective, "expression"));
    json_t* params = json_object();
    json_object_set_new(params, "expression", json_string(expression));
    json_t* bridgeResult = invoke_bridge_command(CMD_EVALUATE, params);
    json_decref(params);
    if(!bridge_result_ok(bridgeResult))
    {
        json_t* error = agent_error_from_bridge(bridgeResult, "evaluate");
        json_decref(bridgeResult);
        return error;
    }
    const char* value = json_string_value(json_object_get(bridge_result_data(bridgeResult), "value"));
    unsigned long long numeric = 0;
    if(!value || !agent_address_to_uint64(value, &numeric))
    {
        json_decref(bridgeResult);
        return agent_core_error("INVALID_RESPONSE", "evaluate returned a non-canonical value");
    }
    json_t* data = json_object();
    json_object_set_new(data, "expression", json_string(expression));
    json_object_set_new(data, "value", json_string(value));
    char decimal[32] = {0};
    snprintf(decimal, sizeof(decimal), "%llu", numeric);
    json_object_set_new(data, "decimal", json_string(decimal));
    char summary[512] = {0};
    snprintf(summary, sizeof(summary), "%s = %s", expression, value);
    json_decref(bridgeResult);
    return agent_core_ok(summary, data);
}

static json_t* handle_enumeration(const char* method, const char* field, const char* noun)
{
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* bridgeResult = invoke_bridge_command(method);
    if(!bridge_result_ok(bridgeResult))
    {
        json_t* error = agent_error_from_bridge(bridgeResult, method);
        json_decref(bridgeResult);
        return error;
    }
    json_t* items = json_object_get(bridge_result_data(bridgeResult), field);
    if(!json_is_array(items))
    {
        json_decref(bridgeResult);
        return agent_core_error("INVALID_RESPONSE", "enumeration response omitted its collection");
    }
    json_t* data = json_object();
    json_object_set_new(data, field, query_copy(items));
    char count[32] = {0};
    snprintf(count, sizeof(count), "%llu", (unsigned long long)json_array_size(items));
    json_object_set_new(data, "count", json_string(count));
    char summary[128] = {0};
    snprintf(summary, sizeof(summary), "%s %s(s)", count, noun);
    json_decref(bridgeResult);
    return agent_core_ok(summary, data);
}

json_t* agent_handle_labels(json_t* arguments, json_t* effective)
{
    (void)arguments;
    (void)effective;
    return handle_enumeration(CMD_ENUM_LABELS, "labels", "label");
}

json_t* agent_handle_comments(json_t* arguments, json_t* effective)
{
    (void)arguments;
    (void)effective;
    return handle_enumeration(CMD_ENUM_COMMENTS, "comments", "comment");
}
