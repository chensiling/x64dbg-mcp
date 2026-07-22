#include "bridge_plugin.h"

#include <charconv>
#include <limits.h>

static SRWLOCK g_agentExecutionLock = SRWLOCK_INIT;

static json_t* json_clone(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

void agent_format_address(unsigned long long value, char* out, size_t outSize)
{
    if(out && outSize)
        snprintf(out, outSize, "0x%llX", value);
}

bool agent_address_to_uint64(const char* value, unsigned long long* out)
{
    if(!value || !out)
        return false;
    uint64_t parsed = 0;
    if(!parse_address_text_strict(value, &parsed))
        return false;
    *out = (unsigned long long)parsed;
    return true;
}

bool agent_parse_address(json_t* value, duint* out, char* canonical, size_t canonicalSize)
{
    if(!json_is_string(value))
        return false;
    unsigned long long parsed = 0;
    if(!agent_address_to_uint64(json_string_value(value), &parsed) || parsed > (unsigned long long)~duint(0))
        return false;
    if(out)
        *out = (duint)parsed;
    if(canonical && canonicalSize)
        agent_format_address(parsed, canonical, canonicalSize);
    return true;
}

bool agent_parse_quantity(json_t* value, unsigned long long defaultValue,
    unsigned long long minimum, unsigned long long maximum, unsigned long long* out)
{
    if(!out)
        return false;
    if(!value)
    {
        if(defaultValue < minimum || defaultValue > maximum)
            return false;
        *out = defaultValue;
        return true;
    }
    if(!json_is_string(value))
        return false;
    const char* text = json_string_value(value);
    if(!text || !text[0] || text[0] == '+' || text[0] == '-')
        return false;

    int base = 10;
    const char* digits = text;
    if(text[0] == '0' && (text[1] == 'x' || text[1] == 'X'))
    {
        base = 16;
        digits += 2;
        if(!digits[0])
            return false;
    }
    unsigned long long parsed = 0;
    const char* end = digits + strlen(digits);
    std::from_chars_result result = std::from_chars(digits, end, parsed, base);
    if(result.ec != std::errc() || result.ptr != end || parsed < minimum || parsed > maximum)
        return false;
    *out = parsed;
    return true;
}

bool agent_get_bool(json_t* arguments, const char* name, bool defaultValue, bool* out)
{
    if(!out)
        return false;
    json_t* value = arguments ? json_object_get(arguments, name) : NULL;
    if(!value)
    {
        *out = defaultValue;
        return true;
    }
    if(!json_is_boolean(value))
        return false;
    *out = json_is_true(value);
    return true;
}

json_t* invoke_bridge_command(const char* method, json_t* params)
{
    json_t* normalized = json_object();
    cmd_handler handler = get_handler(method);
    if(!handler)
    {
        json_object_set_new(normalized, "ok", json_false());
        json_object_set_new(normalized, "data", json_null());
        json_t* error = json_object();
        json_object_set_new(error, "code", json_string("UNKNOWN_METHOD"));
        json_object_set_new(error, "message", json_string("unknown internal bridge method"));
        json_object_set_new(normalized, "error", error);
        return normalized;
    }

    json_t* request = json_object();
    json_object_set_new(request, "id", json_string("native-agent"));
    json_object_set_new(request, "method", json_string(method));
    json_t* effectiveParams = params ? params : json_object();
    json_object_set(request, "params", effectiveParams);

    json_t* response = NULL;
    handler(request, effectiveParams, &response);
    if(!params)
        json_decref(effectiveParams);
    json_decref(request);

    if(!response || !json_is_object(response))
    {
        if(response)
            json_decref(response);
        json_object_set_new(normalized, "ok", json_false());
        json_object_set_new(normalized, "data", json_null());
        json_t* error = json_object();
        json_object_set_new(error, "code", json_string("INVALID_RESPONSE"));
        json_object_set_new(error, "message", json_string("internal bridge returned no response"));
        json_object_set_new(normalized, "error", error);
        return normalized;
    }

    json_t* error = json_object_get(response, "error");
    json_t* data = json_object_get(response, "result");
    bool failedMarker = false;
    if(json_is_object(data))
    {
        json_t* ok = json_object_get(data, "ok");
        json_t* success = json_object_get(data, "success");
        failedMarker = (json_is_boolean(ok) && json_is_false(ok)) ||
            (json_is_boolean(success) && json_is_false(success));
    }

    if(error || failedMarker)
    {
        json_object_set_new(normalized, "ok", json_false());
        json_object_set_new(normalized, "data", data ? json_clone(data) : json_null());
        if(json_is_object(error))
            json_object_set_new(normalized, "error", json_clone(error));
        else
        {
            json_t* domainError = json_is_object(data) ? json_object_get(data, "error") : NULL;
            json_t* normalizedError = json_object();
            if(json_is_object(domainError))
            {
                json_t* code = json_object_get(domainError, "code");
                json_t* message = json_object_get(domainError, "message");
                json_object_set_new(normalizedError, "code", json_is_string(code) ? json_clone(code) : json_string("COMMAND_FAILED"));
                json_object_set_new(normalizedError, "message", json_is_string(message) ? json_clone(message) : json_string("bridge command failed"));
                json_object_set_new(normalizedError, "details", json_clone(domainError));
            }
            else
            {
                json_object_set_new(normalizedError, "code", json_string("COMMAND_FAILED"));
                json_object_set_new(normalizedError, "message", json_string("bridge command reported failure"));
            }
            json_object_set_new(normalized, "error", normalizedError);
        }
    }
    else
    {
        json_object_set_new(normalized, "ok", json_true());
        json_object_set_new(normalized, "data", data ? json_clone(data) : json_object());
        json_object_set_new(normalized, "error", json_null());
    }
    json_decref(response);
    return normalized;
}

bool bridge_result_ok(json_t* result)
{
    return json_is_object(result) && json_is_true(json_object_get(result, "ok"));
}

json_t* bridge_result_data(json_t* result)
{
    return json_is_object(result) ? json_object_get(result, "data") : NULL;
}

json_t* bridge_result_error(json_t* result)
{
    return json_is_object(result) ? json_object_get(result, "error") : NULL;
}

static json_t* make_limitations()
{
    json_t* limitations = json_object();
    json_object_set_new(limitations, "warnings", json_array());
    json_object_set_new(limitations, "failed_sources", json_array());
    json_object_set_new(limitations, "partial", json_false());
    json_object_set_new(limitations, "truncated", json_false());
    json_object_set_new(limitations, "has_more", json_false());
    json_object_set_new(limitations, "cursor", json_null());
    return limitations;
}

static json_t* make_core(bool ok)
{
    json_t* result = json_object();
    json_object_set_new(result, "ok", json_boolean(ok));
    json_object_set_new(result, "observations", json_array());
    json_object_set_new(result, "derivations", json_array());
    json_object_set_new(result, "signals", json_array());
    json_object_set_new(result, "limitations", make_limitations());
    json_object_set_new(result, "verification", json_null());
    return result;
}

json_t* agent_core_ok(const char* summary, json_t* data)
{
    json_t* result = make_core(true);
    json_t* output = data ? data : json_object();
    if(!json_is_object(output))
    {
        if(data)
            json_decref(data);
        output = json_object();
    }
    if(!json_object_get(output, "summary"))
        json_object_set_new(output, "summary", json_string(summary ? summary : ""));
    json_object_set_new(result, "data", output);
    json_object_set_new(result, "error", json_null());
    return result;
}

struct error_suggestion_entry
{
    const char* code;
    const char* suggestion;
};

static const error_suggestion_entry ERROR_SUGGESTIONS[] = {
    { "INVALID_ADDRESS",     "address must be a 0x-prefixed hex string fitting the target pointer width" },
    { "MISSING_PARAM",       "provide the required parameter as a string" },
    { "INVALID_PARAM",       "check the named argument against the tool input schema; quantities must be decimal strings" },
    { "INVALID_ACTION",      "use one of the supported actions: set, delete, toggle, list, condition, clear_all" },
    { "RESOURCE_LIMIT",      "reduce the requested size or count" },
    { "RESPONSE_TOO_LARGE",  "reduce the requested size or count" },
    { "DEBUGGER_RUNNING",    "pause the target first" },
    { "DEBUGGER_STOPPED",    "start debugging first" },
    { "VERIFICATION_FAILED", "review the verification details, then retry the operation" },
    { "CONTEXT_CHANGED",     "retry the request against the current target" },
    { "UNKNOWN_TOOL",        "call tools/list to discover the available tools" },
    { "INVALID_CURSOR",      "omit the cursor to restart the query from the beginning" },
    { "NOTHING_TO_UNDO",     "no patch has been recorded to revert; apply a patch first" },
    { "ASSEMBLE_FAILED",     "check the instruction syntax for the target architecture" },
    { "ALREADY_EXISTS",      "delete the existing breakpoint or choose a different address" }
};

static const char* error_suggestion_for_code(const char* code)
{
    if(!code)
        return NULL;
    for(size_t i = 0; i < sizeof(ERROR_SUGGESTIONS) / sizeof(ERROR_SUGGESTIONS[0]); i++)
    {
        if(strcmp(code, ERROR_SUGGESTIONS[i].code) == 0)
            return ERROR_SUGGESTIONS[i].suggestion;
    }
    return NULL;
}

json_t* agent_core_error(const char* code, const char* message, json_t* details)
{
    json_t* result = make_core(false);
    json_object_set_new(result, "data", json_null());
    json_t* error = json_object();
    const char* effectiveCode = code ? code : "COMMAND_FAILED";
    json_object_set_new(error, "code", json_string(effectiveCode));
    json_object_set_new(error, "message", json_string(message ? message : "command failed"));
    const char* suggestion = error_suggestion_for_code(effectiveCode);
    if(suggestion)
        json_object_set_new(error, "suggestion", json_string(suggestion));
    if(details)
        json_object_set_new(error, "details", details);
    json_object_set_new(result, "error", error);
    return result;
}

json_t* agent_error_from_bridge(json_t* bridgeResult, const char* operation)
{
    json_t* error = bridge_result_error(bridgeResult);
    const char* code = json_string_value(json_object_get(error, "code"));
    const char* message = json_string_value(json_object_get(error, "message"));
    char fallback[256] = {0};
    snprintf(fallback, sizeof(fallback), "%s failed", operation ? operation : "bridge operation");
    json_t* details = json_object();
    json_object_set_new(details, "operation", json_string(operation ? operation : ""));
    if(error)
        json_object_set_new(details, "bridge_error", json_clone(error));
    return agent_core_error(code ? code : "COMMAND_FAILED", message ? message : fallback, details);
}

void agent_core_set_verification(json_t* result, json_t* verification)
{
    if(!result)
    {
        if(verification)
            json_decref(verification);
        return;
    }
    json_object_set_new(result, "verification", verification ? verification : json_null());
}

void agent_add_warning(json_t* result, const char* warning, const char* source)
{
    if(!json_is_object(result))
        return;
    json_t* limitations = json_object_get(result, "limitations");
    if(!json_is_object(limitations))
        return;
    json_array_append_new(json_object_get(limitations, "warnings"), json_string(warning ? warning : "partial result"));
    if(source && source[0])
        json_array_append_new(json_object_get(limitations, "failed_sources"), json_string(source));
    json_object_set_new(limitations, "partial", json_true());
}

void agent_set_pagination(json_t* result, bool truncated, bool hasMore, const char* cursor)
{
    json_t* limitations = result ? json_object_get(result, "limitations") : NULL;
    if(!json_is_object(limitations))
        return;
    json_object_set_new(limitations, "truncated", json_boolean(truncated));
    json_object_set_new(limitations, "has_more", json_boolean(hasMore));
    json_object_set_new(limitations, "cursor", cursor ? json_string(cursor) : json_null());
}

static bool string_in(const char* value, const char* const* choices, size_t count)
{
    if(!value)
        return false;
    for(size_t i = 0; i < count; i++)
    {
        if(strcmp(value, choices[i]) == 0)
            return true;
    }
    return false;
}

static bool schema_value_matches_type(json_t* value, const char* type)
{
    if(strcmp(type, "string") == 0)
        return json_is_string(value);
    if(strcmp(type, "boolean") == 0)
        return json_is_boolean(value);
    if(strcmp(type, "array") == 0)
        return json_is_array(value);
    if(strcmp(type, "object") == 0)
        return json_is_object(value);
    return true;
}

static bool validate_schema_property(const char* name, json_t* value, json_t* property, json_t** outError)
{
    const char* type = json_string_value(json_object_get(property, "type"));
    if(type && !schema_value_matches_type(value, type))
    {
        char message[192] = {0};
        snprintf(message, sizeof(message), "%s must be a JSON %s", name, type);
        *outError = agent_core_error("INVALID_PARAM", message);
        return false;
    }

    json_t* choices = json_object_get(property, "enum");
    if(json_is_array(choices))
    {
        bool matched = false;
        size_t index = 0;
        json_t* choice = NULL;
        json_array_foreach(choices, index, choice)
        {
            if(json_equal(value, choice))
            {
                matched = true;
                break;
            }
        }
        if(!matched)
        {
            char message[192] = {0};
            snprintf(message, sizeof(message), "%s is not one of the supported values", name);
            *outError = agent_core_error("INVALID_PARAM", message);
            return false;
        }
    }

    if(json_is_string(value))
    {
        size_t length = json_string_length(value);
        json_t* minimum = json_object_get(property, "minLength");
        json_t* maximum = json_object_get(property, "maxLength");
        if((json_is_integer(minimum) && length < (size_t)json_integer_value(minimum)) ||
            (json_is_integer(maximum) && length > (size_t)json_integer_value(maximum)))
        {
            char message[192] = {0};
            snprintf(message, sizeof(message), "%s has an invalid length", name);
            *outError = agent_core_error("INVALID_PARAM", message);
            return false;
        }
    }
    else if(json_is_array(value))
    {
        size_t length = json_array_size(value);
        json_t* minimum = json_object_get(property, "minItems");
        json_t* maximum = json_object_get(property, "maxItems");
        if((json_is_integer(minimum) && length < (size_t)json_integer_value(minimum)) ||
            (json_is_integer(maximum) && length > (size_t)json_integer_value(maximum)))
        {
            char message[192] = {0};
            snprintf(message, sizeof(message), "%s has an invalid item count", name);
            *outError = agent_core_error("INVALID_PARAM", message);
            return false;
        }
        json_t* itemSchema = json_object_get(property, "items");
        if(json_is_object(itemSchema))
        {
            size_t index = 0;
            json_t* item = NULL;
            json_array_foreach(value, index, item)
            {
                if(!validate_schema_property(name, item, itemSchema, outError))
                    return false;
            }
        }
    }
    return true;
}

static bool validate_declared_schema(const agent_tool_entry* tool, json_t* arguments, json_t** outError)
{
    json_t* schema = tool->buildInputSchema();
    if(!schema)
    {
        *outError = agent_core_error("RESOURCE_LIMIT", "unable to build tool input schema");
        return false;
    }
    json_t* properties = json_object_get(schema, "properties");
    const char* key = NULL;
    json_t* value = NULL;
    json_object_foreach(arguments, key, value)
    {
        json_t* property = json_object_get(properties, key);
        if(!json_is_object(property))
        {
            char message[192] = {0};
            snprintf(message, sizeof(message), "unknown argument for %s: %s", tool->name, key);
            json_decref(schema);
            *outError = agent_core_error("INVALID_PARAM", message);
            return false;
        }
        if(!validate_schema_property(key, value, property, outError))
        {
            json_decref(schema);
            return false;
        }
    }

    json_t* required = json_object_get(schema, "required");
    if(json_is_array(required))
    {
        size_t index = 0;
        json_t* item = NULL;
        json_array_foreach(required, index, item)
        {
            const char* name = json_string_value(item);
            if(name && !json_object_get(arguments, name))
            {
                char message[192] = {0};
                snprintf(message, sizeof(message), "%s requires %s", tool->name, name);
                json_decref(schema);
                *outError = agent_core_error("MISSING_PARAM", message);
                return false;
            }
        }
    }
    json_decref(schema);
    return true;
}

static bool require_string(json_t* effective, const char* name, bool allowEmpty, json_t** outError)
{
    json_t* value = json_object_get(effective, name);
    if(!json_is_string(value) || (!allowEmpty && !json_string_length(value)))
    {
        char message[192] = {0};
        snprintf(message, sizeof(message), "%s requires a non-empty string", name);
        *outError = agent_core_error(value ? "INVALID_PARAM" : "MISSING_PARAM", message);
        return false;
    }
    return true;
}

static bool normalize_address_field(json_t* effective, const char* name, bool required, json_t** outError)
{
    json_t* value = json_object_get(effective, name);
    if(!value)
    {
        if(required)
        {
            char message[128] = {0};
            snprintf(message, sizeof(message), "%s is required", name);
            *outError = agent_core_error("MISSING_PARAM", message);
            return false;
        }
        return true;
    }
    char canonical[32] = {0};
    if(!agent_parse_address(value, NULL, canonical, sizeof(canonical)))
    {
        char message[192] = {0};
        snprintf(message, sizeof(message), "%s must be an unsigned 0x-prefixed hexadecimal string", name);
        *outError = agent_core_error("INVALID_ADDRESS", message);
        return false;
    }
    json_object_set_new(effective, name, json_string(canonical));
    return true;
}

static bool normalize_quantity_field(json_t* effective, const char* name, const char* defaultValue,
    unsigned long long minimum, unsigned long long maximum, json_t** outError)
{
    json_t* value = json_object_get(effective, name);
    unsigned long long defaultNumber = 0;
    if(defaultValue)
    {
        json_t* temporary = json_string(defaultValue);
        bool parsed = agent_parse_quantity(temporary, 0, 0, ULLONG_MAX, &defaultNumber);
        json_decref(temporary);
        if(!parsed)
            return false;
    }
    unsigned long long number = 0;
    if(!agent_parse_quantity(value, defaultNumber, minimum, maximum, &number))
    {
        char message[192] = {0};
        snprintf(message, sizeof(message), "%s must be a string quantity in range %llu..%llu", name, minimum, maximum);
        *outError = agent_core_error("INVALID_PARAM", message);
        return false;
    }
    if(value || defaultValue)
    {
        char canonical[32] = {0};
        snprintf(canonical, sizeof(canonical), "%llu", number);
        json_object_set_new(effective, name, json_string(canonical));
    }
    return true;
}

static bool normalize_bool_field(json_t* effective, const char* name, bool defaultValue, json_t** outError)
{
    bool value = false;
    if(!agent_get_bool(effective, name, defaultValue, &value))
    {
        char message[128] = {0};
        snprintf(message, sizeof(message), "%s must be a JSON boolean", name);
        *outError = agent_core_error("INVALID_PARAM", message);
        return false;
    }
    json_object_set_new(effective, name, json_boolean(value));
    return true;
}

static bool normalize_watch_addresses(json_t* effective, json_t** outError)
{
    json_t* values = json_object_get(effective, "watch_addrs");
    if(!values)
        return true;
    if(!json_is_array(values) || json_array_size(values) > 64)
    {
        *outError = agent_core_error("INVALID_PARAM", "watch_addrs must be an array with at most 64 addresses");
        return false;
    }
    json_t* normalized = json_array();
    size_t index = 0;
    json_t* item = NULL;
    json_array_foreach(values, index, item)
    {
        char canonical[32] = {0};
        if(!agent_parse_address(item, NULL, canonical, sizeof(canonical)))
        {
            json_decref(normalized);
            *outError = agent_core_error("INVALID_ADDRESS", "watch_addrs contains an invalid address");
            return false;
        }
        json_array_append_new(normalized, json_string(canonical));
    }
    json_object_set_new(effective, "watch_addrs", normalized);
    return true;
}

static bool normalize_common_fields(const char* name, json_t* effective, json_t** outError)
{
    if(strcmp(name, "pause") == 0)
        return normalize_quantity_field(effective, "timeout_ms", "5000", 0, 60000, outError);
    if(strcmp(name, "state") == 0)
        return normalize_quantity_field(effective, "disasm_count", "12", 1, 64, outError) &&
            normalize_quantity_field(effective, "stack_frames", "5", 1, 32, outError) &&
            normalize_bool_field(effective, "include_threads", true, outError) &&
            normalize_bool_field(effective, "include_breakpoints", true, outError);
    if(strcmp(name, "step_into") == 0 || strcmp(name, "step_over") == 0 || strcmp(name, "step_out") == 0)
        return normalize_bool_field(effective, "include_disasm", true, outError) &&
            normalize_watch_addresses(effective, outError);
    if(strcmp(name, "go_to") == 0)
        return normalize_address_field(effective, "addr", true, outError) && normalize_watch_addresses(effective, outError);
    if(strcmp(name, "run") == 0)
        return normalize_quantity_field(effective, "timeout_ms", "30000", 0, 600000, outError);
    if(strcmp(name, "examine") == 0)
        return normalize_address_field(effective, "addr", true, outError) &&
            normalize_quantity_field(effective, "size", "256", 1, 4096, outError);
    if(strcmp(name, "stack") == 0)
        return normalize_quantity_field(effective, "count", "16", 1, 128, outError);
    if(strcmp(name, "xrefs") == 0)
        return normalize_address_field(effective, "addr", true, outError);
    if(strcmp(name, "info") == 0)
        return normalize_address_field(effective, "addr", true, outError) &&
            normalize_bool_field(effective, "include_xrefs", false, outError);
    if(strcmp(name, "module_summary") == 0)
        return normalize_quantity_field(effective, "count", "25", 1, 100, outError);
    if(strcmp(name, "analyze_function") == 0)
        return normalize_address_field(effective, "addr", false, outError) &&
            normalize_quantity_field(effective, "count", "80", 1, 200, outError) &&
            normalize_bool_field(effective, "include_disasm", true, outError);
    if(strcmp(name, "current_call_args") == 0)
        return normalize_quantity_field(effective, "stack_args", "4", 0, 16, outError);
    if(strcmp(name, "undo") == 0)
        return normalize_address_field(effective, "addr", false, outError);
    return true;
}

bool agent_validate_arguments(const agent_tool_entry* tool, json_t* arguments,
    json_t** outEffective, json_t** outError)
{
    if(outEffective)
        *outEffective = NULL;
    if(outError)
        *outError = NULL;
    if(!tool || !outEffective || !outError)
        return false;
    if(arguments && !json_is_object(arguments))
    {
        *outError = agent_core_error("INVALID_PARAM", "tool arguments must be a JSON object");
        return false;
    }
    json_t* effective = arguments ? json_deep_copy(arguments) : json_object();
    if(!effective)
    {
        *outError = agent_core_error("RESOURCE_LIMIT", "unable to copy tool arguments");
        return false;
    }

    if(!validate_declared_schema(tool, effective, outError))
    {
        json_decref(effective);
        return false;
    }

    if(!normalize_common_fields(tool->name, effective, outError))
    {
        json_decref(effective);
        return false;
    }

    if(strcmp(tool->name, "set") == 0)
    {
        if(!require_string(effective, "name", false, outError) || !require_string(effective, "value", false, outError))
        {
            json_decref(effective);
            return false;
        }
    }
    else if(strcmp(tool->name, "patch") == 0)
    {
        if(!normalize_address_field(effective, "addr", true, outError))
        {
            json_decref(effective);
            return false;
        }
        int choices = (json_object_get(effective, "instruction") ? 1 : 0) +
            (json_object_get(effective, "bytes") ? 1 : 0) + (json_object_get(effective, "nop_count") ? 1 : 0);
        if(choices != 1)
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "patch requires exactly one of instruction, bytes, or nop_count");
            return false;
        }
        if(json_object_get(effective, "instruction") && !require_string(effective, "instruction", false, outError))
        {
            json_decref(effective);
            return false;
        }
        if(json_object_get(effective, "bytes") && !require_string(effective, "bytes", false, outError))
        {
            json_decref(effective);
            return false;
        }
        if(json_object_get(effective, "nop_count") &&
            !normalize_quantity_field(effective, "nop_count", NULL, 1, 64, outError))
        {
            json_decref(effective);
            return false;
        }
    }
    else if(strcmp(tool->name, "breakpoint") == 0)
    {
        if(!require_string(effective, "action", false, outError))
        {
            json_decref(effective);
            return false;
        }
        const char* action = json_string_value(json_object_get(effective, "action"));
        static const char* actions[] = {"set", "delete", "toggle", "list", "condition", "clear_all"};
        if(!string_in(action, actions, 6))
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_ACTION", "unknown breakpoint action");
            return false;
        }
        bool requiresAddress = strcmp(action, "list") != 0 && strcmp(action, "clear_all") != 0;
        if(!normalize_address_field(effective, "addr", requiresAddress, outError))
        {
            json_decref(effective);
            return false;
        }
        if(!json_object_get(effective, "type")) json_object_set_new(effective, "type", json_string("normal"));
        if(!json_object_get(effective, "op")) json_object_set_new(effective, "op", json_string("and"));
        if(!json_object_get(effective, "hw_type")) json_object_set_new(effective, "hw_type", json_string("execute"));
        if(!json_object_get(effective, "hw_size")) json_object_set_new(effective, "hw_size", json_string("dword"));
        json_t* condition = json_object_get(effective, "condition");
        json_t* conditions = json_object_get(effective, "conditions");
        if(strcmp(action, "condition") == 0 && ((condition ? 1 : 0) + (conditions ? 1 : 0) != 1))
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "condition action requires exactly one of condition or conditions");
            return false;
        }
        if(strcmp(action, "set") == 0 && condition && conditions)
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "set accepts condition or conditions, not both");
            return false;
        }
        if((strcmp(action, "delete") == 0 || strcmp(action, "toggle") == 0 ||
            strcmp(action, "list") == 0 || strcmp(action, "clear_all") == 0) && (condition || conditions))
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "selected breakpoint action does not accept conditions");
            return false;
        }
        if(condition && (!json_is_string(condition) || json_string_length(condition) < 1 || json_string_length(condition) > 255))
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "condition must be a non-empty string of at most 255 bytes");
            return false;
        }
        if(conditions && (!json_is_array(conditions) || json_array_size(conditions) < 1 || json_array_size(conditions) > 32))
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "conditions must be a non-empty array with at most 32 entries");
            return false;
        }
        if(conditions)
        {
            size_t combinedLength = 0;
            size_t index = 0;
            json_t* item = NULL;
            json_array_foreach(conditions, index, item)
            {
                size_t itemLength = json_string_length(item);
                size_t addition = itemLength + 2 + (index ? 2 : 0);
                if(addition >= MAX_CONDITIONAL_EXPR_SIZE ||
                    combinedLength >= MAX_CONDITIONAL_EXPR_SIZE - addition)
                {
                    json_decref(effective);
                    *outError = agent_core_error("INVALID_PARAM", "combined breakpoint condition is too long");
                    return false;
                }
                combinedLength += addition;
            }
        }
    }
    else if(strcmp(tool->name, "search") == 0)
    {
        if(!require_string(effective, "find", false, outError) || !require_string(effective, "pattern", false, outError) ||
            !normalize_quantity_field(effective, "count", "20", 1, 100, outError))
        {
            json_decref(effective);
            return false;
        }
        const char* find = json_string_value(json_object_get(effective, "find"));
        if(strcmp(find, "bytes") != 0 && strcmp(find, "string") != 0)
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "find must be bytes or string");
            return false;
        }
        if(strcmp(find, "string") == 0 && json_string_length(json_object_get(effective, "pattern")) > 256)
        {
            json_decref(effective);
            *outError = agent_core_error("RESOURCE_LIMIT", "string search pattern must be at most 256 bytes");
            return false;
        }
    }
    else if(strcmp(tool->name, "symbols") == 0)
    {
        if(!require_string(effective, "query", false, outError))
        {
            json_decref(effective);
            return false;
        }
    }
    else if(strcmp(tool->name, "strings") == 0)
    {
        bool hasModule = json_object_get(effective, "module") != NULL;
        bool hasAddress = json_object_get(effective, "addr") != NULL;
        bool hasSize = json_object_get(effective, "size") != NULL;
        if((hasModule && (hasAddress || hasSize)) || (!hasModule && !(hasAddress && hasSize)))
        {
            json_decref(effective);
            *outError = agent_core_error("INVALID_PARAM", "strings requires exactly one module or one addr+size range");
            return false;
        }
        if(hasModule && !require_string(effective, "module", false, outError))
        {
            json_decref(effective);
            return false;
        }
        if(hasAddress && !normalize_address_field(effective, "addr", true, outError))
        {
            json_decref(effective);
            return false;
        }
        if(!normalize_quantity_field(effective, "size", NULL, hasModule ? 0 : 1,
            hasModule ? ULLONG_MAX : 0x40000000ULL, outError) ||
            !normalize_quantity_field(effective, "min_length", "4", 1, 256, outError) ||
            !normalize_quantity_field(effective, "count", "100", 1, 500, outError))
        {
            json_decref(effective);
            return false;
        }
        if(hasModule)
            json_object_del(effective, "size");
    }
    else if(strcmp(tool->name, "evaluate") == 0)
    {
        if(!require_string(effective, "expression", false, outError))
        {
            json_decref(effective);
            return false;
        }
    }

    *outEffective = effective;
    return true;
}

bool agent_require_paused(json_t** outError)
{
    json_t* stateResult = invoke_bridge_command(CMD_GET_DEBUG_STATE);
    if(!bridge_result_ok(stateResult))
    {
        *outError = agent_error_from_bridge(stateResult, "get_debug_state");
        json_decref(stateResult);
        return false;
    }
    json_t* data = bridge_result_data(stateResult);
    const char* state = json_string_value(json_object_get(data, "state"));
    if(!state || strcmp(state, "paused") != 0)
    {
        const char* code = state && strcmp(state, "running") == 0 ? "DEBUGGER_RUNNING" : "DEBUGGER_STOPPED";
        const char* message = state && strcmp(state, "running") == 0 ?
            "debugger is running; call pause first" : "no paused debug target is available";
        *outError = agent_core_error(code, message);
        json_decref(stateResult);
        return false;
    }
    json_decref(stateResult);
    return true;
}

static json_t* capture_context()
{
    json_t* context = NULL;
    if(!build_debug_context(&context) || !context)
        return json_object();
    return context;
}

static void utc_timestamp(char* out, size_t outSize)
{
    SYSTEMTIME now = {0};
    GetSystemTime(&now);
    snprintf(out, outSize, "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ",
        now.wYear, now.wMonth, now.wDay, now.wHour, now.wMinute, now.wSecond, now.wMilliseconds);
}

static void copy_context_field(json_t* destination, json_t* source, const char* name)
{
    json_t* value = source ? json_object_get(source, name) : NULL;
    if(value)
        json_object_set_new(destination, name, json_clone(value));
}

static json_t* public_context(json_t* before, json_t* after)
{
    json_t* context = json_object();
    json_t* preferred = json_object_size(before) ? before : after;
    const char* identityFields[] = {
        "plugin_id", "target_pid", "target_image", "target_generation", "thread_id", "event_seq", "last_event", "current"
    };
    for(size_t i = 0; i < sizeof(identityFields) / sizeof(identityFields[0]); i++)
        copy_context_field(context, preferred, identityFields[i]);

    json_t* beforeState = json_object_get(before, "state");
    json_t* afterState = json_object_get(after, "state");
    json_object_set_new(context, "state_before", beforeState ? json_clone(beforeState) : json_null());
    json_object_set_new(context, "state_after", afterState ? json_clone(afterState) : json_null());
    char observedAt[64] = {0};
    utc_timestamp(observedAt, sizeof(observedAt));
    json_object_set_new(context, "observed_at", json_string(observedAt));
    return context;
}

static bool same_target(json_t* before, json_t* after)
{
    const char* fields[] = {"plugin_id", "target_pid", "target_image", "target_generation"};
    for(size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
    {
        json_t* left = json_object_get(before, fields[i]);
        json_t* right = json_object_get(after, fields[i]);
        if(!json_equal(left ? left : json_null(), right ? right : json_null()))
            return false;
    }
    return true;
}

static json_t* finalize_result(const char* name, json_t* requested, json_t* effective,
    json_t* before, json_t* after, json_t* core)
{
    if(!core)
        core = agent_core_error("INTERNAL_ERROR", "tool returned no result");
    json_object_set_new(core, "schema_version", json_string("1"));
    json_object_set_new(core, "context", public_context(before, after));
    json_t* request = json_object();
    json_object_set_new(request, "tool", json_string(name ? name : ""));
    json_object_set_new(request, "requested", requested ? json_clone(requested) : json_object());
    json_object_set_new(request, "effective", effective ? json_clone(effective) : json_object());
    json_object_set_new(core, "request", request);

    if(json_object_size(before) && json_object_size(after) && !same_target(before, after))
    {
        json_object_set_new(core, "ok", json_false());
        json_object_set_new(core, "data", json_null());
        json_t* error = json_object();
        json_object_set_new(error, "code", json_string("CONTEXT_CHANGED"));
        json_object_set_new(error, "message", json_string("debug target changed while the tool was running; retry the request"));
        const char* suggestion = error_suggestion_for_code("CONTEXT_CHANGED");
        if(suggestion)
            json_object_set_new(error, "suggestion", json_string(suggestion));
        json_object_set_new(core, "error", error);
    }
    return core;
}

json_t* native_mcp_execute_tool(const char* name, json_t* arguments)
{
    const agent_tool_entry* tool = find_agent_tool(name);
    json_t* requested = arguments && json_is_object(arguments) ? json_deep_copy(arguments) : json_object();
    json_t* effective = NULL;
    json_t* core = NULL;
    if(!tool)
    {
        json_t* before = capture_context();
        json_t* after = json_clone(before);
        core = agent_core_error("UNKNOWN_TOOL", "unknown MCP tool");
        json_t* result = finalize_result(name, requested, requested, before, after, core);
        json_decref(before);
        json_decref(after);
        json_decref(requested);
        return result;
    }
    if(!agent_validate_arguments(tool, arguments, &effective, &core))
    {
        json_t* before = capture_context();
        json_t* after = json_clone(before);
        json_t* result = finalize_result(name, requested, requested, before, after, core);
        json_decref(before);
        json_decref(after);
        json_decref(requested);
        return result;
    }

    AcquireSRWLockExclusive(&g_agentExecutionLock);
    json_t* before = capture_context();
    core = tool->handler(effective, effective);
    json_t* after = capture_context();
    ReleaseSRWLockExclusive(&g_agentExecutionLock);

    json_t* result = finalize_result(name, requested, effective, before, after, core);
    json_decref(before);
    json_decref(after);
    json_decref(requested);
    json_decref(effective);
    return result;
}

void native_mcp_reset_runtime()
{
    agent_reset_undo_history();
}
