#include "bridge_plugin.h"

static const char* ADDRESS_PATTERN = "^0[xX][0-9A-Fa-f]+$";
static const char* QUANTITY_PATTERN = "^(?:[0-9]+|0[xX][0-9A-Fa-f]+)$";
static const char* POSITIVE_QUANTITY_PATTERN = "^(?:0*[1-9][0-9]*|0[xX]0*[1-9A-Fa-f][0-9A-Fa-f]*)$";
static const char* HEX_BYTES_PATTERN =
    "^[ \\t\\r\\n,_-]*(?:0[ \\t\\r\\n,_-]*[xX])?(?:(?:[ \\t\\r\\n,_-]*[0-9A-Fa-f]){2})+[ \\t\\r\\n,_-]*$";
static const char* SEARCH_BYTES_PATTERN =
    "^[ \\t\\r\\n,_-]*(?:0[ \\t\\r\\n,_-]*[xX])?(?:(?:[ \\t\\r\\n,_-]*[0-9A-Fa-f]){2}){1,256}[ \\t\\r\\n,_-]*$";
static const char* NOP_COUNT_PATTERN =
    "^(?:0*[1-9]|0*[1-5][0-9]|0*6[0-4]|0[xX]0*(?:[1-9A-Fa-f]|[1-3][0-9A-Fa-f]|40))$";

static json_t* make_object_schema()
{
    json_t* schema = json_object();
    json_object_set_new(schema, "type", json_string("object"));
    json_object_set_new(schema, "properties", json_object());
    json_object_set_new(schema, "additionalProperties", json_false());
    return schema;
}

static json_t* schema_properties(json_t* schema)
{
    return json_object_get(schema, "properties");
}

static json_t* string_property(const char* description = NULL, const char* defaultValue = NULL,
    const char* pattern = NULL)
{
    json_t* property = json_object();
    json_object_set_new(property, "type", json_string("string"));
    if(defaultValue)
        json_object_set_new(property, "default", json_string(defaultValue));
    if(description)
        json_object_set_new(property, "description", json_string(description));
    if(pattern)
        json_object_set_new(property, "pattern", json_string(pattern));
    return property;
}

static json_t* bool_property(bool defaultValue, const char* description = NULL)
{
    json_t* property = json_object();
    json_object_set_new(property, "type", json_string("boolean"));
    json_object_set_new(property, "default", json_boolean(defaultValue));
    if(description)
        json_object_set_new(property, "description", json_string(description));
    return property;
}

static json_t* enum_property(const char* const* values, size_t count, const char* defaultValue = NULL,
    const char* description = NULL)
{
    json_t* property = string_property(description, defaultValue);
    json_t* choices = json_array();
    for(size_t i = 0; i < count; i++)
        json_array_append_new(choices, json_string(values[i]));
    json_object_set_new(property, "enum", choices);
    return property;
}

static json_t* address_array_property(const char* description)
{
    json_t* property = json_object();
    json_object_set_new(property, "type", json_string("array"));
    json_t* item = string_property(NULL, NULL, ADDRESS_PATTERN);
    json_object_set_new(property, "items", item);
    json_object_set_new(property, "description", json_string(description));
    return property;
}

static void require_properties(json_t* schema, const char* const* names, size_t count)
{
    json_t* required = json_array();
    for(size_t i = 0; i < count; i++)
        json_array_append_new(required, json_string(names[i]));
    json_object_set_new(schema, "required", required);
}

static void set_length(json_t* property, json_int_t minimum, json_int_t maximum = -1)
{
    if(minimum >= 0)
        json_object_set_new(property, "minLength", json_integer(minimum));
    if(maximum >= 0)
        json_object_set_new(property, "maxLength", json_integer(maximum));
}

static json_t* schema_empty()
{
    return make_object_schema();
}

static json_t* schema_pause()
{
    json_t* schema = make_object_schema();
    json_object_set_new(schema_properties(schema), "timeout_ms",
        string_property("Max wait time in milliseconds (0-60000).", "5000", QUANTITY_PATTERN));
    return schema;
}

static json_t* schema_state()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "disasm_count",
        string_property("Instructions to disassemble at IP (1-64).", "12", QUANTITY_PATTERN));
    json_object_set_new(properties, "stack_frames",
        string_property("Call stack frames to include (1-32).", "5", QUANTITY_PATTERN));
    json_object_set_new(properties, "include_threads", bool_property(true));
    json_object_set_new(properties, "include_breakpoints", bool_property(true));
    return schema;
}

static json_t* schema_movement()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "include_disasm", bool_property(true, "Include disassembly at the new IP."));
    json_object_set_new(properties, "watch_addrs",
        address_array_property("Memory addresses to snapshot and diff after movement (8 bytes each)."));
    return schema;
}

static json_t* schema_go_to()
{
    json_t* schema = schema_movement();
    json_object_set_new(schema_properties(schema), "addr",
        string_property("Hex address string. Required.", NULL, ADDRESS_PATTERN));
    const char* required[] = {"addr"};
    require_properties(schema, required, 1);
    return schema;
}

static json_t* schema_run()
{
    json_t* schema = make_object_schema();
    json_object_set_new(schema_properties(schema), "timeout_ms",
        string_property("Max MCP wait time in milliseconds (0-600000).", "30000", QUANTITY_PATTERN));
    return schema;
}

static json_t* schema_examine()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "addr", string_property("Hex address string. Required.", NULL, ADDRESS_PATTERN));
    json_object_set_new(properties, "size",
        string_property("Bytes to read for the data fallback (1-4096).", "256", QUANTITY_PATTERN));
    const char* required[] = {"addr"};
    require_properties(schema, required, 1);
    return schema;
}

static json_t* schema_stack()
{
    json_t* schema = make_object_schema();
    json_object_set_new(schema_properties(schema), "count",
        string_property("Max frames to return (1-128).", "16", QUANTITY_PATTERN));
    return schema;
}

static json_t* schema_address_only()
{
    json_t* schema = make_object_schema();
    json_object_set_new(schema_properties(schema), "addr",
        string_property("Hex address string. Required.", NULL, ADDRESS_PATTERN));
    const char* required[] = {"addr"};
    require_properties(schema, required, 1);
    return schema;
}

static json_t* schema_info()
{
    json_t* schema = schema_address_only();
    json_object_set_new(schema_properties(schema), "include_xrefs",
        bool_property(false, "Include raw xref records."));
    return schema;
}

static json_t* schema_module_summary()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "module", string_property("Module name or base address; defaults to current IP module."));
    json_object_set_new(properties, "count",
        string_property("Max sample items per source (1-100).", "25", QUANTITY_PATTERN));
    return schema;
}

static json_t* schema_analyze_function()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "addr", string_property("Function address; defaults to current RIP/EIP.", NULL, ADDRESS_PATTERN));
    json_object_set_new(properties, "count",
        string_property("Max instructions to inspect (1-200).", "80", QUANTITY_PATTERN));
    json_object_set_new(properties, "include_disasm", bool_property(true));
    return schema;
}

static json_t* schema_current_call_args()
{
    json_t* schema = make_object_schema();
    json_object_set_new(schema_properties(schema), "stack_args",
        string_property("Additional stack arguments after shadow space (0-16).", "4", QUANTITY_PATTERN));
    return schema;
}

static json_t* schema_set()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_t* name = string_property("Register name, including rip/eip.");
    json_t* value = string_property("Valid x64dbg expression for the new value.");
    set_length(name, 1);
    set_length(value, 1);
    json_object_set_new(properties, "name", name);
    json_object_set_new(properties, "value", value);
    const char* required[] = {"name", "value"};
    require_properties(schema, required, 2);
    return schema;
}

static json_t* schema_patch()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "addr", string_property("Hex address string. Required.", NULL, ADDRESS_PATTERN));
    json_t* instruction = string_property("Assembly instruction to assemble and write.");
    set_length(instruction, 1);
    json_object_set_new(properties, "instruction", instruction);
    json_t* bytes = string_property("Raw hexadecimal bytes to write.", NULL, HEX_BYTES_PATTERN);
    set_length(bytes, 1);
    json_object_set_new(properties, "bytes", bytes);
    json_object_set_new(properties, "nop_count",
        string_property("Write 1-64 NOP bytes.", NULL, NOP_COUNT_PATTERN));
    const char* required[] = {"addr"};
    require_properties(schema, required, 1);
    json_t* oneOf = json_array();
    const char* alternatives[] = {"instruction", "bytes", "nop_count"};
    for(size_t i = 0; i < 3; i++)
    {
        json_t* choice = json_object();
        const char* field[] = {alternatives[i]};
        require_properties(choice, field, 1);
        json_array_append_new(oneOf, choice);
    }
    json_object_set_new(schema, "oneOf", oneOf);
    return schema;
}

static json_t* schema_undo()
{
    json_t* schema = make_object_schema();
    json_object_set_new(schema_properties(schema), "addr",
        string_property("Optional address whose latest patch should be undone.", NULL, ADDRESS_PATTERN));
    return schema;
}

static json_t* required_clause(const char* name)
{
    json_t* clause = json_object();
    const char* names[] = {name};
    require_properties(clause, names, 1);
    return clause;
}

static json_t* schema_breakpoint()
{
    static const char* actions[] = {"set", "delete", "toggle", "list", "condition", "clear_all"};
    static const char* types[] = {"normal", "hardware", "memory"};
    static const char* ops[] = {"and", "or"};
    static const char* hardwareTypes[] = {"access", "write", "execute"};
    static const char* hardwareSizes[] = {"byte", "word", "dword", "qword"};

    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "action", enum_property(actions, 6, NULL, "Breakpoint action."));
    json_object_set_new(properties, "addr", string_property("Address for the selected action.", NULL, ADDRESS_PATTERN));
    json_object_set_new(properties, "type", enum_property(types, 3, "normal"));
    json_t* condition = string_property("x64dbg conditional expression.");
    set_length(condition, 1, 255);
    json_object_set_new(properties, "condition", condition);
    json_t* conditions = json_object();
    json_object_set_new(conditions, "type", json_string("array"));
    json_t* conditionItem = string_property();
    set_length(conditionItem, 1, 255);
    json_object_set_new(conditions, "items", conditionItem);
    json_object_set_new(conditions, "minItems", json_integer(1));
    json_object_set_new(conditions, "maxItems", json_integer(32));
    json_object_set_new(properties, "conditions", conditions);
    json_object_set_new(properties, "op", enum_property(ops, 2, "and"));
    json_object_set_new(properties, "hw_type", enum_property(hardwareTypes, 3, "execute"));
    json_object_set_new(properties, "hw_size", enum_property(hardwareSizes, 4, "dword"));
    const char* required[] = {"action"};
    require_properties(schema, required, 1);

    // JSON Schema conditionals mirror runtime validation and make generated clients reject bad calls early.
    json_t* allOf = json_array();
    json_error_t error = {0};
    const char* clauses[] = {
        "{\"if\":{\"properties\":{\"action\":{\"enum\":[\"set\",\"delete\",\"toggle\",\"condition\"]}},\"required\":[\"action\"]},\"then\":{\"required\":[\"addr\"]}}",
        "{\"if\":{\"properties\":{\"action\":{\"const\":\"condition\"}},\"required\":[\"action\"]},\"then\":{\"oneOf\":[{\"required\":[\"condition\"],\"not\":{\"required\":[\"conditions\"]}},{\"required\":[\"conditions\"],\"not\":{\"required\":[\"condition\"]}}]}}",
        "{\"if\":{\"properties\":{\"action\":{\"const\":\"set\"}},\"required\":[\"action\"]},\"then\":{\"not\":{\"required\":[\"condition\",\"conditions\"]}}}",
        "{\"if\":{\"properties\":{\"action\":{\"enum\":[\"delete\",\"toggle\",\"list\",\"clear_all\"]}},\"required\":[\"action\"]},\"then\":{\"not\":{\"anyOf\":[{\"required\":[\"condition\"]},{\"required\":[\"conditions\"]}]}}}"
    };
    for(size_t i = 0; i < sizeof(clauses) / sizeof(clauses[0]); i++)
    {
        json_t* clause = json_loads(clauses[i], JSON_REJECT_DUPLICATES, &error);
        if(clause)
            json_array_append_new(allOf, clause);
    }
    json_object_set_new(schema, "allOf", allOf);
    return schema;
}

static json_t* schema_search()
{
    static const char* modes[] = {"bytes", "string"};
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_object_set_new(properties, "find", enum_property(modes, 2));
    json_t* pattern = string_property("Byte or text pattern.");
    json_object_set_new(pattern, "maxLength", json_integer(2048));
    json_object_set_new(properties, "pattern", pattern);
    json_object_set_new(properties, "count",
        string_property("Maximum matches per page (1-100).", "20", QUANTITY_PATTERN));
    json_t* cursor = string_property("Continuation cursor from a previous identical search.");
    json_object_set_new(cursor, "maxLength", json_integer(16384));
    json_object_set_new(properties, "cursor", cursor);
    const char* required[] = {"find", "pattern"};
    require_properties(schema, required, 2);

    json_error_t error = {0};
    json_t* allOf = json_array();
    const char* clauses[] = {
        "{\"if\":{\"properties\":{\"find\":{\"const\":\"string\"}},\"required\":[\"find\"]},\"then\":{\"properties\":{\"pattern\":{\"minLength\":1,\"maxLength\":256,\"pattern\":\"[^\\\\W_]\"}}}}",
        "{\"if\":{\"properties\":{\"find\":{\"const\":\"bytes\"}},\"required\":[\"find\"]},\"then\":{\"properties\":{\"pattern\":{\"pattern\":\"^[ \\\\t\\\\r\\\\n,_-]*(?:0[ \\\\t\\\\r\\\\n,_-]*[xX])?(?:(?:[ \\\\t\\\\r\\\\n,_-]*[0-9A-Fa-f]){2}){1,256}[ \\\\t\\\\r\\\\n,_-]*$\"}}}}"
    };
    for(size_t i = 0; i < 2; i++)
    {
        json_t* clause = json_loads(clauses[i], JSON_REJECT_DUPLICATES, &error);
        if(clause)
            json_array_append_new(allOf, clause);
    }
    json_object_set_new(schema, "allOf", allOf);
    return schema;
}

static json_t* schema_symbols()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_t* query = string_property("Case-insensitive symbol-name substring.");
    set_length(query, 1);
    json_object_set_new(properties, "query", query);
    json_object_set_new(properties, "module", string_property("Optional module-name filter."));
    const char* required[] = {"query"};
    require_properties(schema, required, 1);
    return schema;
}

static json_t* schema_strings()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);
    json_t* module = string_property("Module name or base address.");
    set_length(module, 1);
    json_object_set_new(properties, "module", module);
    json_object_set_new(properties, "addr", string_property("Explicit range start.", NULL, ADDRESS_PATTERN));
    json_object_set_new(properties, "size", string_property("Positive explicit range size.", NULL, POSITIVE_QUANTITY_PATTERN));
    json_object_set_new(properties, "min_length",
        string_property("Minimum string length (1-256).", "4", QUANTITY_PATTERN));
    json_object_set_new(properties, "count",
        string_property("Maximum strings per page (1-500).", "100", QUANTITY_PATTERN));
    json_t* cursor = string_property("Continuation cursor from a previous identical scan.");
    json_object_set_new(cursor, "maxLength", json_integer(16384));
    json_object_set_new(properties, "cursor", cursor);

    json_error_t error = {0};
    json_t* oneOf = json_loads(
        "[{\"required\":[\"module\"],\"not\":{\"anyOf\":[{\"required\":[\"addr\"]},{\"required\":[\"size\"]}]}},{\"required\":[\"addr\",\"size\"],\"not\":{\"required\":[\"module\"]}}]",
        JSON_REJECT_DUPLICATES, &error);
    if(oneOf)
        json_object_set_new(schema, "oneOf", oneOf);
    return schema;
}

static json_t* schema_evaluate()
{
    json_t* schema = make_object_schema();
    json_t* expression = string_property("x64dbg expression to evaluate.");
    set_length(expression, 1);
    json_object_set_new(schema_properties(schema), "expression", expression);
    const char* required[] = {"expression"};
    require_properties(schema, required, 1);
    return schema;
}

json_t* build_agent_output_schema()
{
    json_t* schema = make_object_schema();
    json_t* properties = schema_properties(schema);

    json_t* version = string_property();
    json_object_set_new(version, "const", json_string("1"));
    json_object_set_new(properties, "schema_version", version);
    json_t* ok = json_object();
    json_object_set_new(ok, "type", json_string("boolean"));
    json_object_set_new(properties, "ok", ok);
    json_t* context = json_object();
    json_object_set_new(context, "type", json_string("object"));
    json_object_set_new(properties, "context", context);

    json_t* request = make_object_schema();
    json_t* requestProperties = schema_properties(request);
    json_object_set_new(requestProperties, "tool", string_property());
    json_t* requested = json_object();
    json_object_set_new(requested, "type", json_string("object"));
    json_object_set_new(requestProperties, "requested", requested);
    json_t* effective = json_object();
    json_object_set_new(effective, "type", json_string("object"));
    json_object_set_new(requestProperties, "effective", effective);
    const char* requestRequired[] = {"tool", "requested", "effective"};
    require_properties(request, requestRequired, 3);
    json_object_set_new(properties, "request", request);

    const char* nullableObjectFields[] = {"data", "verification"};
    for(size_t i = 0; i < 2; i++)
    {
        json_t* field = json_object();
        json_t* types = json_array();
        json_array_append_new(types, json_string("object"));
        json_array_append_new(types, json_string("null"));
        json_object_set_new(field, "type", types);
        json_object_set_new(properties, nullableObjectFields[i], field);
    }

    const char* arrays[] = {"observations", "derivations", "signals"};
    for(size_t i = 0; i < 3; i++)
    {
        json_t* array = json_object();
        json_object_set_new(array, "type", json_string("array"));
        json_t* item = json_object();
        json_object_set_new(item, "type", json_string("object"));
        json_object_set_new(array, "items", item);
        json_object_set_new(properties, arrays[i], array);
    }

    json_t* limitations = make_object_schema();
    json_t* limitationProperties = schema_properties(limitations);
    const char* stringArrays[] = {"warnings", "failed_sources"};
    for(size_t i = 0; i < 2; i++)
    {
        json_t* array = json_object();
        json_object_set_new(array, "type", json_string("array"));
        json_object_set_new(array, "items", string_property());
        json_object_set_new(limitationProperties, stringArrays[i], array);
    }
    const char* bools[] = {"partial", "truncated", "has_more"};
    for(size_t i = 0; i < 3; i++)
    {
        json_t* value = json_object();
        json_object_set_new(value, "type", json_string("boolean"));
        json_object_set_new(limitationProperties, bools[i], value);
    }
    json_t* cursor = json_object();
    json_t* cursorTypes = json_array();
    json_array_append_new(cursorTypes, json_string("string"));
    json_array_append_new(cursorTypes, json_string("null"));
    json_object_set_new(cursor, "type", cursorTypes);
    json_object_set_new(limitationProperties, "cursor", cursor);
    const char* limitationRequired[] = {"warnings", "failed_sources", "partial", "truncated", "has_more", "cursor"};
    require_properties(limitations, limitationRequired, 6);
    json_object_set_new(properties, "limitations", limitations);

    json_error_t error = {0};
    json_t* errorSchema = json_loads(
        "{\"anyOf\":[{\"type\":\"null\"},{\"type\":\"object\",\"additionalProperties\":false,\"required\":[\"code\",\"message\"],\"properties\":{\"code\":{\"type\":\"string\"},\"message\":{\"type\":\"string\"},\"suggestion\":{\"type\":\"string\"},\"details\":{}}}]}",
        JSON_REJECT_DUPLICATES, &error);
    json_object_set_new(properties, "error", errorSchema ? errorSchema : json_object());

    const char* required[] = {
        "schema_version", "ok", "context", "request", "data", "observations",
        "derivations", "signals", "limitations", "verification", "error"
    };
    require_properties(schema, required, sizeof(required) / sizeof(required[0]));
    return schema;
}

static const agent_tool_entry TOOLS[] = {
    {"status", "Get lightweight debugger and target status. Works in any debugger state.", true, false, true, false, schema_empty, agent_handle_status},
    {"pause", "Pause a running debuggee and wait for a compact paused snapshot.", false, true, true, false, schema_pause, agent_handle_pause},
    {"state", "Get registers, disassembly, stack, threads, breakpoints, and current metadata.", true, false, true, false, schema_state, agent_handle_state},
    {"step_into", "Step into one instruction and report deterministic state changes.", false, true, false, true, schema_movement, agent_handle_step_into},
    {"step_over", "Step over one instruction and report deterministic state changes.", false, true, false, true, schema_movement, agent_handle_step_over},
    {"step_out", "Execute until the current function returns and report the caller context.", false, true, false, true, schema_movement, agent_handle_step_out},
    {"go_to", "Run toward an address using a verified temporary breakpoint.", false, true, false, true, schema_go_to, agent_handle_go_to},
    {"run", "Continue execution until a stop or the MCP wait timeout.", false, true, false, true, schema_run, agent_handle_run},
    {"examine", "Classify and inspect code, a string, or raw data at an address.", true, false, true, false, schema_examine, agent_handle_examine},
    {"stack", "Return a compact call stack.", true, false, true, false, schema_stack, agent_handle_stack},
    {"xrefs", "Return recorded references. Empty results are partial with EMPTY_UNVERIFIED.", true, false, true, false, schema_address_only, agent_handle_xrefs},
    {"info", "Return module, metadata, function, page, and optional xrefs for an address.", true, false, true, false, schema_info, agent_handle_info},
    {"module_summary", "Collect reverse-engineering evidence and bounded samples for one module.", true, false, true, false, schema_module_summary, agent_handle_module_summary},
    {"analyze_function", "Collect structured instruction, call, string, and xref evidence around a function.", true, false, true, false, schema_analyze_function, agent_handle_analyze_function},
    {"current_call_args", "Interpret current arguments using the Windows x64 calling convention.", true, false, true, false, schema_current_call_args, agent_handle_current_call_args},
    {"set", "Set a register from a valid x64dbg expression and independently verify readback.", false, true, false, false, schema_set, agent_handle_set},
    {"patch", "Write assembly, bytes, or NOPs with verified readback and undo history.", false, true, false, false, schema_patch, agent_handle_patch},
    {"undo", "Restore the most recent target-bound patch.", false, true, false, false, schema_undo, agent_handle_undo},
    {"breakpoint", "Manage breakpoints; action='list' is read-only while mutations are verified.", false, true, false, false, schema_breakpoint, agent_handle_breakpoint},
    {"search", "Search readable process memory for bytes or normalized text.", true, false, true, false, schema_search, agent_handle_search},
    {"symbols", "Search symbols across loaded modules using case-insensitive substring matching.", true, false, true, false, schema_symbols, agent_handle_symbols},
    {"strings", "List bounded ASCII and UTF-16LE strings in a module or explicit range.", true, false, true, false, schema_strings, agent_handle_strings},
    {"evaluate", "Evaluate an x64dbg expression and return canonical hexadecimal and decimal values.", true, false, true, false, schema_evaluate, agent_handle_evaluate},
    {"labels", "List all user-defined labels.", true, false, true, false, schema_empty, agent_handle_labels},
    {"comments", "List all user-defined comments.", true, false, true, false, schema_empty, agent_handle_comments},
};

const agent_tool_entry* find_agent_tool(const char* name)
{
    if(!name)
        return NULL;
    for(size_t i = 0; i < sizeof(TOOLS) / sizeof(TOOLS[0]); i++)
    {
        if(strcmp(name, TOOLS[i].name) == 0)
            return &TOOLS[i];
    }
    return NULL;
}

size_t agent_tool_count()
{
    return sizeof(TOOLS) / sizeof(TOOLS[0]);
}

const agent_tool_entry* agent_tool_at(size_t index)
{
    return index < agent_tool_count() ? &TOOLS[index] : NULL;
}

json_t* native_mcp_tool_list()
{
    json_t* tools = json_array();
    for(size_t i = 0; i < agent_tool_count(); i++)
    {
        const agent_tool_entry* entry = agent_tool_at(i);
        json_t* tool = json_object();
        json_object_set_new(tool, "name", json_string(entry->name));
        json_object_set_new(tool, "description", json_string(entry->description));
        json_object_set_new(tool, "inputSchema", entry->buildInputSchema());
        json_object_set_new(tool, "outputSchema", build_agent_output_schema());
        json_t* annotations = json_object();
        json_object_set_new(annotations, "readOnlyHint", json_boolean(entry->readOnly));
        json_object_set_new(annotations, "destructiveHint", json_boolean(entry->destructive));
        json_object_set_new(annotations, "idempotentHint", json_boolean(entry->idempotent));
        json_object_set_new(annotations, "openWorldHint", json_boolean(entry->openWorld));
        json_object_set_new(tool, "annotations", annotations);
        json_array_append_new(tools, tool);
    }
    return tools;
}
