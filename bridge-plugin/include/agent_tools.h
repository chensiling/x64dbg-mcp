#ifndef X64DBG_AGENT_TOOLS_H
#define X64DBG_AGENT_TOOLS_H

#include "jansson.h"

typedef json_t* (*agent_tool_handler)(json_t* arguments, json_t* effective);

struct agent_tool_entry
{
    const char* name;
    const char* description;
    bool readOnly;
    bool destructive;
    bool idempotent;
    bool openWorld;
    json_t* (*buildInputSchema)();
    agent_tool_handler handler;
};

const agent_tool_entry* find_agent_tool(const char* name);
size_t agent_tool_count();
const agent_tool_entry* agent_tool_at(size_t index);
json_t* build_agent_output_schema();

json_t* invoke_bridge_command(const char* method, json_t* params = NULL);
bool bridge_result_ok(json_t* result);
json_t* bridge_result_data(json_t* result);
json_t* bridge_result_error(json_t* result);

json_t* agent_core_ok(const char* summary, json_t* data = NULL);
json_t* agent_core_error(const char* code, const char* message, json_t* details = NULL);
json_t* agent_error_from_bridge(json_t* bridgeResult, const char* operation);
void agent_core_set_verification(json_t* result, json_t* verification);
void agent_add_warning(json_t* result, const char* warning, const char* source = NULL);
void agent_set_pagination(json_t* result, bool truncated, bool hasMore, const char* cursor = NULL);

bool agent_parse_address(json_t* value, duint* out, char* canonical, size_t canonicalSize);
bool agent_address_to_uint64(const char* value, unsigned long long* out);
void agent_format_address(unsigned long long value, char* out, size_t outSize);
bool agent_parse_quantity(json_t* value, unsigned long long defaultValue,
    unsigned long long minimum, unsigned long long maximum, unsigned long long* out);
bool agent_get_bool(json_t* arguments, const char* name, bool defaultValue, bool* out);
bool agent_validate_arguments(const agent_tool_entry* tool, json_t* arguments,
    json_t** outEffective, json_t** outError);
bool agent_require_paused(json_t** outError);

json_t* agent_handle_status(json_t* arguments, json_t* effective);
json_t* agent_handle_pause(json_t* arguments, json_t* effective);
json_t* agent_handle_state(json_t* arguments, json_t* effective);
json_t* agent_handle_step_into(json_t* arguments, json_t* effective);
json_t* agent_handle_step_over(json_t* arguments, json_t* effective);
json_t* agent_handle_step_out(json_t* arguments, json_t* effective);
json_t* agent_handle_go_to(json_t* arguments, json_t* effective);
json_t* agent_handle_run(json_t* arguments, json_t* effective);
json_t* agent_handle_examine(json_t* arguments, json_t* effective);
json_t* agent_handle_stack(json_t* arguments, json_t* effective);
json_t* agent_handle_xrefs(json_t* arguments, json_t* effective);
json_t* agent_handle_info(json_t* arguments, json_t* effective);
json_t* agent_handle_module_summary(json_t* arguments, json_t* effective);
json_t* agent_handle_analyze_function(json_t* arguments, json_t* effective);
json_t* agent_handle_current_call_args(json_t* arguments, json_t* effective);
json_t* agent_handle_set(json_t* arguments, json_t* effective);
json_t* agent_handle_patch(json_t* arguments, json_t* effective);
json_t* agent_handle_undo(json_t* arguments, json_t* effective);
json_t* agent_handle_breakpoint(json_t* arguments, json_t* effective);
json_t* agent_handle_search(json_t* arguments, json_t* effective);
json_t* agent_handle_symbols(json_t* arguments, json_t* effective);
json_t* agent_handle_strings(json_t* arguments, json_t* effective);
json_t* agent_handle_evaluate(json_t* arguments, json_t* effective);
json_t* agent_handle_labels(json_t* arguments, json_t* effective);
json_t* agent_handle_comments(json_t* arguments, json_t* effective);

void agent_reset_undo_history();

#endif // X64DBG_AGENT_TOOLS_H
