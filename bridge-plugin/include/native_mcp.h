#ifndef X64DBG_NATIVE_MCP_H
#define X64DBG_NATIVE_MCP_H

#include "jansson.h"

#define MCP_PROTOCOL_VERSION "2025-11-25"
#define MCP_SERVER_NAME "x64dbg-mcp"
#define MCP_SERVER_VERSION "0.2.0"

// The returned JSON values are owned by the caller.
json_t* native_mcp_process_message(json_t* request, bool* outNotification);
json_t* native_mcp_tool_list();
json_t* native_mcp_execute_tool(const char* name, json_t* arguments);

const char* native_mcp_server_instructions();
void native_mcp_reset_runtime();

#endif // X64DBG_NATIVE_MCP_H
