#ifndef MCP_BRIDGE_MODULE_LIFETIME_H
#define MCP_BRIDGE_MODULE_LIFETIME_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

bool retain_module_for_address(const void* address, HMODULE* outModule);
__declspec(noreturn) void release_module_and_exit_thread(HMODULE module, DWORD exitCode);

#endif
