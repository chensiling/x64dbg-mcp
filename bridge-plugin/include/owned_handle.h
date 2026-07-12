#ifndef MCP_BRIDGE_OWNED_HANDLE_H
#define MCP_BRIDGE_OWNED_HANDLE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

struct owned_handle
{
    PVOID volatile value;
};

void owned_handle_initialize(owned_handle* owner);
bool owned_handle_publish(owned_handle* owner, HANDLE handle);
HANDLE owned_handle_load(const owned_handle* owner);
HANDLE owned_handle_take(owned_handle* owner);
bool owned_handle_close(owned_handle* owner);

#endif
