#ifndef MCP_BRIDGE_OWNED_LISTENER_H
#define MCP_BRIDGE_OWNED_LISTENER_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <Windows.h>

struct owned_listener
{
    PVOID volatile value;
};

enum owned_listener_state
{
    OWNED_LISTENER_EMPTY,
    OWNED_LISTENER_HANDLE,
    OWNED_LISTENER_SEALED,
};

void owned_listener_initialize(owned_listener* owner);
bool owned_listener_publish(owned_listener* owner, SOCKET listener);
SOCKET owned_listener_load(const owned_listener* owner);
SOCKET owned_listener_take(owned_listener* owner);
bool owned_listener_close(owned_listener* owner);
bool owned_listener_close_if(owned_listener* owner, SOCKET expected);
SOCKET owned_listener_seal_take(owned_listener* owner);
bool owned_listener_seal_close(owned_listener* owner);
bool owned_listener_reset(owned_listener* owner);
owned_listener_state owned_listener_get_state(const owned_listener* owner);

#endif
