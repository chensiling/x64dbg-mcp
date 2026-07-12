#include "owned_listener.h"

static PVOID socket_value(SOCKET socket)
{
    return (PVOID)(UINT_PTR)socket;
}

void owned_listener_initialize(owned_listener* owner)
{
    if(owner)
        InterlockedExchangePointer(&owner->value, socket_value(INVALID_SOCKET));
}

bool owned_listener_publish(owned_listener* owner, SOCKET listener)
{
    if(!owner || listener == INVALID_SOCKET)
        return false;
    return InterlockedCompareExchangePointer(&owner->value, socket_value(listener),
        socket_value(INVALID_SOCKET)) == socket_value(INVALID_SOCKET);
}

SOCKET owned_listener_load(const owned_listener* owner)
{
    if(!owner)
        return INVALID_SOCKET;
    return (SOCKET)(UINT_PTR)InterlockedCompareExchangePointer(
        (PVOID volatile*)&owner->value, NULL, NULL);
}

SOCKET owned_listener_take(owned_listener* owner)
{
    if(!owner)
        return INVALID_SOCKET;
    return (SOCKET)(UINT_PTR)InterlockedExchangePointer(&owner->value, socket_value(INVALID_SOCKET));
}

bool owned_listener_close(owned_listener* owner)
{
    SOCKET listener = owned_listener_take(owner);
    return listener == INVALID_SOCKET || closesocket(listener) == 0;
}

bool owned_listener_close_if(owned_listener* owner, SOCKET expected)
{
    if(!owner || expected == INVALID_SOCKET)
        return false;
    PVOID previous = InterlockedCompareExchangePointer(&owner->value, socket_value(INVALID_SOCKET),
        socket_value(expected));
    if(previous != socket_value(expected))
        return false;
    closesocket(expected);
    return true;
}
