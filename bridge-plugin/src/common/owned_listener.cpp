#include "owned_listener.h"

static PVOID socket_value(SOCKET socket)
{
    return (PVOID)(UINT_PTR)socket;
}

static SOCKET sealed_socket()
{
    return INVALID_SOCKET - 1;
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
    PVOID previous = InterlockedCompareExchangePointer(&owner->value, socket_value(listener),
        socket_value(INVALID_SOCKET));
    if(previous == socket_value(INVALID_SOCKET))
        return true;
    closesocket(listener);
    return false;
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
    for(;;)
    {
        SOCKET current = owned_listener_load(owner);
        if(current == INVALID_SOCKET || current == sealed_socket())
            return INVALID_SOCKET;
        if(InterlockedCompareExchangePointer(&owner->value, socket_value(INVALID_SOCKET),
            socket_value(current)) == socket_value(current))
        {
            return current;
        }
    }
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

SOCKET owned_listener_seal_take(owned_listener* owner)
{
    if(!owner)
        return INVALID_SOCKET;
    for(;;)
    {
        SOCKET current = owned_listener_load(owner);
        if(current == sealed_socket())
            return INVALID_SOCKET;
        if(InterlockedCompareExchangePointer(&owner->value, socket_value(sealed_socket()),
            socket_value(current)) == socket_value(current))
        {
            return current == INVALID_SOCKET ? INVALID_SOCKET : current;
        }
    }
}

bool owned_listener_seal_close(owned_listener* owner)
{
    SOCKET listener = owned_listener_seal_take(owner);
    return listener == INVALID_SOCKET || closesocket(listener) == 0;
}

bool owned_listener_reset(owned_listener* owner)
{
    if(!owner)
        return false;
    SOCKET current = owned_listener_load(owner);
    if(current == INVALID_SOCKET)
        return true;
    return current == sealed_socket() &&
        InterlockedCompareExchangePointer(&owner->value, socket_value(INVALID_SOCKET),
            socket_value(sealed_socket())) == socket_value(sealed_socket());
}

owned_listener_state owned_listener_get_state(const owned_listener* owner)
{
    SOCKET current = owned_listener_load(owner);
    if(current == INVALID_SOCKET)
        return OWNED_LISTENER_EMPTY;
    if(current == sealed_socket())
        return OWNED_LISTENER_SEALED;
    return OWNED_LISTENER_HANDLE;
}
