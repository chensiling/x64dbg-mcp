#include "owned_handle.h"

void owned_handle_initialize(owned_handle* owner)
{
    if(owner)
        InterlockedExchangePointer(&owner->value, NULL);
}

bool owned_handle_publish(owned_handle* owner, HANDLE handle)
{
    if(!owner || !handle)
        return false;
    return InterlockedCompareExchangePointer(&owner->value, handle, NULL) == NULL;
}

HANDLE owned_handle_load(const owned_handle* owner)
{
    if(!owner)
        return NULL;
    return (HANDLE)InterlockedCompareExchangePointer((PVOID volatile*)&owner->value, NULL, NULL);
}

HANDLE owned_handle_take(owned_handle* owner)
{
    if(!owner)
        return NULL;
    return (HANDLE)InterlockedExchangePointer(&owner->value, NULL);
}

bool owned_handle_close(owned_handle* owner)
{
    HANDLE handle = owned_handle_take(owner);
    return !handle || CloseHandle(handle) != FALSE;
}
