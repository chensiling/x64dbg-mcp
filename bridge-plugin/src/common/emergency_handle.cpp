#include "emergency_handle.h"

static PVOID sealed_value()
{
    return (PVOID)INVALID_HANDLE_VALUE;
}

void emergency_handle_initialize(emergency_handle* owner)
{
    if(owner)
        InterlockedExchangePointer(&owner->value, NULL);
}

bool emergency_handle_publish(emergency_handle* owner, HANDLE handle)
{
    if(!owner || !handle || handle == INVALID_HANDLE_VALUE)
        return false;
    PVOID previous = InterlockedCompareExchangePointer(&owner->value, handle, NULL);
    if(previous == NULL)
        return true;
    CloseHandle(handle);
    return false;
}

HANDLE emergency_handle_seal_take(emergency_handle* owner)
{
    if(!owner)
        return NULL;
    for(;;)
    {
        PVOID current = InterlockedCompareExchangePointer(&owner->value, NULL, NULL);
        if(current == sealed_value())
            return NULL;
        if(InterlockedCompareExchangePointer(&owner->value, sealed_value(), current) == current)
            return (HANDLE)current;
    }
}

emergency_handle_retract_result emergency_handle_retract(emergency_handle* owner, HANDLE expected)
{
    if(!owner || !expected || expected == INVALID_HANDLE_VALUE)
        return EMERGENCY_HANDLE_MISMATCH;
    PVOID previous = InterlockedCompareExchangePointer(&owner->value, NULL, expected);
    if(previous == expected)
        return EMERGENCY_HANDLE_RETRACTED;
    return previous == sealed_value() ? EMERGENCY_HANDLE_SEALED : EMERGENCY_HANDLE_MISMATCH;
}

bool emergency_handle_reset(emergency_handle* owner)
{
    if(!owner)
        return false;
    PVOID current = InterlockedCompareExchangePointer(&owner->value, NULL, NULL);
    if(current == NULL)
        return true;
    return current == sealed_value() &&
        InterlockedCompareExchangePointer(&owner->value, NULL, sealed_value()) == sealed_value();
}

bool emergency_handle_is_sealed(const emergency_handle* owner)
{
    return owner && InterlockedCompareExchangePointer((PVOID volatile*)&owner->value, NULL, NULL) == sealed_value();
}
