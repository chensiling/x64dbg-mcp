#include "lifecycle_gate.h"

DWORD lifecycle_deadline_remaining(ULONGLONG deadline)
{
    ULONGLONG now = GetTickCount64();
    return now < deadline ? (DWORD)(deadline - now) : 0;
}

bool lifecycle_wait_handle_until(HANDLE handle, ULONGLONG deadline)
{
    return handle && WaitForSingleObject(handle, lifecycle_deadline_remaining(deadline)) == WAIT_OBJECT_0;
}

bool lifecycle_try_begin_operation(volatile LONG* activeOperation, volatile LONG* unloading)
{
    if(!activeOperation || !unloading || InterlockedCompareExchange(unloading, 0, 0))
        return false;
    if(InterlockedCompareExchange(activeOperation, 1, 0) != 0)
        return false;
    if(InterlockedCompareExchange(unloading, 0, 0))
    {
        InterlockedExchange(activeOperation, 0);
        return false;
    }
    return true;
}

void lifecycle_end_operation(volatile LONG* activeOperation)
{
    if(activeOperation)
        InterlockedExchange(activeOperation, 0);
}

bool lifecycle_wait_operation_until(volatile LONG* activeOperation, ULONGLONG deadline)
{
    if(!activeOperation)
        return false;
    while(InterlockedCompareExchange(activeOperation, 0, 0))
    {
        if(GetTickCount64() >= deadline)
            return false;
        Sleep(1);
    }
    return true;
}

void lifecycle_wait_operation(volatile LONG* activeOperation)
{
    if(!activeOperation)
        return;
    while(InterlockedCompareExchange(activeOperation, 0, 0))
        Sleep(1);
}
