#include "lifecycle_gate.h"
#include <stdio.h>

struct stall_context
{
    SRWLOCK* lock;
    HANDLE acquired;
    HANDLE release;
};

static DWORD WINAPI stalled_watchdog(LPVOID param)
{
    stall_context* context = (stall_context*)param;
    AcquireSRWLockExclusive(context->lock);
    SetEvent(context->acquired);
    WaitForSingleObject(context->release, INFINITE);
    ReleaseSRWLockExclusive(context->lock);
    return 0;
}

int main()
{
    volatile LONG activeOperation = 0;
    volatile LONG unloading = 0;
    if(!lifecycle_try_begin_operation(&activeOperation, &unloading))
        return 1;
    InterlockedExchange(&unloading, 1);
    ULONGLONG operationDeadline = GetTickCount64() + 50;
    if(lifecycle_try_begin_operation(&activeOperation, &unloading) ||
        lifecycle_wait_operation_until(&activeOperation, operationDeadline))
    {
        return 2;
    }
    lifecycle_end_operation(&activeOperation);
    if(!lifecycle_wait_operation_until(&activeOperation, GetTickCount64() + 100) ||
        lifecycle_try_begin_operation(&activeOperation, &unloading))
    {
        return 3;
    }

    volatile LONG mcpRunning = 1;
    volatile LONG bridgeRunning = 1;
    volatile LONG sessionRegistered = 1;
    volatile LONG conflictNotification = 0;
    HANDLE conflictStop = CreateEventA(NULL, TRUE, FALSE, NULL);
    bool firstNotification = lifecycle_transition_runtime_conflict(&mcpRunning, &bridgeRunning,
        &sessionRegistered, conflictStop, &conflictNotification);
    if(!conflictStop || !firstNotification || mcpRunning || bridgeRunning || sessionRegistered ||
        WaitForSingleObject(conflictStop, 0) != WAIT_OBJECT_0)
    {
        return 4;
    }
    ResetEvent(conflictStop);
    InterlockedExchange(&mcpRunning, 1);
    InterlockedExchange(&bridgeRunning, 1);
    InterlockedExchange(&sessionRegistered, 1);
    bool repeatedNotification = lifecycle_transition_runtime_conflict(&mcpRunning, &bridgeRunning,
        &sessionRegistered, conflictStop, &conflictNotification);
    if(repeatedNotification || mcpRunning || bridgeRunning || sessionRegistered ||
        WaitForSingleObject(conflictStop, 0) != WAIT_OBJECT_0)
    {
        return 5;
    }
    CloseHandle(conflictStop);

    SRWLOCK brokerLock = SRWLOCK_INIT;
    HANDLE acquired = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE release = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE stop = CreateEventA(NULL, TRUE, TRUE, NULL);
    stall_context context = {&brokerLock, acquired, release};
    HANDLE watchdog = CreateThread(NULL, 0, stalled_watchdog, &context, 0, NULL);
    if(!acquired || !release || !stop || !watchdog ||
        WaitForSingleObject(acquired, 1000) != WAIT_OBJECT_0 || !lifecycle_stop_requested(stop))
    {
        return 6;
    }

    volatile LONG shutdownCount = 0;
    ULONGLONG started = GetTickCount64();
    ULONGLONG deadline = started + 100;
    bool joined = lifecycle_wait_handle_until(watchdog, deadline);
    bool acquiredLock = lifecycle_acquire_lock_until(&brokerLock, deadline);
    ULONGLONG elapsed = GetTickCount64() - started;
    if(joined || acquiredLock || shutdownCount != 0 || elapsed > 500)
        return 7;

    SetEvent(release);
    if(!lifecycle_wait_handle_until(watchdog, GetTickCount64() + 1000) ||
        !lifecycle_acquire_lock_until(&brokerLock, GetTickCount64() + 1000))
    {
        return 8;
    }
    InterlockedIncrement(&shutdownCount);
    ReleaseSRWLockExclusive(&brokerLock);
    if(shutdownCount != 1)
        return 9;

    CloseHandle(watchdog);
    CloseHandle(acquired);
    CloseHandle(release);
    CloseHandle(stop);
    puts("lifecycle gate: menu/unload, runtime conflict, and hard deadline contracts passed");
    return 0;
}
