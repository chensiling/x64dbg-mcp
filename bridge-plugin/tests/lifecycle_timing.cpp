#include "broker_action_gate.h"
#include "lifecycle_gate.h"
#include <stdio.h>

struct action_counts
{
    volatile LONG create;
    volatile LONG resume;
    volatile LONG terminate;
    volatile LONG replace;
};

struct blocking_action_context
{
    HANDLE entered;
    HANDLE release;
    action_counts* counts;
};

struct action_thread_context
{
    broker_action_gate* gate;
    blocking_action_context* action;
    bool result;
};

struct stop_thread_context
{
    broker_action_gate* gate;
    HANDLE complete;
};

static bool blocking_transaction(void* rawContext)
{
    blocking_action_context* context = (blocking_action_context*)rawContext;
    SetEvent(context->entered);
    WaitForSingleObject(context->release, INFINITE);
    InterlockedIncrement(&context->counts->create);
    InterlockedIncrement(&context->counts->resume);
    InterlockedIncrement(&context->counts->terminate);
    InterlockedIncrement(&context->counts->replace);
    return true;
}

static bool increment_action(void* rawCounter)
{
    InterlockedIncrement((volatile LONG*)rawCounter);
    return true;
}

static DWORD WINAPI run_action_thread(LPVOID param)
{
    action_thread_context* context = (action_thread_context*)param;
    context->result = broker_action_gate_run(context->gate, blocking_transaction, context->action);
    return 0;
}

static DWORD WINAPI commit_stop_thread(LPVOID param)
{
    stop_thread_context* context = (stop_thread_context*)param;
    broker_action_gate_commit_stop(context->gate);
    SetEvent(context->complete);
    return 0;
}

static bool wait_for_stop_request(broker_action_gate* gate, DWORD timeoutMs)
{
    ULONGLONG deadline = GetTickCount64() + timeoutMs;
    while(!broker_action_gate_stop_requested(gate))
    {
        if(GetTickCount64() >= deadline)
            return false;
        Sleep(1);
    }
    return true;
}

int main()
{
    volatile LONG activeOperation = 0;
    volatile LONG unloading = 0;
    if(!lifecycle_try_begin_operation(&activeOperation, &unloading))
        return 1;
    InterlockedExchange(&unloading, 1);
    if(lifecycle_try_begin_operation(&activeOperation, &unloading) ||
        lifecycle_wait_operation_until(&activeOperation, GetTickCount64() + 50))
    {
        return 2;
    }
    lifecycle_end_operation(&activeOperation);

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
        return 3;
    }
    if(lifecycle_transition_runtime_conflict(&mcpRunning, &bridgeRunning,
        &sessionRegistered, conflictStop, &conflictNotification))
    {
        return 4;
    }
    CloseHandle(conflictStop);

    broker_action_gate gate;
    broker_action_gate_initialize(&gate);
    action_counts beforeStop = {0};
    HANDLE entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE release = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE stopComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    blocking_action_context blocking = {entered, release, &beforeStop};
    action_thread_context actionThreadContext = {&gate, &blocking, false};
    stop_thread_context stopContext = {&gate, stopComplete};
    HANDLE actionThread = CreateThread(NULL, 0, run_action_thread, &actionThreadContext, 0, NULL);
    if(!entered || !release || !stopComplete || !actionThread ||
        WaitForSingleObject(entered, 1000) != WAIT_OBJECT_0)
    {
        return 5;
    }
    HANDLE stopThread = CreateThread(NULL, 0, commit_stop_thread, &stopContext, 0, NULL);
    if(!stopThread || !wait_for_stop_request(&gate, 1000) ||
        WaitForSingleObject(stopComplete, 50) != WAIT_TIMEOUT)
    {
        return 6;
    }
    SetEvent(release);
    if(WaitForSingleObject(actionThread, 1000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(stopThread, 1000) != WAIT_OBJECT_0 || !actionThreadContext.result ||
        !broker_action_gate_stop_committed(&gate) || beforeStop.create != 1 || beforeStop.resume != 1 ||
        beforeStop.terminate != 1 || beforeStop.replace != 1)
    {
        return 7;
    }
    CloseHandle(actionThread);
    actionThread = NULL;

    action_counts afterStop = {0};
    if(broker_action_gate_run(&gate, increment_action, (void*)&afterStop.create) ||
        broker_action_gate_run(&gate, increment_action, (void*)&afterStop.resume) ||
        broker_action_gate_run(&gate, increment_action, (void*)&afterStop.terminate) ||
        broker_action_gate_run(&gate, increment_action, (void*)&afterStop.replace) ||
        afterStop.create || afterStop.resume || afterStop.terminate || afterStop.replace)
    {
        return 8;
    }

    broker_action_gate_reset(&gate);
    volatile LONG retainedProbeCompleted = 1;
    action_counts retainedAfterStop = {0};
    broker_action_gate_commit_stop(&gate);
    if(retainedProbeCompleted != 1 ||
        broker_action_gate_run(&gate, increment_action, (void*)&retainedAfterStop.terminate) ||
        broker_action_gate_run(&gate, increment_action, (void*)&retainedAfterStop.replace) ||
        retainedAfterStop.terminate || retainedAfterStop.replace)
    {
        return 9;
    }

    broker_action_gate_reset(&gate);
    ResetEvent(entered);
    ResetEvent(release);
    action_counts deadlineAction = {0};
    blocking.counts = &deadlineAction;
    actionThreadContext.result = false;
    actionThread = CreateThread(NULL, 0, run_action_thread, &actionThreadContext, 0, NULL);
    if(!actionThread || WaitForSingleObject(entered, 1000) != WAIT_OBJECT_0)
        return 10;
    ULONGLONG started = GetTickCount64();
    if(broker_action_gate_commit_stop_until(&gate, started + 50) || GetTickCount64() - started > 500)
        return 11;
    SetEvent(release);
    if(WaitForSingleObject(actionThread, 1000) != WAIT_OBJECT_0)
        return 12;
    broker_action_gate_commit_stop(&gate);
    volatile LONG cleanupCount = 0;
    if(!broker_action_gate_run_cleanup(&gate, increment_action, (void*)&cleanupCount) || cleanupCount != 1)
        return 13;

    CloseHandle(actionThread);
    CloseHandle(stopThread);
    CloseHandle(entered);
    CloseHandle(release);
    CloseHandle(stopComplete);
    puts("production action gate: stop linearized create/resume/terminate/replace and retained replacement");
    return 0;
}
