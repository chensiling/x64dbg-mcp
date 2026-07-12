#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <Windows.h>
#include <stdio.h>
#include "broker_action_transactions.h"
#include "deadline_cleanup.h"
#include "lifecycle_gate.h"
#include "owned_handle.h"
#include "owned_listener.h"

struct action_counts
{
    volatile LONG create;
    volatile LONG assign;
    volatile LONG resume;
    volatile LONG publish;
    volatile LONG rollback;
    volatile LONG probe;
    volatile LONG terminate;
    volatile LONG close;
    volatile LONG replace;
    volatile LONG shutdown;
};

struct transaction_fixture
{
    action_counts counts;
    HANDLE entered;
    HANDLE release;
    bool blockPublish;
    bool blockProbe;
};

static bool count_create(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.create);
    return true;
}

static bool count_assign(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.assign);
    return true;
}

static bool count_resume(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.resume);
    return true;
}

static bool count_publish(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.publish);
    if(context->blockPublish)
    {
        SetEvent(context->entered);
        WaitForSingleObject(context->release, INFINITE);
    }
    return true;
}

static void count_rollback(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.rollback);
}

static broker_retained_decision count_probe(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.probe);
    if(context->blockProbe)
    {
        SetEvent(context->entered);
        WaitForSingleObject(context->release, INFINITE);
    }
    return BROKER_RETAINED_TERMINATE_CLOSE;
}

static bool count_terminate(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.terminate);
    return true;
}

static bool count_close(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.close);
    return true;
}

static bool count_replace(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.replace);
    return true;
}

static bool count_shutdown(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.shutdown);
    return true;
}

static broker_launch_transaction make_launch_transaction(transaction_fixture* fixture)
{
    broker_launch_transaction transaction = {
        fixture,
        count_create,
        count_assign,
        count_resume,
        count_publish,
        count_rollback,
    };
    return transaction;
}

static broker_retained_transaction make_retained_transaction(transaction_fixture* fixture)
{
    broker_retained_transaction transaction = {
        fixture,
        count_probe,
        count_terminate,
        count_close,
        count_replace,
    };
    return transaction;
}

struct transaction_thread_context
{
    broker_action_gate* gate;
    transaction_fixture* fixture;
    bool retained;
    bool result;
};

static DWORD WINAPI run_transaction_thread(LPVOID param)
{
    transaction_thread_context* context = (transaction_thread_context*)param;
    if(context->retained)
    {
        broker_retained_transaction transaction = make_retained_transaction(context->fixture);
        context->result = broker_run_retained_transaction(context->gate, &transaction);
    }
    else
    {
        broker_launch_transaction transaction = make_launch_transaction(context->fixture);
        context->result = broker_run_launch_transaction(context->gate, &transaction);
    }
    return 0;
}

struct stop_thread_context
{
    broker_action_gate* gate;
    HANDLE complete;
};

static DWORD WINAPI commit_stop_thread(LPVOID param)
{
    stop_thread_context* context = (stop_thread_context*)param;
    broker_commit_stop_transaction(context->gate);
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

static int test_production_transactions()
{
    broker_action_gate gate;
    broker_action_gate_initialize(&gate);
    HANDLE entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE release = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE stopComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!entered || !release || !stopComplete)
        return 10;

    transaction_fixture launch = {{0}, entered, release, true, false};
    transaction_thread_context launchContext = {&gate, &launch, false, false};
    HANDLE actionThread = CreateThread(NULL, 0, run_transaction_thread, &launchContext, 0, NULL);
    if(!actionThread || WaitForSingleObject(entered, 1000) != WAIT_OBJECT_0)
        return 11;
    stop_thread_context stopContext = {&gate, stopComplete};
    HANDLE stopThread = CreateThread(NULL, 0, commit_stop_thread, &stopContext, 0, NULL);
    if(!stopThread || !wait_for_stop_request(&gate, 1000) ||
        WaitForSingleObject(stopComplete, 50) != WAIT_TIMEOUT)
    {
        return 12;
    }
    SetEvent(release);
    if(WaitForSingleObject(actionThread, 1000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(stopThread, 1000) != WAIT_OBJECT_0 || !launchContext.result ||
        !broker_action_gate_stop_committed(&gate) || launch.counts.create != 1 ||
        launch.counts.assign != 1 || launch.counts.resume != 1 || launch.counts.publish != 1 ||
        launch.counts.rollback != 0)
    {
        return 13;
    }
    CloseHandle(actionThread);
    CloseHandle(stopThread);

    transaction_fixture rejected = {{0}, NULL, NULL, false, false};
    broker_launch_transaction rejectedLaunch = make_launch_transaction(&rejected);
    if(broker_run_launch_transaction(&gate, &rejectedLaunch) || rejected.counts.create ||
        rejected.counts.assign || rejected.counts.resume || rejected.counts.publish || rejected.counts.rollback)
    {
        return 14;
    }
    if(!broker_run_shutdown_transaction(&gate, count_shutdown, &rejected) || rejected.counts.shutdown != 1)
        return 15;

    broker_reset_stop_transaction(&gate);
    ResetEvent(entered);
    ResetEvent(release);
    ResetEvent(stopComplete);
    transaction_fixture retained = {{0}, entered, release, false, true};
    transaction_thread_context retainedContext = {&gate, &retained, true, false};
    actionThread = CreateThread(NULL, 0, run_transaction_thread, &retainedContext, 0, NULL);
    if(!actionThread || WaitForSingleObject(entered, 1000) != WAIT_OBJECT_0)
        return 16;
    stopThread = CreateThread(NULL, 0, commit_stop_thread, &stopContext, 0, NULL);
    if(!stopThread || !wait_for_stop_request(&gate, 1000) ||
        WaitForSingleObject(stopComplete, 50) != WAIT_TIMEOUT)
    {
        return 17;
    }
    SetEvent(release);
    if(WaitForSingleObject(actionThread, 1000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(stopThread, 1000) != WAIT_OBJECT_0 || retainedContext.result ||
        retained.counts.probe != 1 || retained.counts.terminate || retained.counts.close ||
        retained.counts.replace || !broker_action_gate_stop_committed(&gate))
    {
        return 18;
    }
    CloseHandle(actionThread);
    CloseHandle(stopThread);

    broker_reset_stop_transaction(&gate);
    transaction_fixture retainedBeforeStop = {{0}, NULL, NULL, false, false};
    broker_retained_transaction retainedTransaction = make_retained_transaction(&retainedBeforeStop);
    if(!broker_run_retained_transaction(&gate, &retainedTransaction) || retainedBeforeStop.counts.probe != 1 ||
        retainedBeforeStop.counts.terminate != 1 || retainedBeforeStop.counts.close != 1 ||
        retainedBeforeStop.counts.replace != 1)
    {
        return 19;
    }

    CloseHandle(entered);
    CloseHandle(release);
    CloseHandle(stopComplete);
    return 0;
}

struct coordinator_fixture
{
    broker_action_gate gate;
    transaction_fixture action;
    owned_handle job;
    owned_listener listener;
    HANDLE broker;
    HANDLE cleanupComplete;
    DWORD port;
    ULONGLONG releaseActionAt;
};

static bool create_listener_resource(coordinator_fixture* fixture)
{
    owned_listener_initialize(&fixture->listener);
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(listener == INVALID_SOCKET)
        return false;
    BOOL exclusive = TRUE;
    setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(bind(listener, (sockaddr*)&address, sizeof(address)) != 0 || listen(listener, 1) != 0)
    {
        closesocket(listener);
        return false;
    }
    int size = sizeof(address);
    if(getsockname(listener, (sockaddr*)&address, &size) != 0 ||
        !owned_listener_publish(&fixture->listener, listener))
    {
        closesocket(listener);
        return false;
    }
    fixture->port = ntohs(address.sin_port);
    return true;
}

static bool create_job_broker_resource(coordinator_fixture* fixture)
{
    owned_handle_initialize(&fixture->job);
    HANDLE job = CreateJobObjectA(NULL, NULL);
    if(!job)
        return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)) ||
        !owned_handle_publish(&fixture->job, job))
    {
        CloseHandle(job);
        return false;
    }

    char systemDirectory[MAX_PATH] = {0};
    char command[2 * MAX_PATH] = {0};
    if(!GetSystemDirectoryA(systemDirectory, MAX_PATH))
        return false;
    snprintf(command, sizeof(command), "\"%s\\cmd.exe\" /d /c ping -n 30 127.0.0.1 >nul", systemDirectory);
    STARTUPINFOA startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    if(!CreateProcessA(NULL, command, NULL, NULL, FALSE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &startup, &process))
    {
        return false;
    }
    if(!AssignProcessToJobObject(owned_handle_load(&fixture->job), process.hProcess) ||
        ResumeThread(process.hThread) == (DWORD)-1)
    {
        TerminateProcess(process.hProcess, 1);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return false;
    }
    CloseHandle(process.hThread);
    fixture->broker = process.hProcess;
    return true;
}

static bool port_can_bind(DWORD port)
{
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(listener == INVALID_SOCKET)
        return false;
    BOOL exclusive = TRUE;
    setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons((u_short)port);
    bool bound = bind(listener, (sockaddr*)&address, sizeof(address)) == 0 && listen(listener, 1) == 0;
    closesocket(listener);
    return bound;
}

static bool coordinator_commit_until(void* rawContext, ULONGLONG deadline)
{
    coordinator_fixture* fixture = (coordinator_fixture*)rawContext;
    return broker_commit_stop_transaction_until(&fixture->gate, deadline);
}

static bool coordinator_graceful_until(void* context, ULONGLONG deadline)
{
    (void)context;
    (void)deadline;
    return false;
}

static bool coordinator_release_owned(void* rawContext)
{
    coordinator_fixture* fixture = (coordinator_fixture*)rawContext;
    bool listener = owned_listener_close(&fixture->listener);
    bool job = owned_handle_close(&fixture->job);
    return listener && job;
}

static void coordinator_signal_complete(void* rawContext)
{
    coordinator_fixture* fixture = (coordinator_fixture*)rawContext;
    SetEvent(fixture->cleanupComplete);
}

static DWORD WINAPI release_action_after_soft_deadline(LPVOID param)
{
    coordinator_fixture* fixture = (coordinator_fixture*)param;
    if(!wait_for_stop_request(&fixture->gate, 1000))
        return 1;
    while(GetTickCount64() < fixture->releaseActionAt)
        Sleep(1);
    SetEvent(fixture->action.release);
    return 0;
}

static void cleanup_coordinator_fixture(coordinator_fixture* fixture)
{
    owned_listener_close(&fixture->listener);
    owned_handle_close(&fixture->job);
    if(fixture->broker)
    {
        if(WaitForSingleObject(fixture->broker, 0) == WAIT_TIMEOUT)
            TerminateProcess(fixture->broker, 1);
        CloseHandle(fixture->broker);
        fixture->broker = NULL;
    }
    if(fixture->action.entered)
        CloseHandle(fixture->action.entered);
    if(fixture->action.release)
        CloseHandle(fixture->action.release);
    if(fixture->cleanupComplete)
        CloseHandle(fixture->cleanupComplete);
}

static int test_deadline_coordinator()
{
    coordinator_fixture fixture = {0};
    broker_action_gate_initialize(&fixture.gate);
    fixture.action.entered = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.action.release = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.action.blockPublish = true;
    fixture.cleanupComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!fixture.action.entered || !fixture.action.release || !fixture.cleanupComplete ||
        !create_listener_resource(&fixture) || !create_job_broker_resource(&fixture))
    {
        cleanup_coordinator_fixture(&fixture);
        return 30;
    }

    transaction_thread_context actionContext = {&fixture.gate, &fixture.action, false, false};
    HANDLE actionThread = CreateThread(NULL, 0, run_transaction_thread, &actionContext, 0, NULL);
    if(!actionThread || WaitForSingleObject(fixture.action.entered, 1000) != WAIT_OBJECT_0)
    {
        cleanup_coordinator_fixture(&fixture);
        return 31;
    }

    ULONGLONG started = GetTickCount64();
    ULONGLONG deadline = started + 900;
    fixture.releaseActionAt = started + 500;
    HANDLE releaseThread = CreateThread(NULL, 0, release_action_after_soft_deadline, &fixture, 0, NULL);
    if(!releaseThread)
        return 32;
    deadline_cleanup_plan plan = {
        &fixture,
        deadline,
        500,
        150,
        coordinator_commit_until,
        coordinator_graceful_until,
        coordinator_release_owned,
        coordinator_signal_complete,
    };
    deadline_cleanup_result result = {0};
    bool completed = deadline_cleanup_run(&plan, &result);
    DWORD actionWait = lifecycle_deadline_remaining(deadline);
    if(!completed || !result.stopCommitted || !result.ownedResourcesReleased || !result.withinDeadline ||
        result.releasedAt < fixture.releaseActionAt || result.releasedAt > deadline ||
        WaitForSingleObject(fixture.cleanupComplete, 0) != WAIT_OBJECT_0 ||
        WaitForSingleObject(actionThread, actionWait) != WAIT_OBJECT_0 ||
        WaitForSingleObject(releaseThread, 1000) != WAIT_OBJECT_0 || !actionContext.result ||
        owned_handle_load(&fixture.job) || owned_listener_load(&fixture.listener) != INVALID_SOCKET ||
        WaitForSingleObject(fixture.broker, lifecycle_deadline_remaining(deadline)) != WAIT_OBJECT_0 ||
        !port_can_bind(fixture.port))
    {
        CloseHandle(actionThread);
        CloseHandle(releaseThread);
        cleanup_coordinator_fixture(&fixture);
        return 33;
    }

    CloseHandle(actionThread);
    CloseHandle(releaseThread);
    printf("deadline coordinator: owned broker/job/listener/port released in %llu ms (budget 900 ms)\n",
        (unsigned long long)(result.releasedAt - started));
    cleanup_coordinator_fixture(&fixture);
    return 0;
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
        WaitForSingleObject(conflictStop, 0) != WAIT_OBJECT_0 ||
        lifecycle_transition_runtime_conflict(&mcpRunning, &bridgeRunning,
            &sessionRegistered, conflictStop, &conflictNotification))
    {
        return 3;
    }
    CloseHandle(conflictStop);

    int transactionResult = test_production_transactions();
    if(transactionResult)
        return transactionResult;

    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 4;
    int coordinatorResult = test_deadline_coordinator();
    WSACleanup();
    if(coordinatorResult)
        return coordinatorResult;

    puts("production transactions and deadline coordinator released broker/job/listener before deadline");
    return 0;
}
