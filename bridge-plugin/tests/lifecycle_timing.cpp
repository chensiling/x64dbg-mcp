#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <Windows.h>
#include <stdio.h>
#include "broker_action_transactions.h"
#include "deadline_cleanup.h"
#include "emergency_handle.h"
#include "lifecycle_gate.h"
#include "listener_admission.h"
#include "owned_handle.h"
#include "owned_listener.h"

struct action_counts
{
    volatile LONG create;
    volatile LONG emergency;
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

static bool count_emergency(void* rawContext)
{
    transaction_fixture* context = (transaction_fixture*)rawContext;
    InterlockedIncrement(&context->counts.emergency);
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
        count_emergency,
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
        !broker_action_gate_stop_committed(&gate) || launch.counts.create != 1 || launch.counts.emergency != 1 ||
        launch.counts.assign != 1 || launch.counts.resume != 1 || launch.counts.publish != 1 ||
        launch.counts.rollback != 0)
    {
        return 13;
    }
    CloseHandle(actionThread);
    CloseHandle(stopThread);

    transaction_fixture rejected = {{0}, NULL, NULL, false, false};
    broker_launch_transaction rejectedLaunch = make_launch_transaction(&rejected);
    if(broker_run_launch_transaction(&gate, &rejectedLaunch) || rejected.counts.create || rejected.counts.emergency ||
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

struct emergency_deadline_fixture
{
    broker_action_gate gate;
    emergency_handle emergency;
    owned_handle job;
    listener_admission admission;
    PROCESS_INFORMATION process;
    HANDLE emergencyDuplicate;
    HANDLE emergencyPublished;
    HANDLE releaseAction;
    HANDLE cleanupComplete;
    DWORD port;
    volatile LONG metadataWrites;
    volatile LONG metadataPort;
    volatile LONG assignCount;
    volatile LONG resumeCount;
    volatile LONG publishCount;
    volatile LONG hardTerminateCount;
    volatile LONG hardCloseCount;
    volatile LONG actionTerminateCount;
    volatile LONG actionCloseCount;
    ULONGLONG deadline;
    ULONGLONG releaseActionAt;
    bool actionResult;
};

static SOCKET create_bound_listener_socket(DWORD requestedPort, DWORD* outPort)
{
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(listener == INVALID_SOCKET)
        return INVALID_SOCKET;
    BOOL exclusive = TRUE;
    setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons((u_short)requestedPort);
    if(bind(listener, (sockaddr*)&address, sizeof(address)) != 0 || listen(listener, 1) != 0)
    {
        closesocket(listener);
        return INVALID_SOCKET;
    }
    int size = sizeof(address);
    if(getsockname(listener, (sockaddr*)&address, &size) != 0)
    {
        closesocket(listener);
        return INVALID_SOCKET;
    }
    if(outPort)
        *outPort = ntohs(address.sin_port);
    return listener;
}

static void emergency_publish_metadata(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    InterlockedIncrement(&fixture->metadataWrites);
    InterlockedExchange(&fixture->metadataPort, (LONG)fixture->port);
}

static void emergency_clear_metadata(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    InterlockedExchange(&fixture->metadataPort, 0);
}

static bool emergency_create_process(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    char systemDirectory[MAX_PATH] = {0};
    char command[2 * MAX_PATH] = {0};
    if(!GetSystemDirectoryA(systemDirectory, MAX_PATH))
        return false;
    snprintf(command, sizeof(command), "\"%s\\cmd.exe\" /d /c ping -n 30 127.0.0.1 >nul", systemDirectory);
    STARTUPINFOA startup = {0};
    startup.cb = sizeof(startup);
    return CreateProcessA(NULL, command, NULL, NULL, FALSE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &startup, &fixture->process) != FALSE;
}

static bool emergency_publish_process(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    if(!DuplicateHandle(GetCurrentProcess(), fixture->process.hProcess, GetCurrentProcess(),
        &fixture->emergencyDuplicate, PROCESS_TERMINATE | SYNCHRONIZE, FALSE, 0) ||
        !emergency_handle_publish(&fixture->emergency, fixture->emergencyDuplicate))
    {
        fixture->emergencyDuplicate = NULL;
        return false;
    }
    SetEvent(fixture->emergencyPublished);
    WaitForSingleObject(fixture->releaseAction, INFINITE);
    return true;
}

static bool emergency_assign(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    InterlockedIncrement(&fixture->assignCount);
    return true;
}

static bool emergency_resume(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    InterlockedIncrement(&fixture->resumeCount);
    return true;
}

static bool emergency_main_publish(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    InterlockedIncrement(&fixture->publishCount);
    return true;
}

static void emergency_rollback(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    if(fixture->emergencyDuplicate)
    {
        emergency_handle_retract_result result = emergency_handle_retract(
            &fixture->emergency, fixture->emergencyDuplicate);
        if(result == EMERGENCY_HANDLE_RETRACTED)
        {
            if(WaitForSingleObject(fixture->process.hProcess, 0) == WAIT_TIMEOUT)
            {
                TerminateProcess(fixture->process.hProcess, 1);
                InterlockedIncrement(&fixture->actionTerminateCount);
            }
            CloseHandle(fixture->emergencyDuplicate);
        }
        fixture->emergencyDuplicate = NULL;
    }
    if(fixture->process.hThread)
    {
        CloseHandle(fixture->process.hThread);
        fixture->process.hThread = NULL;
        InterlockedIncrement(&fixture->actionCloseCount);
    }
    if(fixture->process.hProcess)
    {
        CloseHandle(fixture->process.hProcess);
        fixture->process.hProcess = NULL;
        InterlockedIncrement(&fixture->actionCloseCount);
    }
}

static DWORD WINAPI emergency_action_thread(LPVOID param)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)param;
    broker_launch_transaction transaction = {
        fixture,
        emergency_create_process,
        emergency_publish_process,
        emergency_assign,
        emergency_resume,
        emergency_main_publish,
        emergency_rollback,
    };
    fixture->actionResult = broker_run_launch_transaction(&fixture->gate, &transaction);
    return 0;
}

static bool emergency_commit_until(void* rawContext, ULONGLONG deadline)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    return broker_commit_stop_transaction_until(&fixture->gate, deadline);
}

static bool emergency_no_graceful(void* context, ULONGLONG deadline)
{
    (void)context;
    (void)deadline;
    return false;
}

static bool emergency_release_owned(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    bool listener = listener_admission_seal_until(&fixture->admission, fixture->deadline,
        emergency_clear_metadata, fixture);
    HANDLE emergency = emergency_handle_seal_take(&fixture->emergency);
    bool emergencyClosed = true;
    if(emergency)
    {
        if(WaitForSingleObject(emergency, 0) == WAIT_TIMEOUT)
        {
            TerminateProcess(emergency, 1);
            InterlockedIncrement(&fixture->hardTerminateCount);
        }
        emergencyClosed = CloseHandle(emergency) != FALSE;
        InterlockedIncrement(&fixture->hardCloseCount);
    }
    bool job = owned_handle_close(&fixture->job);
    return listener && emergencyClosed && job;
}

static void emergency_signal_complete(void* rawContext)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)rawContext;
    SetEvent(fixture->cleanupComplete);
}

static DWORD WINAPI release_emergency_action_late(LPVOID param)
{
    emergency_deadline_fixture* fixture = (emergency_deadline_fixture*)param;
    while(GetTickCount64() < fixture->releaseActionAt)
        Sleep(1);
    SetEvent(fixture->releaseAction);
    return 0;
}

static int test_final_commit_miss_emergency_cleanup()
{
    emergency_deadline_fixture fixture = {0};
    broker_action_gate_initialize(&fixture.gate);
    emergency_handle_initialize(&fixture.emergency);
    owned_handle_initialize(&fixture.job);
    listener_admission_initialize(&fixture.admission);
    fixture.emergencyPublished = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.releaseAction = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.cleanupComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE job = CreateJobObjectA(NULL, NULL);
    if(!fixture.emergencyPublished || !fixture.releaseAction || !fixture.cleanupComplete ||
        !job || !owned_handle_publish(&fixture.job, job))
    {
        return 40;
    }
    SOCKET listener = create_bound_listener_socket(0, &fixture.port);
    if(listener == INVALID_SOCKET || !listener_admission_publish(&fixture.admission, listener,
        true, emergency_publish_metadata, &fixture))
    {
        return 41;
    }

    HANDLE actionThread = CreateThread(NULL, 0, emergency_action_thread, &fixture, 0, NULL);
    if(!actionThread || WaitForSingleObject(fixture.emergencyPublished, 1000) != WAIT_OBJECT_0)
        return 42;

    ULONGLONG started = GetTickCount64();
    fixture.deadline = started + 700;
    fixture.releaseActionAt = started + 900;
    HANDLE releaseThread = CreateThread(NULL, 0, release_emergency_action_late, &fixture, 0, NULL);
    if(!releaseThread)
        return 43;
    deadline_cleanup_plan plan = {
        &fixture,
        fixture.deadline,
        450,
        150,
        emergency_commit_until,
        emergency_no_graceful,
        emergency_release_owned,
        emergency_signal_complete,
    };
    deadline_cleanup_result result = {0};
    bool hardComplete = deadline_cleanup_run(&plan, &result);
    HANDLE processForWait = fixture.process.hProcess;
    if(!hardComplete || result.stopCommitted || !result.ownedResourcesReleased || !result.withinDeadline ||
        result.releasedAt > fixture.deadline || WaitForSingleObject(fixture.cleanupComplete, 0) != WAIT_OBJECT_0 ||
        WaitForSingleObject(processForWait, lifecycle_deadline_remaining(fixture.deadline)) != WAIT_OBJECT_0 ||
        !port_can_bind(fixture.port) || fixture.metadataPort != 0 || fixture.hardTerminateCount != 1 ||
        fixture.hardCloseCount != 1)
    {
        return 44;
    }
    HANDLE lateCommitComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    stop_thread_context lateStop = {&fixture.gate, lateCommitComplete};
    HANDLE lateCommitThread = CreateThread(NULL, 0, commit_stop_thread, &lateStop, 0, NULL);
    if(!lateCommitComplete || !lateCommitThread)
        return 45;
    if(WaitForSingleObject(actionThread, 2000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(releaseThread, 1000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(lateCommitThread, 1000) != WAIT_OBJECT_0 || fixture.actionResult ||
        fixture.assignCount || fixture.resumeCount || fixture.publishCount || fixture.actionTerminateCount ||
        fixture.actionCloseCount != 2 || !emergency_handle_is_sealed(&fixture.emergency) ||
        !broker_action_gate_stop_committed(&fixture.gate))
    {
        return 46;
    }

    printf("final commit miss: emergency broker/listener released in %llu ms (budget 700 ms)\n",
        (unsigned long long)(result.releasedAt - started));
    CloseHandle(actionThread);
    CloseHandle(releaseThread);
    CloseHandle(lateCommitThread);
    CloseHandle(lateCommitComplete);
    CloseHandle(fixture.emergencyPublished);
    CloseHandle(fixture.releaseAction);
    CloseHandle(fixture.cleanupComplete);
    return 0;
}

struct late_listener_fixture
{
    listener_admission admission;
    SOCKET listener;
    DWORD port;
    HANDLE passedRunningCheck;
    HANDLE continuePublish;
    HANDLE cleanupComplete;
    volatile LONG metadataWrites;
    volatile LONG metadataPort;
    volatile LONG instancePresent;
    bool publishResult;
};

static void late_listener_publish_metadata(void* rawContext)
{
    late_listener_fixture* fixture = (late_listener_fixture*)rawContext;
    InterlockedIncrement(&fixture->metadataWrites);
    InterlockedExchange(&fixture->metadataPort, (LONG)fixture->port);
    InterlockedExchange(&fixture->instancePresent, 1);
}

static void late_listener_clear_metadata(void* rawContext)
{
    late_listener_fixture* fixture = (late_listener_fixture*)rawContext;
    InterlockedExchange(&fixture->metadataPort, 0);
    InterlockedExchange(&fixture->instancePresent, 0);
}

static DWORD WINAPI late_listener_publish_thread(LPVOID param)
{
    late_listener_fixture* fixture = (late_listener_fixture*)param;
    if(!listener_admission_begin_publish(&fixture->admission))
        return 1;
    SetEvent(fixture->passedRunningCheck);
    WaitForSingleObject(fixture->continuePublish, INFINITE);
    fixture->publishResult = listener_admission_finish_publish(&fixture->admission,
        fixture->listener, true, late_listener_publish_metadata, fixture);
    fixture->listener = INVALID_SOCKET;
    return 0;
}

static DWORD WINAPI late_listener_cleanup_thread(LPVOID param)
{
    late_listener_fixture* fixture = (late_listener_fixture*)param;
    bool cleaned = listener_admission_seal_until(&fixture->admission, GetTickCount64() + 1000,
        late_listener_clear_metadata, fixture);
    if(cleaned)
        SetEvent(fixture->cleanupComplete);
    return cleaned ? 0 : 1;
}

static int test_listener_late_publish_is_sealed()
{
    late_listener_fixture fixture = {0};
    listener_admission_initialize(&fixture.admission);
    fixture.passedRunningCheck = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.continuePublish = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.cleanupComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.listener = create_bound_listener_socket(0, &fixture.port);
    if(!fixture.passedRunningCheck || !fixture.continuePublish || !fixture.cleanupComplete ||
        fixture.listener == INVALID_SOCKET)
    {
        return 50;
    }
    HANDLE publishThread = CreateThread(NULL, 0, late_listener_publish_thread, &fixture, 0, NULL);
    if(!publishThread || WaitForSingleObject(fixture.passedRunningCheck, 1000) != WAIT_OBJECT_0)
        return 51;
    HANDLE cleanupThread = CreateThread(NULL, 0, late_listener_cleanup_thread, &fixture, 0, NULL);
    if(!cleanupThread)
        return 52;
    ULONGLONG sealDeadline = GetTickCount64() + 500;
    while(listener_admission_state(&fixture.admission) != OWNED_LISTENER_SEALED &&
        GetTickCount64() < sealDeadline)
    {
        Sleep(1);
    }
    if(listener_admission_state(&fixture.admission) != OWNED_LISTENER_SEALED ||
        WaitForSingleObject(fixture.cleanupComplete, 0) != WAIT_TIMEOUT)
    {
        return 53;
    }
    SetEvent(fixture.continuePublish);
    if(WaitForSingleObject(publishThread, 1000) != WAIT_OBJECT_0 ||
        WaitForSingleObject(cleanupThread, 1000) != WAIT_OBJECT_0 || fixture.publishResult ||
        fixture.metadataWrites || fixture.metadataPort || fixture.instancePresent || !port_can_bind(fixture.port))
    {
        return 54;
    }

    SOCKET beforeReset = create_bound_listener_socket(fixture.port, NULL);
    if(beforeReset == INVALID_SOCKET || listener_admission_publish(&fixture.admission, beforeReset,
        true, late_listener_publish_metadata, &fixture) || !port_can_bind(fixture.port))
    {
        return 55;
    }
    if(!listener_admission_reset(&fixture.admission))
        return 56;
    SOCKET afterReset = create_bound_listener_socket(fixture.port, NULL);
    if(afterReset == INVALID_SOCKET || !listener_admission_publish(&fixture.admission, afterReset,
        true, late_listener_publish_metadata, &fixture) || fixture.metadataWrites != 1 ||
        fixture.metadataPort != (LONG)fixture.port || !fixture.instancePresent)
    {
        return 57;
    }
    if(!listener_admission_seal_until(&fixture.admission, GetTickCount64() + 500,
        late_listener_clear_metadata, &fixture) || !port_can_bind(fixture.port) ||
        fixture.metadataPort || fixture.instancePresent)
    {
        return 58;
    }

    CloseHandle(publishThread);
    CloseHandle(cleanupThread);
    CloseHandle(fixture.passedRunningCheck);
    CloseHandle(fixture.continuePublish);
    CloseHandle(fixture.cleanupComplete);
    puts("listener admission: late publish closed locally, metadata stayed cleared, reset enabled new lifecycle");
    return 0;
}

struct info_metadata_fixture
{
    listener_admission admission;
    SOCKET listener;
    DWORD port;
    HANDLE accepted;
    HANDLE continueWrite;
    volatile LONG metadataWrites;
    volatile LONG metadataPort;
    char instanceFile[MAX_PATH];
    bool writeResult;
};

static void info_publish_metadata(void* rawContext)
{
    info_metadata_fixture* fixture = (info_metadata_fixture*)rawContext;
    InterlockedExchange(&fixture->metadataPort, (LONG)fixture->port);
    snprintf(fixture->instanceFile, sizeof(fixture->instanceFile), "published-instance.json");
}

static void info_write_metadata(void* rawContext)
{
    info_metadata_fixture* fixture = (info_metadata_fixture*)rawContext;
    InterlockedIncrement(&fixture->metadataWrites);
    snprintf(fixture->instanceFile, sizeof(fixture->instanceFile), "info-instance.json");
}

static void info_clear_metadata(void* rawContext)
{
    info_metadata_fixture* fixture = (info_metadata_fixture*)rawContext;
    InterlockedExchange(&fixture->metadataPort, 0);
    fixture->instanceFile[0] = '\0';
}

static DWORD WINAPI delayed_info_write_thread(LPVOID param)
{
    info_metadata_fixture* fixture = (info_metadata_fixture*)param;
    SetEvent(fixture->accepted);
    WaitForSingleObject(fixture->continueWrite, INFINITE);
    fixture->writeResult = listener_admission_run_metadata(&fixture->admission,
        info_write_metadata, fixture);
    return 0;
}

static int test_info_metadata_action_is_seal_aware()
{
    info_metadata_fixture fixture = {0};
    listener_admission_initialize(&fixture.admission);
    fixture.accepted = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.continueWrite = CreateEventA(NULL, TRUE, FALSE, NULL);
    fixture.listener = create_bound_listener_socket(0, &fixture.port);
    if(!fixture.accepted || !fixture.continueWrite || fixture.listener == INVALID_SOCKET ||
        !listener_admission_publish(&fixture.admission, fixture.listener, true,
            info_publish_metadata, &fixture))
    {
        return 60;
    }
    fixture.listener = INVALID_SOCKET;

    HANDLE worker = CreateThread(NULL, 0, delayed_info_write_thread, &fixture, 0, NULL);
    if(!worker || WaitForSingleObject(fixture.accepted, 1000) != WAIT_OBJECT_0)
        return 61;
    if(!listener_admission_seal_until(&fixture.admission, GetTickCount64() + 500,
        info_clear_metadata, &fixture) || fixture.metadataPort || fixture.instanceFile[0] ||
        !port_can_bind(fixture.port))
    {
        return 62;
    }

    LONG clearedPort = InterlockedCompareExchange(&fixture.metadataPort, 0, 0);
    SetEvent(fixture.continueWrite);
    if(WaitForSingleObject(worker, 1000) != WAIT_OBJECT_0 || fixture.writeResult ||
        fixture.metadataWrites || fixture.metadataPort != clearedPort || fixture.instanceFile[0])
    {
        return 63;
    }

    if(!listener_admission_reset(&fixture.admission))
        return 64;
    fixture.listener = create_bound_listener_socket(fixture.port, NULL);
    if(fixture.listener == INVALID_SOCKET || !listener_admission_publish(&fixture.admission,
        fixture.listener, true, info_publish_metadata, &fixture))
    {
        return 65;
    }
    fixture.listener = INVALID_SOCKET;
    InterlockedExchange(&fixture.metadataWrites, 0);
    if(!listener_admission_run_metadata(&fixture.admission, info_write_metadata, &fixture) ||
        fixture.metadataWrites != 1 || fixture.metadataPort != (LONG)fixture.port ||
        strcmp(fixture.instanceFile, "info-instance.json") != 0)
    {
        return 66;
    }
    if(!listener_admission_seal_until(&fixture.admission, GetTickCount64() + 500,
        info_clear_metadata, &fixture) || !port_can_bind(fixture.port))
    {
        return 67;
    }

    CloseHandle(worker);
    CloseHandle(fixture.accepted);
    CloseHandle(fixture.continueWrite);
    puts("info metadata admission: sealed worker write rejected, normal lifecycle write allowed");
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
    if(coordinatorResult)
        return coordinatorResult;

    int emergencyResult = test_final_commit_miss_emergency_cleanup();
    if(emergencyResult)
        return emergencyResult;
    int listenerResult = test_listener_late_publish_is_sealed();
    if(listenerResult)
        return listenerResult;
    int infoMetadataResult = test_info_metadata_action_is_seal_aware();
    WSACleanup();
    if(infoMetadataResult)
        return infoMetadataResult;

    puts("production transactions and deadline coordinator released broker/job/listener before deadline");
    return 0;
}
