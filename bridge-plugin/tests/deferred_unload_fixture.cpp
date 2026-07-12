#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <Windows.h>
#include <stdio.h>
#include "deferred_cleanup.h"
#include "module_lifetime.h"

static volatile LONG g_unloading = 0;
static volatile LONG g_wsaActive = 0;
static volatile LONG g_brokerExited = 0;
static HANDLE g_job = NULL;
static HANDLE g_broker = NULL;
static HANDLE g_watchdog = NULL;
static HANDLE g_watchdogStop = NULL;
static HANDLE g_worker = NULL;
static SOCKET g_listener = INVALID_SOCKET;
static DWORD g_listenerPort = 0;

struct cleanup_context
{
    HANDLE beginCleanup;
    HANDLE workerRelease;
    HANDLE ownedComplete;
    HANDLE finalComplete;
    HMODULE moduleReference;
};

static cleanup_context g_cleanup = {0};

static DWORD WINAPI watchdog_thread(LPVOID param)
{
    WaitForSingleObject((HANDLE)param, INFINITE);
    return 0;
}

static DWORD WINAPI worker_thread(LPVOID param)
{
    WaitForSingleObject((HANDLE)param, INFINITE);
    return 0;
}

static bool create_listener()
{
    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return false;
    InterlockedExchange(&g_wsaActive, 1);
    g_listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(g_listener == INVALID_SOCKET)
        return false;
    BOOL exclusive = TRUE;
    setsockopt(g_listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if(bind(g_listener, (sockaddr*)&address, sizeof(address)) != 0 || listen(g_listener, 1) != 0)
        return false;
    int addressSize = sizeof(address);
    if(getsockname(g_listener, (sockaddr*)&address, &addressSize) != 0)
        return false;
    g_listenerPort = ntohs(address.sin_port);
    return true;
}

static bool create_broker_child()
{
    g_job = CreateJobObjectA(NULL, NULL);
    if(!g_job)
        return false;
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(g_job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
        return false;

    char systemDirectory[MAX_PATH] = {0};
    if(!GetSystemDirectoryA(systemDirectory, MAX_PATH))
        return false;
    char command[2 * MAX_PATH] = {0};
    snprintf(command, sizeof(command), "\"%s\\cmd.exe\" /d /c ping -n 30 127.0.0.1 >nul", systemDirectory);
    STARTUPINFOA startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    if(!CreateProcessA(NULL, command, NULL, NULL, FALSE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED, NULL, NULL, &startup, &process))
    {
        return false;
    }
    if(!AssignProcessToJobObject(g_job, process.hProcess) || ResumeThread(process.hThread) == (DWORD)-1)
    {
        TerminateProcess(process.hProcess, 1);
        WaitForSingleObject(process.hProcess, 1000);
        CloseHandle(process.hThread);
        CloseHandle(process.hProcess);
        return false;
    }
    CloseHandle(process.hThread);
    g_broker = process.hProcess;
    return true;
}

static void release_owned_resources(void* context)
{
    cleanup_context* cleanup = (cleanup_context*)context;
    SetEvent(g_watchdogStop);
    WaitForSingleObject(g_watchdog, 1000);
    CloseHandle(g_watchdog);
    g_watchdog = NULL;
    CloseHandle(g_watchdogStop);
    g_watchdogStop = NULL;

    closesocket(g_listener);
    g_listener = INVALID_SOCKET;
    CloseHandle(g_job);
    g_job = NULL;
    if(WaitForSingleObject(g_broker, 1000) == WAIT_OBJECT_0)
        InterlockedExchange(&g_brokerExited, 1);
    CloseHandle(g_broker);
    g_broker = NULL;
    if(InterlockedExchange(&g_wsaActive, 0))
        WSACleanup();
    SetEvent(cleanup->ownedComplete);
}

static void drain_worker(void* context)
{
    (void)context;
    WaitForSingleObject(g_worker, INFINITE);
    CloseHandle(g_worker);
    g_worker = NULL;
}

static void release_final_resources(void* context)
{
    cleanup_context* cleanup = (cleanup_context*)context;
    SetEvent(cleanup->finalComplete);
}

static DWORD WINAPI cleanup_coordinator(LPVOID param)
{
    cleanup_context* cleanup = (cleanup_context*)param;
    WaitForSingleObject(cleanup->beginCleanup, INFINITE);
    deferred_cleanup_plan plan = {
        cleanup,
        release_owned_resources,
        drain_worker,
        release_final_resources,
    };
    deferred_cleanup_run(&plan);
    release_module_and_exit_thread(cleanup->moduleReference, 0);
}

static void cleanup_setup_failure()
{
    if(g_worker)
    {
        SetEvent(g_cleanup.workerRelease);
        WaitForSingleObject(g_worker, 1000);
        CloseHandle(g_worker);
        g_worker = NULL;
    }
    if(g_watchdogStop)
        SetEvent(g_watchdogStop);
    if(g_watchdog)
    {
        WaitForSingleObject(g_watchdog, 1000);
        CloseHandle(g_watchdog);
        g_watchdog = NULL;
    }
    if(g_watchdogStop)
    {
        CloseHandle(g_watchdogStop);
        g_watchdogStop = NULL;
    }
    if(g_listener != INVALID_SOCKET)
    {
        closesocket(g_listener);
        g_listener = INVALID_SOCKET;
    }
    if(g_job)
    {
        CloseHandle(g_job);
        g_job = NULL;
    }
    if(g_broker)
    {
        WaitForSingleObject(g_broker, 1000);
        CloseHandle(g_broker);
        g_broker = NULL;
    }
    if(InterlockedExchange(&g_wsaActive, 0))
        WSACleanup();
    InterlockedExchange(&g_unloading, 0);
}

extern "C" __declspec(dllexport) BOOL fixture_can_initialize()
{
    return InterlockedCompareExchange(&g_unloading, 0, 0) == 0;
}

extern "C" __declspec(dllexport) BOOL fixture_begin_deferred_cleanup(
    HANDLE beginCleanup, HANDLE workerRelease, HANDLE ownedComplete, HANDLE finalComplete, DWORD* outPort)
{
    if(!beginCleanup || !workerRelease || !ownedComplete || !finalComplete || !outPort ||
        InterlockedCompareExchange(&g_unloading, 1, 0) != 0)
    {
        return FALSE;
    }
    g_cleanup.beginCleanup = beginCleanup;
    g_cleanup.workerRelease = workerRelease;
    g_cleanup.ownedComplete = ownedComplete;
    g_cleanup.finalComplete = finalComplete;
    g_watchdogStop = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!g_watchdogStop || !create_listener() || !create_broker_child())
    {
        cleanup_setup_failure();
        return FALSE;
    }
    g_watchdog = CreateThread(NULL, 0, watchdog_thread, g_watchdogStop, 0, NULL);
    g_worker = CreateThread(NULL, 0, worker_thread, workerRelease, 0, NULL);
    if(!g_watchdog || !g_worker ||
        !retain_module_for_address((const void*)&cleanup_coordinator, &g_cleanup.moduleReference))
    {
        cleanup_setup_failure();
        return FALSE;
    }
    HANDLE coordinator = CreateThread(NULL, 0, cleanup_coordinator, &g_cleanup, 0, NULL);
    if(!coordinator)
    {
        FreeLibrary(g_cleanup.moduleReference);
        g_cleanup.moduleReference = NULL;
        cleanup_setup_failure();
        return FALSE;
    }
    CloseHandle(coordinator);
    *outPort = g_listenerPort;
    return TRUE;
}

extern "C" __declspec(dllexport) BOOL fixture_owned_resources_released()
{
    return g_job == NULL && g_broker == NULL && g_watchdog == NULL && g_watchdogStop == NULL &&
        g_listener == INVALID_SOCKET && !InterlockedCompareExchange(&g_wsaActive, 0, 0) &&
        InterlockedCompareExchange(&g_brokerExited, 0, 0) != 0;
}

extern "C" __declspec(dllexport) BOOL fixture_worker_is_retained()
{
    return g_worker && WaitForSingleObject(g_worker, 0) == WAIT_TIMEOUT;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
    (void)module;
    (void)reserved;
    if(reason == DLL_PROCESS_ATTACH)
    {
        InterlockedExchange(&g_unloading, 0);
        g_listener = INVALID_SOCKET;
    }
    return TRUE;
}
