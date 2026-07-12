#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <Windows.h>
#include <stdio.h>
#include <string.h>

typedef BOOL (*can_initialize_fn)();
typedef BOOL (*begin_cleanup_fn)(HANDLE, HANDLE, HANDLE, HANDLE, DWORD*);
typedef BOOL (*resource_state_fn)();

static bool port_accepting(DWORD port)
{
    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(client == INVALID_SOCKET)
        return false;
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons((u_short)port);
    bool accepting = connect(client, (sockaddr*)&address, sizeof(address)) == 0;
    closesocket(client);
    return accepting;
}

static int run_fixture_scenario(const char* fixturePath, bool releaseWorker)
{
    HMODULE fixture = LoadLibraryA(fixturePath);
    if(!fixture)
        return 10;
    can_initialize_fn canInitialize = (can_initialize_fn)GetProcAddress(fixture, "fixture_can_initialize");
    begin_cleanup_fn beginCleanup = (begin_cleanup_fn)GetProcAddress(fixture, "fixture_begin_deferred_cleanup");
    resource_state_fn resourcesReleased = (resource_state_fn)GetProcAddress(fixture, "fixture_owned_resources_released");
    resource_state_fn workerRetained = (resource_state_fn)GetProcAddress(fixture, "fixture_worker_is_retained");
    HANDLE begin = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE workerRelease = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE ownedComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE finalComplete = CreateEventA(NULL, TRUE, FALSE, NULL);
    DWORD port = 0;
    if(!canInitialize || !beginCleanup || !resourcesReleased || !workerRetained ||
        !begin || !workerRelease || !ownedComplete || !finalComplete || !canInitialize() ||
        !beginCleanup(begin, workerRelease, ownedComplete, finalComplete, &port) || !port_accepting(port))
    {
        return 11;
    }

    FreeLibrary(fixture);
    HMODULE immediateReload = LoadLibraryA(fixturePath);
    if(!immediateReload)
        return 12;
    can_initialize_fn immediateCanInitialize =
        (can_initialize_fn)GetProcAddress(immediateReload, "fixture_can_initialize");
    if(!immediateCanInitialize || immediateCanInitialize())
        return 13;
    FreeLibrary(immediateReload);

    ULONGLONG started = GetTickCount64();
    SetEvent(begin);
    if(WaitForSingleObject(ownedComplete, 2750) != WAIT_OBJECT_0 ||
        GetTickCount64() - started >= 2750 || !resourcesReleased() || port_accepting(port) ||
        !workerRetained() || WaitForSingleObject(finalComplete, 0) != WAIT_TIMEOUT)
    {
        return 14;
    }

    if(!releaseWorker)
    {
        if(!GetModuleHandleA("deferred_unload_fixture.dll") || canInitialize())
            return 15;
        puts("deferred unload nonreturn: owned broker/job/watchdog/listener released; module retained without thread termination");
        return 0;
    }

    SetEvent(workerRelease);
    if(WaitForSingleObject(finalComplete, 3000) != WAIT_OBJECT_0)
        return 16;
    CloseHandle(begin);
    CloseHandle(workerRelease);
    CloseHandle(ownedComplete);
    CloseHandle(finalComplete);
    ULONGLONG unloadDeadline = GetTickCount64() + 3000;
    while(GetModuleHandleA("deferred_unload_fixture.dll") && GetTickCount64() < unloadDeadline)
        Sleep(5);
    if(GetModuleHandleA("deferred_unload_fixture.dll"))
        return 17;

    HMODULE freshReload = LoadLibraryA(fixturePath);
    if(!freshReload)
        return 18;
    canInitialize = (can_initialize_fn)GetProcAddress(freshReload, "fixture_can_initialize");
    if(!canInitialize || !canInitialize())
        return 19;
    FreeLibrary(freshReload);
    puts("deferred unload released: exact owned resources cleared, final unload completed, fresh reload succeeded");
    return 0;
}

int main(int argc, char** argv)
{
    if(argc < 2 || argc > 3)
        return 1;
    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 2;
    if(argc == 3 && strcmp(argv[1], "--nonreturn") == 0)
    {
        int result = run_fixture_scenario(argv[2], false);
        WSACleanup();
        return result;
    }

    int releasedResult = run_fixture_scenario(argv[1], true);
    if(releasedResult != 0)
        return releasedResult;

    char executable[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, executable, MAX_PATH);
    char command[2 * MAX_PATH] = {0};
    snprintf(command, sizeof(command), "\"%s\" --nonreturn \"%s\"", executable, argv[1]);
    STARTUPINFOA startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    if(!CreateProcessA(NULL, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &startup, &process))
        return 20;
    CloseHandle(process.hThread);
    if(WaitForSingleObject(process.hProcess, 10000) != WAIT_OBJECT_0)
        return 21;
    DWORD exitCode = 0;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hProcess);
    WSACleanup();
    if(exitCode != 0)
        return 22;
    puts("deferred unload: released and nonreturning production primitive scenarios passed");
    return 0;
}
