#include <Windows.h>
#include <stdio.h>

typedef BOOL (*can_initialize_fn)();
typedef BOOL (*begin_cleanup_fn)(HANDLE, HANDLE);

int main(int argc, char** argv)
{
    if(argc != 2)
        return 1;
    DWORD baselineHandles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &baselineHandles);

    HMODULE fixture = LoadLibraryA(argv[1]);
    if(!fixture)
        return 2;
    can_initialize_fn canInitialize = (can_initialize_fn)GetProcAddress(fixture, "fixture_can_initialize");
    begin_cleanup_fn beginCleanup = (begin_cleanup_fn)GetProcAddress(fixture, "fixture_begin_slow_cleanup");
    HANDLE release = CreateEventA(NULL, TRUE, FALSE, NULL);
    HANDLE complete = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!canInitialize || !beginCleanup || !release || !complete || !canInitialize() ||
        !beginCleanup(release, complete))
    {
        return 3;
    }

    FreeLibrary(fixture);
    if(!GetModuleHandleA("deferred_unload_fixture.dll"))
        return 4;
    HMODULE immediateReload = LoadLibraryA(argv[1]);
    if(!immediateReload)
        return 5;
    canInitialize = (can_initialize_fn)GetProcAddress(immediateReload, "fixture_can_initialize");
    if(!canInitialize || canInitialize())
        return 6;
    FreeLibrary(immediateReload);

    SetEvent(release);
    if(WaitForSingleObject(complete, 3000) != WAIT_OBJECT_0)
        return 7;
    CloseHandle(release);
    CloseHandle(complete);
    ULONGLONG deadline = GetTickCount64() + 3000;
    while(GetModuleHandleA("deferred_unload_fixture.dll") && GetTickCount64() < deadline)
        Sleep(5);
    if(GetModuleHandleA("deferred_unload_fixture.dll"))
        return 8;

    HMODULE freshReload = LoadLibraryA(argv[1]);
    if(!freshReload)
        return 9;
    canInitialize = (can_initialize_fn)GetProcAddress(freshReload, "fixture_can_initialize");
    if(!canInitialize || !canInitialize())
        return 10;
    FreeLibrary(freshReload);

    Sleep(20);
    DWORD finalHandles = 0;
    GetProcessHandleCount(GetCurrentProcess(), &finalHandles);
    if(finalHandles != baselineHandles)
        return 11;
    puts("deferred unload: reload rejected while draining and fresh after final module release");
    return 0;
}
