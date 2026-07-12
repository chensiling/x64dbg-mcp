#include "module_lifetime.h"

static volatile LONG g_unloading = 0;

struct cleanup_context
{
    HANDLE release;
    HANDLE complete;
    HMODULE moduleReference;
};

static DWORD WINAPI slow_cleanup_thread(LPVOID param)
{
    cleanup_context* context = (cleanup_context*)param;
    WaitForSingleObject(context->release, INFINITE);
    SetEvent(context->complete);
    HMODULE moduleReference = context->moduleReference;
    HeapFree(GetProcessHeap(), 0, context);
    release_module_and_exit_thread(moduleReference, 0);
}

extern "C" __declspec(dllexport) BOOL fixture_can_initialize()
{
    return InterlockedCompareExchange(&g_unloading, 0, 0) == 0;
}

extern "C" __declspec(dllexport) BOOL fixture_begin_slow_cleanup(HANDLE release, HANDLE complete)
{
    if(!release || !complete || InterlockedCompareExchange(&g_unloading, 1, 0) != 0)
        return FALSE;
    cleanup_context* context = (cleanup_context*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(cleanup_context));
    if(!context || !retain_module_for_address((const void*)&slow_cleanup_thread, &context->moduleReference))
    {
        if(context)
            HeapFree(GetProcessHeap(), 0, context);
        InterlockedExchange(&g_unloading, 0);
        return FALSE;
    }
    context->release = release;
    context->complete = complete;
    HANDLE thread = CreateThread(NULL, 0, slow_cleanup_thread, context, 0, NULL);
    if(!thread)
    {
        FreeLibrary(context->moduleReference);
        HeapFree(GetProcessHeap(), 0, context);
        InterlockedExchange(&g_unloading, 0);
        return FALSE;
    }
    CloseHandle(thread);
    return TRUE;
}

BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID reserved)
{
    (void)module;
    (void)reserved;
    if(reason == DLL_PROCESS_ATTACH)
        InterlockedExchange(&g_unloading, 0);
    return TRUE;
}
