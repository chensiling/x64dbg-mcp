#include "module_lifetime.h"

bool retain_module_for_address(const void* address, HMODULE* outModule)
{
    if(!address || !outModule)
        return false;
    *outModule = NULL;
    return GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS,
        (LPCSTR)address, outModule) != FALSE;
}

__declspec(noreturn) void release_module_and_exit_thread(HMODULE module, DWORD exitCode)
{
    FreeLibraryAndExitThread(module, exitCode);
}
