#ifndef MCP_BRIDGE_EMERGENCY_HANDLE_H
#define MCP_BRIDGE_EMERGENCY_HANDLE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

struct emergency_handle
{
    PVOID volatile value;
};

enum emergency_handle_retract_result
{
    EMERGENCY_HANDLE_RETRACTED,
    EMERGENCY_HANDLE_SEALED,
    EMERGENCY_HANDLE_MISMATCH,
};

void emergency_handle_initialize(emergency_handle* owner);
bool emergency_handle_publish(emergency_handle* owner, HANDLE handle);
HANDLE emergency_handle_seal_take(emergency_handle* owner);
emergency_handle_retract_result emergency_handle_retract(emergency_handle* owner, HANDLE expected);
bool emergency_handle_reset(emergency_handle* owner);
bool emergency_handle_is_sealed(const emergency_handle* owner);

#endif
