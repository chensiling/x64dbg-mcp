#ifndef MCP_BRIDGE_LIFECYCLE_GATE_H
#define MCP_BRIDGE_LIFECYCLE_GATE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

DWORD lifecycle_deadline_remaining(ULONGLONG deadline);
bool lifecycle_wait_handle_until(HANDLE handle, ULONGLONG deadline);
bool lifecycle_acquire_lock_until(SRWLOCK* lock, ULONGLONG deadline);
bool lifecycle_stop_requested(HANDLE stopEvent);
bool lifecycle_try_begin_operation(volatile LONG* activeOperation, volatile LONG* unloading);
void lifecycle_end_operation(volatile LONG* activeOperation);
bool lifecycle_wait_operation_until(volatile LONG* activeOperation, ULONGLONG deadline);
void lifecycle_wait_operation(volatile LONG* activeOperation);
bool lifecycle_transition_runtime_conflict(volatile LONG* mcpRunning, volatile LONG* bridgeRunning,
    volatile LONG* sessionRegistered, HANDLE stopEvent, volatile LONG* notificationGate);

#endif
