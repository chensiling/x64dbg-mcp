#ifndef MCP_BRIDGE_BROKER_ACTION_GATE_H
#define MCP_BRIDGE_BROKER_ACTION_GATE_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

struct broker_action_gate
{
    SRWLOCK lock;
    volatile LONG stopRequested;
    volatile LONG stopCommitted;
};

typedef bool (*broker_action_callback)(void* context);

void broker_action_gate_initialize(broker_action_gate* gate);
bool broker_action_gate_run(broker_action_gate* gate, broker_action_callback callback, void* context);
bool broker_action_gate_run_cleanup(broker_action_gate* gate, broker_action_callback callback, void* context);
void broker_action_gate_request_stop(broker_action_gate* gate);
bool broker_action_gate_commit_stop_until(broker_action_gate* gate, ULONGLONG deadline);
void broker_action_gate_commit_stop(broker_action_gate* gate);
void broker_action_gate_reset(broker_action_gate* gate);
bool broker_action_gate_stop_requested(const broker_action_gate* gate);
bool broker_action_gate_stop_committed(const broker_action_gate* gate);

#endif
