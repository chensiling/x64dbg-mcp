#ifndef MCP_BRIDGE_BROKER_ACTION_TRANSACTIONS_H
#define MCP_BRIDGE_BROKER_ACTION_TRANSACTIONS_H

#include "broker_action_gate.h"

typedef bool (*broker_transaction_step)(void* context);
typedef void (*broker_transaction_rollback)(void* context);

struct broker_launch_transaction
{
    void* context;
    broker_transaction_step create;
    broker_transaction_step publishEmergency;
    broker_transaction_step assignJob;
    broker_transaction_step resume;
    broker_transaction_step publish;
    broker_transaction_rollback rollback;
};

enum broker_retained_decision
{
    BROKER_RETAINED_KEEP,
    BROKER_RETAINED_CLOSE,
    BROKER_RETAINED_TERMINATE_CLOSE,
    BROKER_RETAINED_FAIL,
};

typedef broker_retained_decision (*broker_retained_probe)(void* context);

struct broker_retained_transaction
{
    void* context;
    broker_retained_probe probe;
    broker_transaction_step terminate;
    broker_transaction_step close;
    broker_transaction_step replace;
};

bool broker_run_launch_transaction(broker_action_gate* gate, const broker_launch_transaction* transaction);
bool broker_run_retained_transaction(broker_action_gate* gate, const broker_retained_transaction* transaction);
bool broker_run_shutdown_transaction(broker_action_gate* gate, broker_transaction_step shutdown, void* context);
void broker_request_stop_transaction(broker_action_gate* gate);
bool broker_commit_stop_transaction_until(broker_action_gate* gate, ULONGLONG deadline);
void broker_commit_stop_transaction(broker_action_gate* gate);
void broker_reset_stop_transaction(broker_action_gate* gate);

#endif
