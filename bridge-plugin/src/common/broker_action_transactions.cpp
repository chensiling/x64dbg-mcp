#include "broker_action_transactions.h"

struct launch_run_context
{
    broker_action_gate* gate;
    const broker_launch_transaction* transaction;
};

static bool run_launch(void* rawContext)
{
    launch_run_context* run = (launch_run_context*)rawContext;
    const broker_launch_transaction* transaction = run->transaction;
    if(!transaction->create(transaction->context))
        return false;

    if(!transaction->publishEmergency(transaction->context))
    {
        transaction->rollback(transaction->context);
        return false;
    }
    if(broker_action_gate_stop_requested(run->gate) || !transaction->assignJob(transaction->context))
    {
        transaction->rollback(transaction->context);
        return false;
    }
    if(broker_action_gate_stop_requested(run->gate) || !transaction->resume(transaction->context))
    {
        transaction->rollback(transaction->context);
        return false;
    }
    if(broker_action_gate_stop_requested(run->gate) || !transaction->publish(transaction->context))
    {
        transaction->rollback(transaction->context);
        return false;
    }
    return true;
}

bool broker_run_launch_transaction(broker_action_gate* gate, const broker_launch_transaction* transaction)
{
    if(!gate || !transaction || !transaction->create || !transaction->publishEmergency || !transaction->assignJob ||
        !transaction->resume || !transaction->publish || !transaction->rollback)
    {
        return false;
    }
    launch_run_context context = {gate, transaction};
    return broker_action_gate_run(gate, run_launch, &context);
}

struct retained_run_context
{
    broker_action_gate* gate;
    const broker_retained_transaction* transaction;
};

static bool run_retained(void* rawContext)
{
    retained_run_context* run = (retained_run_context*)rawContext;
    const broker_retained_transaction* transaction = run->transaction;
    broker_retained_decision decision = transaction->probe(transaction->context);
    if(decision == BROKER_RETAINED_KEEP)
        return true;
    if(decision == BROKER_RETAINED_FAIL || broker_action_gate_stop_requested(run->gate))
        return false;
    if(decision == BROKER_RETAINED_TERMINATE_CLOSE &&
        (!transaction->terminate || !transaction->terminate(transaction->context)))
    {
        return false;
    }
    if(!transaction->close(transaction->context))
        return false;
    return !transaction->replace || transaction->replace(transaction->context);
}

bool broker_run_retained_transaction(broker_action_gate* gate, const broker_retained_transaction* transaction)
{
    if(!gate || !transaction || !transaction->probe || !transaction->close)
        return false;
    retained_run_context context = {gate, transaction};
    return broker_action_gate_run(gate, run_retained, &context);
}

bool broker_run_shutdown_transaction(broker_action_gate* gate, broker_transaction_step shutdown, void* context)
{
    return gate && shutdown && broker_action_gate_run_cleanup(gate, shutdown, context);
}

void broker_request_stop_transaction(broker_action_gate* gate)
{
    broker_action_gate_request_stop(gate);
}

bool broker_commit_stop_transaction_until(broker_action_gate* gate, ULONGLONG deadline)
{
    return broker_action_gate_commit_stop_until(gate, deadline);
}

void broker_commit_stop_transaction(broker_action_gate* gate)
{
    broker_action_gate_commit_stop(gate);
}

void broker_reset_stop_transaction(broker_action_gate* gate)
{
    broker_action_gate_reset(gate);
}
