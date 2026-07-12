#include "broker_action_gate.h"

static bool acquire_until(SRWLOCK* lock, ULONGLONG deadline)
{
    for(;;)
    {
        if(GetTickCount64() >= deadline)
            return false;
        if(TryAcquireSRWLockExclusive(lock))
        {
            if(GetTickCount64() < deadline)
                return true;
            ReleaseSRWLockExclusive(lock);
            return false;
        }
        Sleep(1);
    }
}

void broker_action_gate_initialize(broker_action_gate* gate)
{
    if(!gate)
        return;
    InitializeSRWLock(&gate->lock);
    InterlockedExchange(&gate->stopRequested, 0);
    InterlockedExchange(&gate->stopCommitted, 0);
}

bool broker_action_gate_run(broker_action_gate* gate, broker_action_callback callback, void* context)
{
    if(!gate || !callback)
        return false;
    AcquireSRWLockExclusive(&gate->lock);
    if(InterlockedCompareExchange(&gate->stopRequested, 0, 0))
    {
        ReleaseSRWLockExclusive(&gate->lock);
        return false;
    }
    bool result = callback(context);
    ReleaseSRWLockExclusive(&gate->lock);
    return result;
}

bool broker_action_gate_run_cleanup(broker_action_gate* gate, broker_action_callback callback, void* context)
{
    if(!gate || !callback)
        return false;
    AcquireSRWLockExclusive(&gate->lock);
    if(!InterlockedCompareExchange(&gate->stopCommitted, 0, 0))
    {
        ReleaseSRWLockExclusive(&gate->lock);
        return false;
    }
    bool result = callback(context);
    ReleaseSRWLockExclusive(&gate->lock);
    return result;
}

void broker_action_gate_request_stop(broker_action_gate* gate)
{
    if(gate)
        InterlockedExchange(&gate->stopRequested, 1);
}

bool broker_action_gate_commit_stop_until(broker_action_gate* gate, ULONGLONG deadline)
{
    if(!gate)
        return false;
    broker_action_gate_request_stop(gate);
    if(!acquire_until(&gate->lock, deadline))
        return false;
    InterlockedExchange(&gate->stopCommitted, 1);
    ReleaseSRWLockExclusive(&gate->lock);
    return true;
}

void broker_action_gate_commit_stop(broker_action_gate* gate)
{
    if(!gate)
        return;
    broker_action_gate_request_stop(gate);
    AcquireSRWLockExclusive(&gate->lock);
    InterlockedExchange(&gate->stopCommitted, 1);
    ReleaseSRWLockExclusive(&gate->lock);
}

void broker_action_gate_reset(broker_action_gate* gate)
{
    if(!gate)
        return;
    AcquireSRWLockExclusive(&gate->lock);
    InterlockedExchange(&gate->stopCommitted, 0);
    InterlockedExchange(&gate->stopRequested, 0);
    ReleaseSRWLockExclusive(&gate->lock);
}

bool broker_action_gate_stop_requested(const broker_action_gate* gate)
{
    return gate && InterlockedCompareExchange((volatile LONG*)&gate->stopRequested, 0, 0) != 0;
}

bool broker_action_gate_stop_committed(const broker_action_gate* gate)
{
    return gate && InterlockedCompareExchange((volatile LONG*)&gate->stopCommitted, 0, 0) != 0;
}
