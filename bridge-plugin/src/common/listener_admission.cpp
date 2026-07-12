#include "listener_admission.h"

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

void listener_admission_initialize(listener_admission* admission)
{
    if(!admission)
        return;
    InitializeSRWLock(&admission->metadataLock);
    owned_listener_initialize(&admission->listener);
    InterlockedExchange(&admission->metadataSealed, 0);
    InterlockedExchange(&admission->publishers, 0);
}

bool listener_admission_begin_publish(listener_admission* admission)
{
    if(!admission || InterlockedCompareExchange(&admission->metadataSealed, 0, 0))
        return false;
    InterlockedIncrement(&admission->publishers);
    if(InterlockedCompareExchange(&admission->metadataSealed, 0, 0))
    {
        InterlockedDecrement(&admission->publishers);
        return false;
    }
    return true;
}

bool listener_admission_finish_publish(listener_admission* admission, SOCKET listener, bool accepting,
    listener_metadata_callback publishMetadata, void* context)
{
    if(!admission)
        return false;
    if(listener == INVALID_SOCKET || !publishMetadata)
    {
        if(listener != INVALID_SOCKET)
            closesocket(listener);
        InterlockedDecrement(&admission->publishers);
        return false;
    }
    AcquireSRWLockExclusive(&admission->metadataLock);
    bool allowed = accepting && !InterlockedCompareExchange(&admission->metadataSealed, 0, 0);
    bool published = allowed && owned_listener_publish(&admission->listener, listener);
    if(published)
        publishMetadata(context);
    else if(allowed)
        listener = INVALID_SOCKET;
    ReleaseSRWLockExclusive(&admission->metadataLock);
    if(!allowed)
        closesocket(listener);
    InterlockedDecrement(&admission->publishers);
    return published;
}

void listener_admission_cancel_publish(listener_admission* admission)
{
    if(admission)
        InterlockedDecrement(&admission->publishers);
}

bool listener_admission_publish(listener_admission* admission, SOCKET listener, bool accepting,
    listener_metadata_callback publishMetadata, void* context)
{
    if(!listener_admission_begin_publish(admission))
    {
        if(listener != INVALID_SOCKET)
            closesocket(listener);
        return false;
    }
    return listener_admission_finish_publish(admission, listener, accepting, publishMetadata, context);
}

bool listener_admission_run_metadata(listener_admission* admission,
    listener_metadata_callback action, void* context)
{
    if(!admission || !action || !listener_admission_begin_publish(admission))
        return false;

    AcquireSRWLockExclusive(&admission->metadataLock);
    owned_listener_state state = owned_listener_get_state(&admission->listener);
    bool allowed = !InterlockedCompareExchange(&admission->metadataSealed, 0, 0) &&
        (state == OWNED_LISTENER_EMPTY || state == OWNED_LISTENER_HANDLE);
    if(allowed)
        action(context);
    ReleaseSRWLockExclusive(&admission->metadataLock);
    listener_admission_cancel_publish(admission);
    return allowed;
}

bool listener_admission_seal(listener_admission* admission)
{
    if(!admission)
        return false;
    InterlockedExchange(&admission->metadataSealed, 1);
    return owned_listener_seal_close(&admission->listener);
}

bool listener_admission_clear_metadata_until(listener_admission* admission, ULONGLONG deadline,
    listener_metadata_callback clearMetadata, void* context)
{
    if(!admission || !clearMetadata)
        return false;
    while(InterlockedCompareExchange(&admission->publishers, 0, 0))
    {
        if(GetTickCount64() >= deadline)
            return false;
        Sleep(1);
    }
    if(!acquire_until(&admission->metadataLock, deadline))
        return false;
    clearMetadata(context);
    ReleaseSRWLockExclusive(&admission->metadataLock);
    return true;
}

bool listener_admission_seal_until(listener_admission* admission, ULONGLONG deadline,
    listener_metadata_callback clearMetadata, void* context)
{
    bool listenerClosed = listener_admission_seal(admission);
    bool metadataCleared = listener_admission_clear_metadata_until(admission, deadline,
        clearMetadata, context);
    return listenerClosed && metadataCleared;
}

bool listener_admission_close_if(listener_admission* admission, SOCKET expected)
{
    return admission && owned_listener_close_if(&admission->listener, expected);
}

bool listener_admission_reset(listener_admission* admission)
{
    if(!admission || InterlockedCompareExchange(&admission->publishers, 0, 0))
        return false;
    AcquireSRWLockExclusive(&admission->metadataLock);
    bool reset = owned_listener_reset(&admission->listener);
    if(reset)
        InterlockedExchange(&admission->metadataSealed, 0);
    ReleaseSRWLockExclusive(&admission->metadataLock);
    return reset;
}

owned_listener_state listener_admission_state(const listener_admission* admission)
{
    return admission ? owned_listener_get_state(&admission->listener) : OWNED_LISTENER_SEALED;
}
