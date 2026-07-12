#ifndef MCP_BRIDGE_LISTENER_ADMISSION_H
#define MCP_BRIDGE_LISTENER_ADMISSION_H

#include "owned_listener.h"

typedef void (*listener_metadata_callback)(void* context);

struct listener_admission
{
    SRWLOCK metadataLock;
    owned_listener listener;
    volatile LONG metadataSealed;
    volatile LONG publishers;
};

void listener_admission_initialize(listener_admission* admission);
bool listener_admission_begin_publish(listener_admission* admission);
bool listener_admission_finish_publish(listener_admission* admission, SOCKET listener, bool accepting,
    listener_metadata_callback publishMetadata, void* context);
void listener_admission_cancel_publish(listener_admission* admission);
bool listener_admission_publish(listener_admission* admission, SOCKET listener, bool accepting,
    listener_metadata_callback publishMetadata, void* context);
bool listener_admission_run_metadata(listener_admission* admission,
    listener_metadata_callback action, void* context);
bool listener_admission_seal(listener_admission* admission);
bool listener_admission_clear_metadata_until(listener_admission* admission, ULONGLONG deadline,
    listener_metadata_callback clearMetadata, void* context);
bool listener_admission_seal_until(listener_admission* admission, ULONGLONG deadline,
    listener_metadata_callback clearMetadata, void* context);
bool listener_admission_close_if(listener_admission* admission, SOCKET expected);
bool listener_admission_reset(listener_admission* admission);
owned_listener_state listener_admission_state(const listener_admission* admission);

#endif
