#ifndef MCP_BRIDGE_DEADLINE_CLEANUP_H
#define MCP_BRIDGE_DEADLINE_CLEANUP_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <Windows.h>

typedef bool (*deadline_cleanup_until_step)(void* context, ULONGLONG deadline);
typedef bool (*deadline_cleanup_owned_step)(void* context);
typedef void (*deadline_cleanup_step)(void* context);

struct deadline_cleanup_plan
{
    void* context;
    ULONGLONG deadline;
    DWORD softFallbackMarginMs;
    DWORD ownedReleaseReserveMs;
    deadline_cleanup_until_step commitStopUntil;
    deadline_cleanup_until_step tryGracefulUntil;
    deadline_cleanup_owned_step releaseOwnedResources;
    deadline_cleanup_step signalOwnedResourcesReleased;
};

struct deadline_cleanup_result
{
    bool stopCommitted;
    bool graceful;
    bool ownedResourcesReleased;
    bool withinDeadline;
    ULONGLONG releasedAt;
};

bool deadline_cleanup_run(const deadline_cleanup_plan* plan, deadline_cleanup_result* result);

#endif
