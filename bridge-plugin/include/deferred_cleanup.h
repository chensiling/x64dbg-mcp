#ifndef MCP_BRIDGE_DEFERRED_CLEANUP_H
#define MCP_BRIDGE_DEFERRED_CLEANUP_H

typedef void (*deferred_cleanup_phase)(void* context);

struct deferred_cleanup_plan
{
    void* context;
    deferred_cleanup_phase releaseOwnedResources;
    deferred_cleanup_phase drainWorkers;
    deferred_cleanup_phase releaseFinalResources;
};

bool deferred_cleanup_run(const deferred_cleanup_plan* plan);

#endif
