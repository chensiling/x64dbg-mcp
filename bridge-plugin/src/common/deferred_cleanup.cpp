#include "deferred_cleanup.h"

bool deferred_cleanup_run(const deferred_cleanup_plan* plan)
{
    if(!plan || !plan->releaseOwnedResources || !plan->drainWorkers || !plan->releaseFinalResources)
        return false;
    plan->releaseOwnedResources(plan->context);
    plan->drainWorkers(plan->context);
    plan->releaseFinalResources(plan->context);
    return true;
}
