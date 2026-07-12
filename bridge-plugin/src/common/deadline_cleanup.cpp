#include "deadline_cleanup.h"

static ULONGLONG deadline_before(ULONGLONG deadline, DWORD margin, ULONGLONG floor)
{
    if(deadline <= floor || deadline - floor <= margin)
        return floor;
    return deadline - margin;
}

bool deadline_cleanup_run(const deadline_cleanup_plan* plan, deadline_cleanup_result* result)
{
    if(!plan || !result || !plan->commitStopUntil || !plan->tryGracefulUntil ||
        !plan->releaseOwnedResources || !plan->signalOwnedResourcesReleased)
    {
        return false;
    }

    *result = {};
    ULONGLONG now = GetTickCount64();
    ULONGLONG softDeadline = deadline_before(plan->deadline, plan->softFallbackMarginMs, now);
    ULONGLONG commitDeadline = deadline_before(plan->deadline, plan->ownedReleaseReserveMs, softDeadline);

    result->stopCommitted = plan->commitStopUntil(plan->context, softDeadline);
    if(result->stopCommitted)
        result->graceful = plan->tryGracefulUntil(plan->context, softDeadline);
    else
        result->stopCommitted = plan->commitStopUntil(plan->context, commitDeadline);

    if(!result->stopCommitted)
        return false;

    if(!plan->releaseOwnedResources(plan->context))
        return false;
    result->ownedResourcesReleased = true;
    result->releasedAt = GetTickCount64();
    result->withinDeadline = result->releasedAt <= plan->deadline;
    plan->signalOwnedResourcesReleased(plan->context);
    return result->withinDeadline;
}
