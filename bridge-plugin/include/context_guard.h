#ifndef MCP_CONTEXT_GUARD_H
#define MCP_CONTEXT_GUARD_H

#include <stdint.h>

struct debug_context_guard
{
    uint64_t targetGeneration;
    uint64_t identityRevision;
    uint64_t eventSequence;
    bool targetActive;
};

constexpr bool debug_context_guard_matches(debug_context_guard before, debug_context_guard after)
{
    return before.targetGeneration == after.targetGeneration &&
           before.identityRevision == after.identityRevision &&
           before.eventSequence == after.eventSequence &&
           before.targetActive == after.targetActive;
}

#ifdef MCP_CONTEXT_GUARD_SELF_TEST
constexpr debug_context_guard stableGuard = {4, 7, 11, true};
static_assert(debug_context_guard_matches(stableGuard, {4, 7, 11, true}), "stable context must match");
static_assert(!debug_context_guard_matches(stableGuard, {5, 7, 11, true}), "generation change must invalidate sample");
static_assert(!debug_context_guard_matches(stableGuard, {4, 8, 11, true}), "identity change must invalidate sample");
static_assert(!debug_context_guard_matches(stableGuard, {4, 7, 12, true}), "event change must invalidate sample");
static_assert(!debug_context_guard_matches(stableGuard, {4, 7, 11, false}), "active-state change must invalidate sample");
#endif

#endif // MCP_CONTEXT_GUARD_H
