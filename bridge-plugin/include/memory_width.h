#ifndef MCP_MEMORY_WIDTH_H
#define MCP_MEMORY_WIDTH_H

#include <stddef.h>

constexpr size_t select_memory_read_width(bool isMemoryOperand, bool isFirstMemoryOperand, size_t sdkMemorySize)
{
    return isMemoryOperand && isFirstMemoryOperand ? sdkMemorySize : 0;
}

#ifdef MCP_MEMORY_WIDTH_SELF_TEST
static_assert(select_memory_read_width(true, true, 8) == 8, "[reg] preserves SDK width without displacement metadata");
static_assert(select_memory_read_width(true, true, 16) == 16, "[base+index*scale] preserves wide SDK width without displacement metadata");
static_assert(select_memory_read_width(true, true, 4) == 4, "RIP-relative operand preserves SDK width");
static_assert(select_memory_read_width(true, true, 2) == 2, "displaced operand preserves SDK width");
static_assert(select_memory_read_width(true, true, 0) == 0, "unknown SDK width remains unavailable");
static_assert(select_memory_read_width(false, true, 8) == 0, "non-memory operand has no memory read width");
static_assert(select_memory_read_width(true, false, 8) == 0, "only the SDK-described first memory operand consumes the width");
#endif

#endif // MCP_MEMORY_WIDTH_H
