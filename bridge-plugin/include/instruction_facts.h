#ifndef MCP_INSTRUCTION_FACTS_H
#define MCP_INSTRUCTION_FACTS_H

#include <stddef.h>
#include <stdint.h>

struct instruction_token_span
{
    const char* begin;
    size_t length;
};

struct instruction_text_parts
{
    instruction_token_span prefixes[8];
    size_t prefixCount;
    instruction_token_span mnemonic;
};

constexpr char instruction_ascii_lower(char value)
{
    return value >= 'A' && value <= 'Z' ? char(value - 'A' + 'a') : value;
}

constexpr bool instruction_token_equals(instruction_token_span token, const char* expected)
{
    if(!expected)
        return false;
    size_t i = 0;
    for(; i < token.length && expected[i]; i++)
    {
        if(instruction_ascii_lower(token.begin[i]) != instruction_ascii_lower(expected[i]))
            return false;
    }
    return i == token.length && expected[i] == '\0';
}

constexpr bool instruction_token_starts_with(instruction_token_span token, const char* expected)
{
    if(!expected)
        return false;
    size_t i = 0;
    for(; expected[i]; i++)
    {
        if(i >= token.length || instruction_ascii_lower(token.begin[i]) != instruction_ascii_lower(expected[i]))
            return false;
    }
    return true;
}

constexpr bool is_instruction_prefix(instruction_token_span token)
{
    return instruction_token_equals(token, "lock") ||
           instruction_token_equals(token, "rep") ||
           instruction_token_equals(token, "repe") ||
           instruction_token_equals(token, "repz") ||
           instruction_token_equals(token, "repne") ||
           instruction_token_equals(token, "repnz") ||
           instruction_token_equals(token, "bnd") ||
           instruction_token_equals(token, "xacquire") ||
           instruction_token_equals(token, "xrelease") ||
           instruction_token_equals(token, "notrack") ||
           instruction_token_equals(token, "data16") ||
           instruction_token_equals(token, "data32") ||
           instruction_token_equals(token, "addr16") ||
           instruction_token_equals(token, "addr32") ||
           instruction_token_starts_with(token, "rex.");
}

constexpr instruction_text_parts parse_instruction_text(const char* instruction)
{
    instruction_text_parts parts = {};
    if(!instruction)
        return parts;

    size_t cursor = 0;
    while(instruction[cursor])
    {
        while(instruction[cursor] == ' ' || instruction[cursor] == '\t')
            cursor++;
        if(!instruction[cursor])
            break;

        size_t start = cursor;
        while(instruction[cursor] && instruction[cursor] != ' ' && instruction[cursor] != '\t')
            cursor++;
        instruction_token_span token = {instruction + start, cursor - start};
        if(is_instruction_prefix(token) && parts.prefixCount < sizeof(parts.prefixes) / sizeof(parts.prefixes[0]))
        {
            parts.prefixes[parts.prefixCount++] = token;
            continue;
        }
        parts.mnemonic = token;
        break;
    }
    return parts;
}

constexpr bool can_publish_memory_scalar(size_t width, bool readSucceeded, size_t scalarCapacity)
{
    return readSucceeded && width > 0 && width <= scalarCapacity;
}

#ifdef MCP_INSTRUCTION_FACTS_SELF_TEST
constexpr instruction_text_parts lockParts = parse_instruction_text("lock xadd qword ptr [rax], rbx");
constexpr instruction_text_parts repParts = parse_instruction_text("rep movsb");
constexpr instruction_text_parts repneParts = parse_instruction_text("REPNE scasb");
constexpr instruction_text_parts rexParts = parse_instruction_text("rex.w add rax, rbx");
constexpr instruction_text_parts plainParts = parse_instruction_text("call 0x1234");
static_assert(lockParts.prefixCount == 1 && instruction_token_equals(lockParts.mnemonic, "xadd"), "lock is a prefix");
static_assert(repParts.prefixCount == 1 && instruction_token_equals(repParts.mnemonic, "movsb"), "rep is a prefix");
static_assert(repneParts.prefixCount == 1 && instruction_token_equals(repneParts.mnemonic, "scasb"), "repne is a prefix");
static_assert(rexParts.prefixCount == 1 && instruction_token_equals(rexParts.mnemonic, "add"), "rex is a prefix");
static_assert(plainParts.prefixCount == 0 && instruction_token_equals(plainParts.mnemonic, "call"), "plain opcode remains mnemonic");
static_assert(can_publish_memory_scalar(8, true, 8), "verified qword can publish scalar");
static_assert(!can_publish_memory_scalar(8, false, 8), "failed read cannot publish scalar");
static_assert(!can_publish_memory_scalar(16, true, 8), "wide read cannot publish scalar");
#endif

#endif // MCP_INSTRUCTION_FACTS_H
