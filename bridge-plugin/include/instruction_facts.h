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

// ---------------------------------------------------------------------------
// Operand text splitting and classification
// ---------------------------------------------------------------------------

constexpr size_t instruction_text_length(const char* text)
{
    size_t length = 0;
    if(!text)
        return 0;
    while(text[length])
        length++;
    return length;
}

constexpr instruction_token_span instruction_span(const char* text)
{
    return instruction_token_span{text, instruction_text_length(text)};
}

constexpr instruction_token_span instruction_trim_token(instruction_token_span token)
{
    if(!token.begin)
        return token;
    while(token.length && (token.begin[0] == ' ' || token.begin[0] == '\t'))
    {
        token.begin++;
        token.length--;
    }
    while(token.length && (token.begin[token.length - 1] == ' ' || token.begin[token.length - 1] == '\t'))
        token.length--;
    return token;
}

struct instruction_operand_list
{
    instruction_token_span tokens[6];
    size_t count;
    bool overflow;
    bool malformed;
};

// Splits operand text at top-level commas; commas inside [...] do not split.
constexpr instruction_operand_list split_instruction_operands(const char* text)
{
    instruction_operand_list result = {};
    instruction_token_span remaining = instruction_trim_token(instruction_span(text));
    if(!remaining.length)
        return result;

    size_t tokenStart = 0;
    int bracketDepth = 0;
    for(size_t i = 0; i <= remaining.length; i++)
    {
        char current = i < remaining.length ? remaining.begin[i] : ',';
        if(current == '[')
            bracketDepth++;
        else if(current == ']')
        {
            bracketDepth--;
            if(bracketDepth < 0)
            {
                result.malformed = true;
                return result;
            }
        }
        if(current != ',' || bracketDepth != 0)
            continue;
        instruction_token_span token = instruction_trim_token({remaining.begin + tokenStart, i - tokenStart});
        if(!token.length)
        {
            result.malformed = true;
            return result;
        }
        if(result.count >= sizeof(result.tokens) / sizeof(result.tokens[0]))
        {
            result.overflow = true;
            return result;
        }
        result.tokens[result.count++] = token;
        tokenStart = i + 1;
    }
    if(bracketDepth != 0)
        result.malformed = true;
    return result;
}

enum instruction_operand_kind
{
    instruction_operand_unknown = 0,
    instruction_operand_register,
    instruction_operand_immediate,
    instruction_operand_memory
};

constexpr const char* const instruction_gpr64_names[] = {
    "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi", "rip"
};
constexpr const char* const instruction_gpr32_names[] = {
    "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi", "eip"
};
constexpr const char* const instruction_gpr16_names[] = {
    "ax", "bx", "cx", "dx", "sp", "bp", "si", "di"
};
constexpr const char* const instruction_gpr8_names[] = {
    "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "spl", "bpl", "sil", "dil"
};
constexpr const char* const instruction_segment_names[] = {
    "cs", "ds", "es", "fs", "gs", "ss"
};

constexpr bool instruction_token_in_list(instruction_token_span token, const char* const* names, size_t count)
{
    for(size_t i = 0; i < count; i++)
    {
        if(instruction_token_equals(token, names[i]))
            return true;
    }
    return false;
}

// Matches "<prefix><decimal index>" with index in [0, maxIndex]; returns the index or -1.
constexpr int instruction_numbered_register_index(instruction_token_span token, const char* prefix, int maxIndex)
{
    if(!prefix)
        return -1;
    size_t i = 0;
    for(; prefix[i]; i++)
    {
        if(i >= token.length || instruction_ascii_lower(token.begin[i]) != instruction_ascii_lower(prefix[i]))
            return -1;
    }
    if(i >= token.length)
        return -1;
    int number = 0;
    for(; i < token.length; i++)
    {
        char current = token.begin[i];
        if(current < '0' || current > '9')
            return -1;
        number = number * 10 + (current - '0');
    }
    if(number > maxIndex)
        return -1;
    return number;
}

// Register width in bits, case-insensitive; 0 when the token is not a known register.
constexpr size_t register_width_bits(instruction_token_span token)
{
    token = instruction_trim_token(token);
    if(token.length >= 3 && token.begin[0] == '{' && token.begin[token.length - 1] == '}')
    {
        // AVX-512 mask operands render as {k0}..{k7}
        token.begin++;
        token.length -= 2;
    }
    if(!token.length)
        return 0;

    if(instruction_token_in_list(token, instruction_gpr64_names, sizeof(instruction_gpr64_names) / sizeof(instruction_gpr64_names[0])))
        return 64;
    if(instruction_token_in_list(token, instruction_gpr32_names, sizeof(instruction_gpr32_names) / sizeof(instruction_gpr32_names[0])))
        return 32;
    if(instruction_token_in_list(token, instruction_gpr16_names, sizeof(instruction_gpr16_names) / sizeof(instruction_gpr16_names[0])))
        return 16;
    if(instruction_token_in_list(token, instruction_gpr8_names, sizeof(instruction_gpr8_names) / sizeof(instruction_gpr8_names[0])))
        return 8;
    if(instruction_token_in_list(token, instruction_segment_names, sizeof(instruction_segment_names) / sizeof(instruction_segment_names[0])))
        return 16;

    // r8..r15 with optional d/w/b suffix
    if(token.length >= 2 && instruction_ascii_lower(token.begin[0]) == 'r')
    {
        size_t i = 1;
        int number = 0;
        size_t digits = 0;
        for(; i < token.length; i++)
        {
            char current = token.begin[i];
            if(current < '0' || current > '9')
                break;
            number = number * 10 + (current - '0');
            digits++;
        }
        if(digits && number >= 8 && number <= 15)
        {
            if(i == token.length)
                return 64;
            if(i + 1 == token.length)
            {
                char suffix = instruction_ascii_lower(token.begin[i]);
                if(suffix == 'd')
                    return 32;
                if(suffix == 'w')
                    return 16;
                if(suffix == 'b')
                    return 8;
            }
        }
    }
    if(instruction_numbered_register_index(token, "xmm", 31) >= 0)
        return 128;
    if(instruction_numbered_register_index(token, "ymm", 31) >= 0)
        return 256;
    if(instruction_numbered_register_index(token, "mm", 7) >= 0)
        return 64;
    if(instruction_numbered_register_index(token, "k", 7) >= 0)
        return 64;
    if(token.length == 5 &&
       instruction_ascii_lower(token.begin[0]) == 's' &&
       instruction_ascii_lower(token.begin[1]) == 't' &&
       token.begin[2] == '(' &&
       token.begin[4] == ')' &&
       token.begin[3] >= '0' && token.begin[3] <= '7')
        return 80;
    return 0;
}

constexpr bool instruction_is_hex_digit(char value)
{
    return (value >= '0' && value <= '9') ||
           (value >= 'a' && value <= 'f') ||
           (value >= 'A' && value <= 'F');
}

// Optional sign, then 0x-prefixed hex or a plain (hex) digit run; backtick separators allowed.
constexpr bool is_immediate_token(instruction_token_span token)
{
    token = instruction_trim_token(token);
    if(!token.length)
        return false;
    size_t i = 0;
    if(token.begin[0] == '+' || token.begin[0] == '-')
        i = 1;
    if(i >= token.length)
        return false;
    if(i + 2 <= token.length && token.begin[i] == '0' &&
       (token.begin[i + 1] == 'x' || token.begin[i + 1] == 'X'))
    {
        i += 2;
        if(i >= token.length)
            return false;
    }
    else if(token.begin[i] < '0' || token.begin[i] > '9')
        return false;
    for(; i < token.length; i++)
    {
        char current = token.begin[i];
        if(!instruction_is_hex_digit(current) && current != '`')
            return false;
    }
    return true;
}

constexpr bool is_memory_token(instruction_token_span token)
{
    if(!token.begin)
        return false;
    for(size_t i = 0; i < token.length; i++)
    {
        if(token.begin[i] == '[')
            return true;
    }
    return false;
}

// Numeric operand text as rendered by the disassembler: optional 0x prefix, hex digits, backticks.
constexpr bool instruction_span_is_numeric_text(instruction_token_span token)
{
    token = instruction_trim_token(token);
    if(!token.length)
        return false;
    size_t i = 0;
    if(token.length >= 2 && token.begin[0] == '0' && (token.begin[1] == 'x' || token.begin[1] == 'X'))
        i = 2;
    if(i >= token.length)
        return false;
    for(; i < token.length; i++)
    {
        char current = token.begin[i];
        if(!instruction_is_hex_digit(current) && current != '`')
            return false;
    }
    return true;
}

constexpr bool instruction_span_to_uint(instruction_token_span token, size_t* outValue)
{
    if(!outValue || !token.begin || !token.length)
        return false;
    size_t value = 0;
    for(size_t i = 0; i < token.length; i++)
    {
        char current = token.begin[i];
        if(current < '0' || current > '9')
            return false;
        value = value * 10 + size_t(current - '0');
    }
    *outValue = value;
    return true;
}

struct memory_operand_parts
{
    instruction_token_span base_register;
    instruction_token_span index_register;
    instruction_token_span displacement;
    size_t scale;
    bool has_base;
    bool has_index;
    bool has_displacement;
    bool displacement_negative;
    bool segment_override;
    bool valid;
};

constexpr bool memory_operand_accumulate(memory_operand_parts* parts, instruction_token_span term, bool negative)
{
    if(!parts || !term.length)
        return false;

    size_t star = term.length;
    for(size_t i = 0; i < term.length; i++)
    {
        if(term.begin[i] == '*')
        {
            if(star != term.length)
                return false;
            star = i;
        }
    }
    if(star != term.length)
    {
        if(negative || parts->has_index)
            return false;
        instruction_token_span indexName = instruction_trim_token({term.begin, star});
        instruction_token_span scaleText = instruction_trim_token({term.begin + star + 1, term.length - star - 1});
        size_t scale = 0;
        if(!register_width_bits(indexName) ||
           !instruction_span_to_uint(scaleText, &scale) ||
           (scale != 1 && scale != 2 && scale != 4 && scale != 8))
            return false;
        parts->index_register = indexName;
        parts->scale = scale;
        parts->has_index = true;
        return true;
    }
    if(register_width_bits(term))
    {
        if(negative)
            return false;
        if(!parts->has_base)
        {
            parts->base_register = term;
            parts->has_base = true;
            return true;
        }
        if(!parts->has_index)
        {
            parts->index_register = term;
            parts->scale = 1;
            parts->has_index = true;
            return true;
        }
        return false;
    }
    if(instruction_span_is_numeric_text(term))
    {
        if(parts->has_displacement)
            return false;
        parts->displacement = term;
        parts->displacement_negative = negative;
        parts->has_displacement = true;
        return true;
    }
    return false;
}

// Parses "size ptr seg:[base + index*scale + disp]" into parts; parts.valid is false on any uncertainty.
constexpr memory_operand_parts parse_memory_operand(instruction_token_span token)
{
    memory_operand_parts parts = {};
    parts.scale = 1;
    token = instruction_trim_token(token);

    size_t open = token.length;
    size_t close = token.length;
    for(size_t i = 0; i < token.length; i++)
    {
        if(token.begin[i] == '[' && open == token.length)
            open = i;
        else if(token.begin[i] == ']')
            close = i;
    }
    if(open == token.length || close == token.length || close <= open + 1)
        return parts;
    for(size_t i = close + 1; i < token.length; i++)
    {
        if(token.begin[i] != ' ' && token.begin[i] != '\t')
            return parts;
    }
    for(size_t i = 0; i < open; i++)
    {
        if(token.begin[i] == ':')
            parts.segment_override = true;
    }

    instruction_token_span inner = {token.begin + open + 1, close - open - 1};
    parts.valid = true;
    bool negative = false;
    size_t termStart = 0;
    for(size_t i = 0; i <= inner.length && parts.valid; i++)
    {
        bool atSign = i < inner.length && (inner.begin[i] == '+' || inner.begin[i] == '-');
        if(i < inner.length && !atSign)
            continue;
        instruction_token_span term = instruction_trim_token({inner.begin + termStart, i - termStart});
        if(term.length && !memory_operand_accumulate(&parts, term, negative))
            parts.valid = false;
        if(atSign)
            negative = inner.begin[i] == '-';
        termStart = i + 1;
    }
    if(parts.valid && !parts.has_base && !parts.has_index && !parts.has_displacement)
        parts.valid = false;
    return parts;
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

constexpr instruction_operand_list movOperands = split_instruction_operands(" qword ptr [rsp+0x20], rbx");
static_assert(movOperands.count == 2 && !movOperands.overflow && !movOperands.malformed, "operand split keeps two operands");
static_assert(instruction_token_equals(movOperands.tokens[1], "rbx"), "second operand text survives trimming");
static_assert(register_width_bits(movOperands.tokens[1]) == 64, "rbx is a 64-bit register");
static_assert(register_width_bits(instruction_span("R10D")) == 32, "r10d is a 32-bit register");
static_assert(register_width_bits(instruction_span("r8b")) == 8, "r8b is an 8-bit register");
static_assert(register_width_bits(instruction_span("xmm31")) == 128, "xmm31 is a 128-bit register");
static_assert(register_width_bits(instruction_span("ymm0")) == 256, "ymm0 is a 256-bit register");
static_assert(register_width_bits(instruction_span("mm7")) == 64, "mm7 is a 64-bit register");
static_assert(register_width_bits(instruction_span("st(7)")) == 80, "st(7) is an 80-bit x87 register");
static_assert(register_width_bits(instruction_span("{k3}")) == 64, "braced mask register still classifies");
static_assert(register_width_bits(instruction_span("Fs")) == 16, "fs is a 16-bit segment register");
static_assert(register_width_bits(instruction_span("eip")) == 32, "eip is a 32-bit register");
static_assert(register_width_bits(instruction_span("zmm0")) == 0, "zmm registers stay unclassified");
static_assert(register_width_bits(instruction_span("r7")) == 0, "r7 is not an extended GPR");
static_assert(is_immediate_token(instruction_span("-0x10")), "signed hex is an immediate");
static_assert(is_immediate_token(instruction_span("0FF")), "leading-digit hex is an immediate");
static_assert(is_immediate_token(instruction_span("+42")), "signed decimal is an immediate");
static_assert(!is_immediate_token(instruction_span("rax")), "register is not an immediate");
static_assert(!is_immediate_token(instruction_span("module.symbol")), "symbol text is not an immediate");
constexpr memory_operand_parts displacedMemory = parse_memory_operand(instruction_span("qword ptr fs:[rbx+rcx*4-0x10]"));
static_assert(displacedMemory.valid && displacedMemory.segment_override, "segment override is detected");
static_assert(displacedMemory.has_base && instruction_token_equals(displacedMemory.base_register, "rbx"), "base register parsed");
static_assert(displacedMemory.has_index && instruction_token_equals(displacedMemory.index_register, "rcx"), "index register parsed");
static_assert(displacedMemory.scale == 4, "scale parsed");
static_assert(displacedMemory.has_displacement && displacedMemory.displacement_negative, "negative displacement parsed");
constexpr memory_operand_parts ripMemory = parse_memory_operand(instruction_span("[rip+0x1234]"));
static_assert(ripMemory.valid && ripMemory.has_base && instruction_token_equals(ripMemory.base_register, "rip"), "rip-relative base parsed");
static_assert(!ripMemory.has_index && ripMemory.scale == 1, "missing index keeps scale one");
static_assert(!ripMemory.segment_override, "plain rip-relative memory has no segment override");
static_assert(!parse_memory_operand(instruction_span("[rdx+zmm0*4+0x10]")).valid, "VSIB operands stay unparsed");
static_assert(!parse_memory_operand(instruction_span("[rax+rbx+rcx]")).valid, "a third register term is rejected");
constexpr instruction_operand_list branchOperands = split_instruction_operands(" 0x00007FF61234ABCD");
static_assert(branchOperands.count == 1 && is_immediate_token(branchOperands.tokens[0]), "branch target text is an immediate");
constexpr instruction_operand_list commaInBrackets = split_instruction_operands("[rax+0x10], 5");
static_assert(commaInBrackets.count == 2, "commas split outside brackets only");
constexpr instruction_operand_list badOperands = split_instruction_operands("rax,,rbx");
static_assert(badOperands.malformed, "empty operand slot is malformed");
constexpr instruction_operand_list openOperands = split_instruction_operands("[rax");
static_assert(openOperands.malformed, "unclosed bracket is malformed");
constexpr instruction_operand_list noOperands = split_instruction_operands("");
static_assert(noOperands.count == 0 && !noOperands.malformed, "empty operand text is zero operands");
#endif

#endif // MCP_INSTRUCTION_FACTS_H
