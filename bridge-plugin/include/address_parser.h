#ifndef MCP_ADDRESS_PARSER_H
#define MCP_ADDRESS_PARSER_H

#include <stddef.h>
#include <stdint.h>

struct strict_address_parse_result
{
    bool ok;
    uint64_t value;
};

constexpr int strict_hex_digit(char value)
{
    return value >= '0' && value <= '9' ? value - '0' :
           value >= 'a' && value <= 'f' ? value - 'a' + 10 :
           value >= 'A' && value <= 'F' ? value - 'A' + 10 : -1;
}

constexpr strict_address_parse_result parse_address_text_strict(const char* text)
{
    if(!text || text[0] != '0' || (text[1] != 'x' && text[1] != 'X') || text[2] == '\0')
        return {false, 0};

    uint64_t value = 0;
    const uint64_t maxValue = ~uint64_t(0);
    for(size_t i = 2; text[i] != '\0'; i++)
    {
        int digit = strict_hex_digit(text[i]);
        if(digit < 0 || value > (maxValue - uint64_t(digit)) / 16)
            return {false, 0};
        value = value * 16 + uint64_t(digit);
    }
    return {true, value};
}

inline bool parse_address_text_strict(const char* text, uint64_t* out)
{
    strict_address_parse_result parsed = parse_address_text_strict(text);
    if(!parsed.ok || !out)
        return false;
    *out = parsed.value;
    return true;
}

#ifdef MCP_ADDRESS_PARSER_SELF_TEST
static_assert(parse_address_text_strict("0x0").ok, "zero address must parse");
static_assert(parse_address_text_strict("0XfF").value == 0xFF, "hex case must be equivalent");
static_assert(parse_address_text_strict("0xFFFFFFFFFFFFFFFF").ok, "uint64 max must parse");
static_assert(!parse_address_text_strict("FFFFFFFF").ok, "bare values must fail");
static_assert(!parse_address_text_strict("-0x1").ok, "signed values must fail");
static_assert(!parse_address_text_strict(" 0x1").ok, "leading whitespace must fail");
static_assert(!parse_address_text_strict("0x1 ").ok, "trailing whitespace must fail");
static_assert(!parse_address_text_strict("0x+1").ok, "embedded signs must fail");
static_assert(!parse_address_text_strict("true").ok, "boolean text must fail");
static_assert(!parse_address_text_strict("0x10000000000000000").ok, "overflow must fail");
#endif

#endif // MCP_ADDRESS_PARSER_H
