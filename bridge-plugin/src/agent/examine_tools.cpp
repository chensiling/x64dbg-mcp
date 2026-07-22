#include "bridge_plugin.h"

#include <ctype.h>
#include <limits.h>

#define AGENT_XREF_ENRICH_LIMIT 50

static json_t* examine_copy(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static json_t* invoke_address(const char* method, const char* addr)
{
    json_t* params = json_object();
    json_object_set_new(params, "addr", json_string(addr));
    json_t* result = invoke_bridge_command(method, params);
    json_decref(params);
    return result;
}

static unsigned long long argument_quantity(json_t* effective, const char* name, unsigned long long fallback)
{
    unsigned long long value = fallback;
    agent_parse_quantity(json_object_get(effective, name), fallback, 0, ULLONG_MAX, &value);
    return value;
}

static json_t* page_for_address(const char* addr)
{
    unsigned long long address = 0;
    if(!agent_address_to_uint64(addr, &address))
        return NULL;
    json_t* mapResult = invoke_bridge_command(CMD_GET_MEMORY_MAP);
    if(!bridge_result_ok(mapResult))
    {
        json_decref(mapResult);
        return NULL;
    }
    json_t* pages = json_object_get(bridge_result_data(mapResult), "pages");
    json_t* found = NULL;
    if(json_is_array(pages))
    {
        size_t index = 0;
        json_t* page = NULL;
        json_array_foreach(pages, index, page)
        {
            unsigned long long base = 0, size = 0;
            if(agent_address_to_uint64(json_string_value(json_object_get(page, "base")), &base) &&
                agent_parse_quantity(json_object_get(page, "size"), 0, 0, ULLONG_MAX, &size) &&
                address >= base && address - base < size)
            {
                found = examine_copy(page);
                break;
            }
        }
    }
    json_decref(mapResult);
    return found;
}

static bool page_executable(json_t* page)
{
    unsigned long long protect = 0;
    const char* value = json_string_value(json_object_get(page, "protect"));
    if(!value || !agent_address_to_uint64(value, &protect))
        return false;
    protect &= 0xFF;
    return protect == 0x10 || protect == 0x20 || protect == 0x40 || protect == 0x80;
}

static bool page_rwx_non_image(json_t* page)
{
    unsigned long long protect = 0, type = 0;
    if(!agent_address_to_uint64(json_string_value(json_object_get(page, "protect")), &protect) ||
        !agent_address_to_uint64(json_string_value(json_object_get(page, "type")), &type))
        return false;
    unsigned long long low = protect & 0xFF;
    return (low == 0x40 || low == 0x80) && type != 0x1000000;
}

static void add_boolean_signal(json_t* result, const char* name)
{
    json_t* signals = json_is_object(result) ? json_object_get(result, "signals") : NULL;
    if(!json_is_array(signals))
        return;
    json_t* signal = json_object();
    json_object_set_new(signal, name, json_true());
    json_array_append_new(signals, signal);
}

static void add_limitation_note(json_t* result, const char* note)
{
    json_t* limitations = json_is_object(result) ? json_object_get(result, "limitations") : NULL;
    json_t* warnings = json_is_object(limitations) ? json_object_get(limitations, "warnings") : NULL;
    if(json_is_array(warnings))
        json_array_append_new(warnings, json_string(note ? note : ""));
}

static bool decode_hex(const char* text, unsigned char* output, size_t capacity, size_t* outCount)
{
    if(outCount)
        *outCount = 0;
    if(!text || !output || !outCount)
        return false;
    size_t length = strlen(text);
    if(length == 0 || length % 2 != 0 || length / 2 > capacity)
        return false;
    for(size_t i = 0; i < length / 2; i++)
    {
        int nibbles[2] = {-1, -1};
        for(size_t j = 0; j < 2; j++)
        {
            char value = text[i * 2 + j];
            if(value >= '0' && value <= '9') nibbles[j] = value - '0';
            else if(value >= 'a' && value <= 'f') nibbles[j] = value - 'a' + 10;
            else if(value >= 'A' && value <= 'F') nibbles[j] = value - 'A' + 10;
            else return false;
        }
        output[i] = (unsigned char)((nibbles[0] << 4) | nibbles[1]);
    }
    *outCount = length / 2;
    return true;
}

static bool decode_readable_string(const unsigned char* bytes, size_t count, char* text, size_t textSize,
    const char** encoding)
{
    if(!bytes || count < 4 || !text || textSize < 2)
        return false;
    size_t asciiLength = 0;
    while(asciiLength < count && asciiLength + 1 < textSize && bytes[asciiLength] &&
        (bytes[asciiLength] == '\t' || bytes[asciiLength] == '\r' || bytes[asciiLength] == '\n' ||
            (bytes[asciiLength] >= 0x20 && bytes[asciiLength] <= 0x7E)))
    {
        text[asciiLength] = (char)bytes[asciiLength];
        asciiLength++;
    }
    if(asciiLength >= 4)
    {
        text[asciiLength] = '\0';
        *encoding = "ascii";
        return true;
    }
    size_t wideLength = 0;
    while(wideLength * 2 + 1 < count && wideLength + 1 < textSize)
    {
        unsigned char low = bytes[wideLength * 2];
        unsigned char high = bytes[wideLength * 2 + 1];
        if(!low || high || low < 0x20 || low > 0x7E)
            break;
        text[wideLength++] = (char)low;
    }
    if(wideLength >= 4)
    {
        text[wideLength] = '\0';
        *encoding = "utf-16le";
        return true;
    }
    text[0] = '\0';
    return false;
}

json_t* agent_handle_examine(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* addr = json_string_value(json_object_get(effective, "addr"));
    unsigned long long size = argument_quantity(effective, "size", 256);

    json_t* data = json_object();
    json_object_set_new(data, "addr", json_string(addr));
    json_t* result = agent_core_ok("Address examined", data);

    json_t* moduleResult = invoke_address(CMD_GET_MODULE_INFO, addr);
    if(bridge_result_ok(moduleResult))
        json_object_set_new(data, "module", examine_copy(bridge_result_data(moduleResult)));
    else
        agent_add_warning(result, "Optional examine source failed: get_module_info", "get_module_info");
    json_decref(moduleResult);

    const char* methods[] = {CMD_GET_LABEL, CMD_GET_COMMENT, CMD_GET_FUNCTION_INFO};
    const char* fields[] = {"label", "comment", "function"};
    for(size_t i = 0; i < 3; i++)
    {
        json_t* source = invoke_address(methods[i], addr);
        if(bridge_result_ok(source))
        {
            json_t* sourceData = bridge_result_data(source);
            if(i < 2)
                json_object_set_new(data, fields[i], examine_copy(json_object_get(sourceData, fields[i])));
            else if(json_is_true(json_object_get(sourceData, "ok")))
                json_object_set_new(data, fields[i], examine_copy(sourceData));
            else
                json_object_set_new(data, fields[i], json_null());
        }
        else
        {
            char warning[192] = {0};
            snprintf(warning, sizeof(warning), "Optional examine source failed: %s", methods[i]);
            agent_add_warning(result, warning, methods[i]);
        }
        json_decref(source);
    }

    json_t* page = page_for_address(addr);
    json_object_set_new(data, "page", page ? examine_copy(page) : json_null());
    if(page && page_rwx_non_image(page))
        add_boolean_signal(result, "rwx_page");
    if(page && page_executable(page))
    {
        json_t* params = json_object();
        json_object_set_new(params, "addr", json_string(addr));
        json_object_set_new(params, "count", json_string("16"));
        json_t* disasm = invoke_bridge_command(CMD_DISASSEMBLE, params);
        json_decref(params);
        if(bridge_result_ok(disasm))
        {
            json_object_set_new(data, "type", json_string("code"));
            json_object_set_new(data, "disasm", examine_copy(json_object_get(bridge_result_data(disasm), "instructions")));
            char summary[128] = {0};
            snprintf(summary, sizeof(summary), "Code at %s", addr);
            json_object_set_new(data, "summary", json_string(summary));
        }
        else
            agent_add_warning(result, "Executable page could not be disassembled", "disassemble");
        json_decref(disasm);
    }
    else
    {
        json_t* params = json_object();
        json_object_set_new(params, "addr", json_string(addr));
        char sizeText[32] = {0};
        snprintf(sizeText, sizeof(sizeText), "%llu", size);
        json_object_set_new(params, "size", json_string(sizeText));
        json_t* memory = invoke_bridge_command(CMD_READ_MEMORY, params);
        json_decref(params);
        if(!bridge_result_ok(memory))
        {
            json_t* bridgeError = agent_error_from_bridge(memory, "examine memory");
            json_decref(memory);
            if(page) json_decref(page);
            json_decref(result);
            return bridgeError;
        }
        const char* hex = json_string_value(json_object_get(bridge_result_data(memory), "data"));
        unsigned char bytes[4096] = {0};
        size_t byteCount = 0;
        if(!decode_hex(hex, bytes, sizeof(bytes), &byteCount) || byteCount != (size_t)size)
        {
            json_t* responseError = agent_core_error("INVALID_RESPONSE",
                "read_memory returned invalid or incomplete hexadecimal data");
            json_decref(memory);
            if(page) json_decref(page);
            json_decref(result);
            return responseError;
        }
        char decoded[1024] = {0};
        const char* encoding = NULL;
        if(decode_readable_string(bytes, byteCount, decoded, sizeof(decoded), &encoding))
        {
            json_object_set_new(data, "type", json_string("string"));
            json_object_set_new(data, "text", json_string(decoded));
            json_object_set_new(data, "encoding", json_string(encoding));
            char summary[256] = {0};
            snprintf(summary, sizeof(summary), "%s string at %s", encoding, addr);
            json_object_set_new(data, "summary", json_string(summary));
        }
        else
        {
            json_object_set_new(data, "type", json_string("data"));
            json_object_set_new(data, "hex", json_string(hex ? hex : ""));
            char ascii[257] = {0};
            size_t asciiCount = byteCount < 256 ? byteCount : 256;
            for(size_t i = 0; i < asciiCount; i++)
                ascii[i] = isprint(bytes[i]) ? (char)bytes[i] : '.';
            ascii[asciiCount] = '\0';
            json_object_set_new(data, "ascii", json_string(ascii));
            char summary[128] = {0};
            snprintf(summary, sizeof(summary), "Data at %s", addr);
            json_object_set_new(data, "summary", json_string(summary));
        }
        json_object_set_new(data, "size", examine_copy(json_object_get(bridge_result_data(memory), "size")));
        json_decref(memory);
    }
    if(page)
        json_decref(page);
    return result;
}

json_t* agent_handle_stack(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    unsigned long long count = argument_quantity(effective, "count", 16);
    json_t* params = json_object();
    json_object_set_new(params, "stack_words", json_string("0"));
    json_t* bridgeResult = invoke_bridge_command(CMD_GET_CALL_STACK, params);
    json_decref(params);
    if(!bridge_result_ok(bridgeResult))
    {
        json_t* error = agent_error_from_bridge(bridgeResult, "stack");
        json_decref(bridgeResult);
        return error;
    }
    json_t* raw = json_object_get(bridge_result_data(bridgeResult), "callstack");
    if(!json_is_array(raw))
    {
        json_decref(bridgeResult);
        return agent_core_error("INVALID_RESPONSE", "get_call_stack omitted callstack");
    }
    json_t* frames = json_array();
    size_t limit = json_array_size(raw) < count ? json_array_size(raw) : (size_t)count;
    for(size_t i = 0; i < limit; i++)
    {
        json_t* rawFrame = json_array_get(raw, i);
        json_t* details = json_object_get(rawFrame, "to_details");
        json_t* frame = json_object();
        json_object_set_new(frame, "index", quantity_json((duint)i));
        json_object_set_new(frame, "current", json_boolean(i == 0));
        json_object_set_new(frame, "address", examine_copy(json_object_get(rawFrame, "return_to")));
        json_object_set_new(frame, "symbol", examine_copy(json_is_object(details) ? json_object_get(details, "display") : NULL));
        const char* module = json_is_object(details) ?
            json_string_value(json_object_get(details, "module")) : NULL;
        json_object_set_new(frame, "module", module ? json_string(module) : json_null());
        if(!module || !module[0])
            json_object_set_new(frame, "outside_module", json_true());
        json_array_append_new(frames, frame);
    }
    json_t* data = json_object();
    json_object_set_new(data, "frames", frames);
    char countText[32] = {0};
    snprintf(countText, sizeof(countText), "%llu", (unsigned long long)limit);
    json_object_set_new(data, "depth", json_string(countText));
    json_object_set_new(data, "total", examine_copy(json_object_get(bridge_result_data(bridgeResult), "total")));
    char summary[128] = {0};
    snprintf(summary, sizeof(summary), "%s call stack frame(s)", countText);
    json_t* result = agent_core_ok(summary, data);
    if(limit < json_array_size(raw))
        agent_set_pagination(result, true, false);
    json_decref(bridgeResult);
    return result;
}

json_t* agent_handle_xrefs(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* addr = json_string_value(json_object_get(effective, "addr"));
    json_t* bridgeResult = invoke_address(CMD_GET_XREFS, addr);
    if(!bridge_result_ok(bridgeResult))
    {
        const char* code = json_string_value(json_object_get(bridge_result_error(bridgeResult), "code"));
        json_t* error = NULL;
        if(code && strcmp(code, "XREF_UNAVAILABLE") == 0)
        {
            error = agent_core_error("XREF_UNAVAILABLE",
                "xref database is unavailable for this address; static analysis may not have completed yet");
        }
        else
            error = agent_error_from_bridge(bridgeResult, "xrefs");
        json_decref(bridgeResult);
        return error;
    }
    json_t* raw = json_object_get(bridge_result_data(bridgeResult), "xrefs");
    if(!json_is_array(raw))
    {
        json_decref(bridgeResult);
        return agent_core_error("INVALID_RESPONSE", "get_xrefs omitted xrefs");
    }
    size_t total = json_array_size(raw);
    json_t* enriched = json_array();
    size_t index = 0;
    json_t* xref = NULL;
    json_array_foreach(raw, index, xref)
    {
        json_t* item = examine_copy(xref);
        const char* sourceAddr = index < AGENT_XREF_ENRICH_LIMIT ?
            json_string_value(json_object_get(xref, "addr")) : NULL;
        if(sourceAddr)
        {
            json_t* params = json_object();
            json_object_set_new(params, "addr", json_string(sourceAddr));
            json_object_set_new(params, "count", json_string("1"));
            json_t* disasm = invoke_bridge_command(CMD_DISASSEMBLE, params);
            json_decref(params);
            if(bridge_result_ok(disasm))
            {
                json_t* instructions = json_object_get(bridge_result_data(disasm), "instructions");
                if(json_is_array(instructions) && json_array_size(instructions))
                    json_object_set_new(item, "instruction", examine_copy(json_array_get(instructions, 0)));
            }
            json_decref(disasm);
        }
        json_array_append_new(enriched, item);
    }
    json_t* data = json_object();
    json_object_set_new(data, "addr", json_string(addr));
    json_object_set_new(data, "xrefs", enriched);
    char countText[32] = {0};
    snprintf(countText, sizeof(countText), "%llu", (unsigned long long)total);
    json_object_set_new(data, "count", json_string(countText));
    if(total > AGENT_XREF_ENRICH_LIMIT)
    {
        json_object_set_new(data, "truncated", json_boolean(true));
        json_object_set_new(data, "total", quantity_json((duint)total));
    }
    char summary[128] = {0};
    snprintf(summary, sizeof(summary), "%s recorded xref(s) to %s", countText, addr);
    json_t* result = agent_core_ok(summary, data);
    if(total == 0)
    {
        agent_add_warning(result, "an empty result may mean no references or that static analysis has not completed yet", "get_xrefs:EMPTY_UNVERIFIED");
        add_boolean_signal(result, "no_xrefs");
        add_limitation_note(result,
            "xrefs only include direct references found by static analysis; indirect calls, callbacks, exports and dynamic resolution are not covered; if analysis has not completed, the result may be empty");
    }
    json_decref(bridgeResult);
    return result;
}

json_t* agent_handle_info(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* addr = json_string_value(json_object_get(effective, "addr"));
    json_t* data = json_object();
    json_object_set_new(data, "addr", json_string(addr));
    json_t* result = agent_core_ok("Address metadata collected", data);
    const char* methods[] = {CMD_GET_MODULE_INFO, CMD_GET_LABEL, CMD_GET_COMMENT, CMD_GET_FUNCTION_INFO};
    const char* fields[] = {"module", "label", "comment", "function"};
    for(size_t i = 0; i < 4; i++)
    {
        json_t* source = invoke_address(methods[i], addr);
        if(bridge_result_ok(source))
        {
            json_t* sourceData = bridge_result_data(source);
            if(i == 1 || i == 2)
                json_object_set_new(data, fields[i], examine_copy(json_object_get(sourceData, fields[i])));
            else if(i == 3 && !json_is_true(json_object_get(sourceData, "ok")))
                json_object_set_new(data, fields[i], json_null());
            else
                json_object_set_new(data, fields[i], examine_copy(sourceData));
        }
        else
        {
            char warning[192] = {0};
            snprintf(warning, sizeof(warning), "Optional info source failed: %s", methods[i]);
            agent_add_warning(result, warning, methods[i]);
        }
        json_decref(source);
    }
    json_t* page = page_for_address(addr);
    json_object_set_new(data, "page", page ? page : json_null());
    if(page && page_rwx_non_image(page))
        add_boolean_signal(result, "rwx_page");
    if(json_is_true(json_object_get(effective, "include_xrefs")))
    {
        json_t* xrefs = invoke_address(CMD_GET_XREFS, addr);
        if(bridge_result_ok(xrefs))
        {
            json_t* raw = json_object_get(bridge_result_data(xrefs), "xrefs");
            json_object_set_new(data, "xrefs", examine_copy(raw));
            if(json_is_array(raw) && json_array_size(raw) == 0)
                agent_add_warning(result, "Empty xrefs are unverified", "get_xrefs:EMPTY_UNVERIFIED");
        }
        else
            agent_add_warning(result, "Optional info source failed: get_xrefs", "get_xrefs");
        json_decref(xrefs);
    }
    char summary[128] = {0};
    snprintf(summary, sizeof(summary), "Metadata for %s", addr);
    json_object_set_new(data, "summary", json_string(summary));
    return result;
}
