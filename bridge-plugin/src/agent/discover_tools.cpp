#include "bridge_plugin.h"

#include <algorithm>
#include <ctype.h>
#include <limits.h>
#include <string>
#include <vector>

#define AGENT_STRING_LOOKAHEAD (8 * 1024)
#define AGENT_STRING_LOOKBEHIND 4
// Keep one read (core + lookbehind + lookahead) within the bridge per-call
// limit; read_memory rejects sizes above MAX_MEMORY_READ_SIZE.
#define AGENT_SCAN_CHUNK (MAX_MEMORY_READ_SIZE - AGENT_STRING_LOOKAHEAD - AGENT_STRING_LOOKBEHIND)
#define AGENT_SCAN_BUDGET (4 * 1024 * 1024)
#define AGENT_SCAN_FAILURE_SAMPLES 32

static_assert(AGENT_SCAN_CHUNK + AGENT_STRING_LOOKBEHIND + AGENT_STRING_LOOKAHEAD <= MAX_MEMORY_READ_SIZE,
    "scan chunk plus string margins must fit the bridge read limit");

struct scan_range
{
    unsigned long long base;
    unsigned long long size;
    std::string source;
};

struct scan_cursor
{
    unsigned long long binding;
    size_t rangeIndex;
    unsigned long long offset;
};

struct string_record
{
    unsigned long long address;
    size_t encodedSize;
    std::string text;
    std::string encoding;
    bool partial;
};

static void extract_strings(const std::vector<unsigned char>& bytes, unsigned long long base,
    size_t minimum, bool truncatedTail, std::vector<string_record>* records);

static json_t* discover_copy(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static bool contains_case_insensitive(const char* text, const char* needle)
{
    if(!text || !needle)
        return false;
    if(!needle[0])
        return true;
    size_t needleLength = strlen(needle);
    for(const char* current = text; *current; current++)
    {
        if(_strnicmp(current, needle, needleLength) == 0)
            return true;
    }
    return false;
}

static unsigned long long discover_quantity(json_t* effective, const char* name, unsigned long long fallback)
{
    unsigned long long value = fallback;
    agent_parse_quantity(json_object_get(effective, name), fallback, 0, ULLONG_MAX, &value);
    return value;
}

static unsigned long long fnv1a(const char* text, unsigned long long hash = 1469598103934665603ULL)
{
    if(!text)
        return hash;
    for(const unsigned char* p = (const unsigned char*)text; *p; p++)
    {
        hash ^= *p;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static unsigned long long bind_ranges(unsigned long long hash, const std::vector<scan_range>& ranges)
{
    for(size_t i = 0; i < ranges.size(); i++)
    {
        hash ^= ranges[i].base;
        hash *= 1099511628211ULL;
        hash ^= ranges[i].size;
        hash *= 1099511628211ULL;
    }
    return hash;
}

static bool bind_target_identity(unsigned long long* hash)
{
    if(!hash)
        return false;
    json_t* context = NULL;
    if(!build_debug_context(&context) || !json_is_object(context))
    {
        if(context)
            json_decref(context);
        return false;
    }
    const char* pluginId = json_string_value(json_object_get(context, "plugin_id"));
    const char* targetPid = json_string_value(json_object_get(context, "target_pid"));
    const char* targetImage = json_string_value(json_object_get(context, "target_image"));
    const char* generation = json_string_value(json_object_get(context, "target_generation"));
    bool valid = pluginId && targetPid && generation;
    if(valid)
    {
        *hash = fnv1a(pluginId, *hash);
        *hash = fnv1a(targetPid, *hash);
        *hash = fnv1a(targetImage ? targetImage : "", *hash);
        *hash = fnv1a(generation, *hash);
    }
    json_decref(context);
    return valid;
}

static std::string encode_cursor(const scan_cursor& cursor)
{
    char text[128] = {0};
    snprintf(text, sizeof(text), "v1:%016llX:%llu:%016llX", cursor.binding,
        (unsigned long long)cursor.rangeIndex, cursor.offset);
    return text;
}

static bool decode_cursor(const char* text, unsigned long long expectedBinding, scan_cursor* out)
{
    if(!text || !text[0])
    {
        out->binding = expectedBinding;
        out->rangeIndex = 0;
        out->offset = 0;
        return true;
    }
    unsigned long long binding = 0, index = 0, offset = 0;
    char tail = 0;
    if(sscanf(text, "v1:%llx:%llu:%llx%c", &binding, &index, &offset, &tail) != 3 || binding != expectedBinding)
        return false;
    out->binding = binding;
    out->rangeIndex = (size_t)index;
    out->offset = offset;
    return true;
}

static bool parse_hex_bytes(const char* input, std::vector<unsigned char>* output, size_t maximum = 256)
{
    if(!input || !output)
        return false;
    output->clear();
    int high = -1;
    const char* p = input;
    while(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == '_' || *p == '-')
        p++;
    if(p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    for(; *p; p++)
    {
        if(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == '_' || *p == '-')
            continue;
        int nibble = -1;
        if(*p >= '0' && *p <= '9') nibble = *p - '0';
        else if(*p >= 'a' && *p <= 'f') nibble = *p - 'a' + 10;
        else if(*p >= 'A' && *p <= 'F') nibble = *p - 'A' + 10;
        else return false;
        if(high < 0)
            high = nibble;
        else
        {
            output->push_back((unsigned char)((high << 4) | nibble));
            high = -1;
            if(output->size() > maximum)
                return false;
        }
    }
    return high < 0 && !output->empty();
}

static bool read_memory(unsigned long long address, size_t size, std::vector<unsigned char>* output)
{
    char addressText[32] = {0};
    agent_format_address(address, addressText, sizeof(addressText));
    char sizeText[32] = {0};
    snprintf(sizeText, sizeof(sizeText), "%llu", (unsigned long long)size);
    json_t* params = json_object();
    json_object_set_new(params, "addr", json_string(addressText));
    json_object_set_new(params, "size", json_string(sizeText));
    json_t* result = invoke_bridge_command(CMD_READ_MEMORY, params);
    json_decref(params);
    if(!bridge_result_ok(result))
    {
        json_decref(result);
        return false;
    }
    const char* hex = json_string_value(json_object_get(bridge_result_data(result), "data"));
    bool ok = parse_hex_bytes(hex, output, size) && output->size() == size;
    json_decref(result);
    return ok;
}

static bool readable_page(json_t* page)
{
    unsigned long long state = 0, protect = 0;
    const char* stateText = json_string_value(json_object_get(page, "state"));
    const char* protectText = json_string_value(json_object_get(page, "protect"));
    if(!agent_address_to_uint64(stateText, &state) || !agent_address_to_uint64(protectText, &protect))
        return false;
    if(state != 0x1000 || (protect & 0x100) || (protect & 0xFF) == 0x01)
        return false;
    unsigned long long low = protect & 0xFF;
    return low == 0x02 || low == 0x04 || low == 0x08 || low == 0x20 || low == 0x40 || low == 0x80;
}

static bool readable_ranges(std::vector<scan_range>* ranges, unsigned long long scopeBase = 0,
    unsigned long long scopeSize = ULLONG_MAX, json_t** outError = NULL)
{
    json_t* map = invoke_bridge_command(CMD_GET_MEMORY_MAP);
    if(!bridge_result_ok(map))
    {
        if(outError)
            *outError = agent_error_from_bridge(map, "get_memory_map");
        json_decref(map);
        return false;
    }
    json_t* pages = json_object_get(bridge_result_data(map), "pages");
    if(!json_is_array(pages))
    {
        if(outError)
            *outError = agent_core_error("INVALID_RESPONSE", "get_memory_map omitted pages");
        json_decref(map);
        return false;
    }
    unsigned long long scopeEnd = scopeSize > ULLONG_MAX - scopeBase ? ULLONG_MAX : scopeBase + scopeSize;
    size_t index = 0;
    json_t* page = NULL;
    json_array_foreach(pages, index, page)
    {
        if(!readable_page(page))
            continue;
        unsigned long long base = 0, size = 0;
        const char* baseText = json_string_value(json_object_get(page, "base"));
        if(!agent_address_to_uint64(baseText, &base) ||
            !agent_parse_quantity(json_object_get(page, "size"), 0, 1, ULLONG_MAX, &size))
            continue;
        unsigned long long end = size > ULLONG_MAX - base ? ULLONG_MAX : base + size;
        unsigned long long clippedBase = base > scopeBase ? base : scopeBase;
        unsigned long long clippedEnd = end < scopeEnd ? end : scopeEnd;
        if(clippedEnd <= clippedBase)
            continue;
        scan_range range;
        range.base = clippedBase;
        range.size = clippedEnd - clippedBase;
        const char* info = json_string_value(json_object_get(page, "info"));
        range.source = info ? info : "memory";
        ranges->push_back(range);
        if(ranges->size() >= 4096)
            break;
    }
    json_decref(map);
    return true;
}

static std::string normalize_text(const std::string& value)
{
    std::string normalized;
    for(size_t i = 0; i < value.size(); i++)
    {
        unsigned char ch = (unsigned char)value[i];
        if(isalnum(ch))
            normalized.push_back((char)tolower(ch));
    }
    return normalized;
}

static json_t* match_record(unsigned long long address, const scan_range& range, const char* kind)
{
    char addressText[32] = {0};
    agent_format_address(address, addressText, sizeof(addressText));
    json_t* record = json_object();
    json_object_set_new(record, "address", json_string(addressText));
    json_object_set_new(record, "kind", json_string(kind));
    json_object_set_new(record, "source", json_string(range.source.c_str()));
    return record;
}

static void record_scan_failure(json_t* failures, unsigned long long address, size_t size)
{
    if(!json_is_array(failures) || json_array_size(failures) >= AGENT_SCAN_FAILURE_SAMPLES)
        return;
    char addressText[32] = {0};
    char sizeText[32] = {0};
    agent_format_address(address, addressText, sizeof(addressText));
    snprintf(sizeText, sizeof(sizeText), "%llu", (unsigned long long)size);
    json_t* failure = json_object();
    json_object_set_new(failure, "address", json_string(addressText));
    json_object_set_new(failure, "size", json_string(sizeText));
    json_array_append_new(failures, failure);
}

static void set_scan_coverage(json_t* data, unsigned long long bytesRead,
    unsigned long long bytesAttempted, unsigned long long reads,
    unsigned long long failedReads, size_t rangeCount, json_t* failureSamples)
{
    json_t* coverage = json_object();
    char text[32] = {0};
    snprintf(text, sizeof(text), "%llu", bytesRead);
    json_object_set_new(coverage, "bytes_read", json_string(text));
    snprintf(text, sizeof(text), "%llu", bytesAttempted);
    json_object_set_new(coverage, "bytes_attempted", json_string(text));
    snprintf(text, sizeof(text), "%llu", reads);
    json_object_set_new(coverage, "read_count", json_string(text));
    snprintf(text, sizeof(text), "%llu", failedReads);
    json_object_set_new(coverage, "failed_read_count", json_string(text));
    snprintf(text, sizeof(text), "%llu", (unsigned long long)rangeCount);
    json_object_set_new(coverage, "range_count", json_string(text));
    json_object_set_new(coverage, "failed_reads", failureSamples ? failureSamples : json_array());
    json_object_set_new(data, "coverage", coverage);
}

json_t* agent_handle_search(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* mode = json_string_value(json_object_get(effective, "find"));
    const char* pattern = json_string_value(json_object_get(effective, "pattern"));
    unsigned long long limit = discover_quantity(effective, "count", 20);
    const char* cursorText = json_string_value(json_object_get(effective, "cursor"));

    std::vector<scan_range> ranges;
    json_t* rangeError = NULL;
    if(!readable_ranges(&ranges, 0, ULLONG_MAX, &rangeError))
        return rangeError;
    if(ranges.empty())
        return agent_core_error("NO_READABLE_RANGES", "memory map contains no readable committed ranges");

    unsigned long long binding = fnv1a("search");
    binding = fnv1a(mode, binding);
    binding = fnv1a(pattern, binding);
    if(!bind_target_identity(&binding))
        return agent_core_error("TARGET_IDENTITY_UNAVAILABLE", "unable to bind search cursor to the active target");
    binding = bind_ranges(binding, ranges);
    scan_cursor cursor = {0};
    if(!decode_cursor(cursorText, binding, &cursor) || cursor.rangeIndex > ranges.size())
        return agent_core_error("INVALID_CURSOR", "search cursor does not match this query and target layout");

    std::vector<unsigned char> needle;
    if(strcmp(mode, "bytes") == 0 && !parse_hex_bytes(pattern, &needle))
        return agent_core_error("INVALID_PARAM", "byte pattern must contain 1-256 complete hexadecimal bytes");
    std::string normalizedNeedle = strcmp(mode, "string") == 0 ? normalize_text(pattern) : std::string();
    if(strcmp(mode, "string") == 0 && normalizedNeedle.empty())
        return agent_core_error("INVALID_PARAM", "string pattern is empty after normalization");

    if((cursor.rangeIndex < ranges.size() && cursor.offset > ranges[cursor.rangeIndex].size) ||
        (cursor.rangeIndex == ranges.size() && cursor.offset != 0))
        return agent_core_error("INVALID_CURSOR", "search cursor offset exceeds its readable range");

    json_t* matches = json_array();
    json_t* failedReadSamples = json_array();
    unsigned long long bytesRead = 0;
    unsigned long long bytesAttempted = 0;
    unsigned long long reads = 0;
    unsigned long long failedReads = 0;
    unsigned long long partialStrings = 0;
    bool more = false;
    bool budgetStopped = false;
    scan_cursor next = cursor;
    for(size_t rangeIndex = cursor.rangeIndex; rangeIndex < ranges.size() && !more; rangeIndex++)
    {
        const scan_range& range = ranges[rangeIndex];
        unsigned long long offset = rangeIndex == cursor.rangeIndex ? cursor.offset : 0;
        while(offset < range.size)
        {
            unsigned long long remaining = range.size - offset;
            size_t coreSize = (size_t)(remaining < AGENT_SCAN_CHUNK ? remaining : AGENT_SCAN_CHUNK);
            unsigned long long coreEnd = offset + coreSize;
            size_t lookbehind = strcmp(mode, "bytes") == 0 ? 8 : AGENT_STRING_LOOKBEHIND;
            size_t lookahead = strcmp(mode, "bytes") == 0 ? needle.size() - 1 + 8 : AGENT_STRING_LOOKAHEAD;
            unsigned long long readStart = offset > lookbehind ? offset - lookbehind : 0;
            unsigned long long availableAfterCore = range.size - coreEnd;
            unsigned long long readEnd = coreEnd +
                (availableAfterCore < lookahead ? availableAfterCore : (unsigned long long)lookahead);
            size_t readSize = (size_t)(readEnd - readStart);
            if(readSize > AGENT_SCAN_BUDGET - bytesAttempted)
            {
                more = true;
                budgetStopped = true;
                next.rangeIndex = rangeIndex;
                next.offset = offset;
                break;
            }

            bytesAttempted += readSize;
            std::vector<unsigned char> bytes;
            if(!read_memory(range.base + readStart, readSize, &bytes))
            {
                failedReads++;
                record_scan_failure(failedReadSamples, range.base + readStart, readSize);
                offset = coreEnd;
                next.rangeIndex = rangeIndex;
                next.offset = offset;
                continue;
            }
            bytesRead += readSize;
            reads++;
            size_t emitStart = (size_t)(offset - readStart);
            size_t emitEnd = (size_t)(coreEnd - readStart);
            if(strcmp(mode, "bytes") == 0)
            {
                for(size_t i = emitStart; i < emitEnd && i + needle.size() <= bytes.size(); i++)
                {
                    if(memcmp(&bytes[i], &needle[0], needle.size()) != 0)
                        continue;
                    unsigned long long matchAddress = range.base + readStart + i;
                    if(json_array_size(matches) >= limit)
                    {
                        more = true;
                        next.rangeIndex = rangeIndex;
                        next.offset = matchAddress - range.base;
                        break;
                    }
                    json_t* item = match_record(matchAddress, range, "bytes");
                    size_t contextStart = i > 8 ? i - 8 : 0;
                    size_t contextEnd = (i + needle.size() + 8) < bytes.size() ?
                        (i + needle.size() + 8) : bytes.size();
                    size_t contextSize = contextEnd - contextStart;
                    std::vector<char> context(contextSize * 2 + 1, 0);
                    hex_encode(&bytes[contextStart], contextSize, &context[0]);
                    json_object_set_new(item, "context", json_string(&context[0]));
                    json_array_append_new(matches, item);
                }
            }
            else
            {
                std::vector<string_record> records;
                extract_strings(bytes, range.base + readStart, 4, readEnd < range.size, &records);
                std::sort(records.begin(), records.end(), [](const string_record& left, const string_record& right) {
                    if(left.address != right.address) return left.address < right.address;
                    return left.encoding < right.encoding;
                });
                unsigned long long emitAddressStart = range.base + offset;
                unsigned long long emitAddressEnd = range.base + coreEnd;
                for(size_t i = 0; i < records.size(); i++)
                {
                    if(records[i].address < emitAddressStart || records[i].address >= emitAddressEnd ||
                        normalize_text(records[i].text).find(normalizedNeedle) == std::string::npos)
                        continue;
                    if(json_array_size(matches) >= limit)
                    {
                        more = true;
                        next.rangeIndex = rangeIndex;
                        next.offset = records[i].address - range.base;
                        break;
                    }
                    json_t* item = match_record(records[i].address, range, "string");
                    json_object_set_new(item, "text", json_stringn(records[i].text.c_str(), records[i].text.size()));
                    json_object_set_new(item, "encoding", json_string(records[i].encoding.c_str()));
                    json_object_set_new(item, "partial", json_boolean(records[i].partial));
                    if(records[i].partial)
                        partialStrings++;
                    json_array_append_new(matches, item);
                }
            }
            if(more)
                break;
            offset = coreEnd;
            next.rangeIndex = rangeIndex;
            next.offset = offset;
        }
        if(!more)
        {
            next.rangeIndex = rangeIndex + 1;
            next.offset = 0;
        }
    }

    if(next.rangeIndex < ranges.size())
        more = true;
    json_t* data = json_object();
    json_object_set_new(data, "find", json_string(mode));
    json_object_set_new(data, "pattern", json_string(pattern));
    json_object_set_new(data, "matches", matches);
    char countText[32] = {0};
    snprintf(countText, sizeof(countText), "%llu", (unsigned long long)json_array_size(matches));
    json_object_set_new(data, "count", json_string(countText));
    set_scan_coverage(data, bytesRead, bytesAttempted, reads, failedReads, ranges.size(), failedReadSamples);
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "%s %s match(es) found", countText, mode);
    json_t* result = agent_core_ok(summary, data);
    std::string nextText;
    if(more)
    {
        next.binding = binding;
        nextText = encode_cursor(next);
    }
    agent_set_pagination(result, more, more, more ? nextText.c_str() : NULL);
    if(budgetStopped)
        agent_add_warning(result, "Search stopped at the per-call scan budget; continue with cursor", "search:SCAN_BUDGET");
    if(failedReads)
        agent_add_warning(result, "One or more readable-map ranges could not be read; results have incomplete coverage",
            "read_memory:search");
    if(partialStrings)
        agent_add_warning(result, "One or more long strings exceeded the scanner lookahead and were returned partially",
            "search:string_lookahead");
    return result;
}

json_t* agent_handle_symbols(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* query = json_string_value(json_object_get(effective, "query"));
    const char* moduleFilter = json_string_value(json_object_get(effective, "module"));
    json_t* modulesResult = invoke_bridge_command(CMD_GET_MODULES);
    if(!bridge_result_ok(modulesResult))
    {
        json_t* error = agent_error_from_bridge(modulesResult, "symbols module list");
        json_decref(modulesResult);
        return error;
    }
    json_t* modules = json_object_get(bridge_result_data(modulesResult), "modules");
    if(!json_is_array(modules))
    {
        json_decref(modulesResult);
        return agent_core_error("INVALID_RESPONSE", "get_modules omitted modules");
    }
    json_t* matches = json_array();
    json_t* result = NULL;
    std::vector<std::string> failures;
    bool capped = false;
    size_t index = 0;
    json_t* module = NULL;
    json_array_foreach(modules, index, module)
    {
        const char* name = json_string_value(json_object_get(module, "name"));
        const char* base = json_string_value(json_object_get(module, "base"));
        if(!name || !base || (moduleFilter && _stricmp(moduleFilter, name) != 0))
            continue;
        json_t* params = json_object();
        json_object_set_new(params, "module_base", json_string(base));
        json_t* symbolsResult = invoke_bridge_command(CMD_GET_SYMBOLS, params);
        json_decref(params);
        if(!bridge_result_ok(symbolsResult))
        {
            failures.push_back(name);
            json_decref(symbolsResult);
            continue;
        }
        json_t* symbols = json_object_get(bridge_result_data(symbolsResult), "symbols");
        if(json_is_array(symbols))
        {
            size_t symbolIndex = 0;
            json_t* symbol = NULL;
            json_array_foreach(symbols, symbolIndex, symbol)
            {
                const char* decorated = json_string_value(json_object_get(symbol, "decorated"));
                const char* undecorated = json_string_value(json_object_get(symbol, "undecorated"));
                if(!contains_case_insensitive(decorated, query) && !contains_case_insensitive(undecorated, query))
                    continue;
                json_t* item = discover_copy(symbol);
                json_object_set_new(item, "module", json_string(name));
                json_object_set_new(item, "module_base", json_string(base));
                json_array_append_new(matches, item);
                if(json_array_size(matches) >= 50)
                {
                    capped = true;
                    break;
                }
            }
        }
        json_decref(symbolsResult);
        if(capped)
            break;
    }
    if(json_array_size(matches) == 0 && !failures.empty() && failures.size() == json_array_size(modules))
    {
        json_decref(matches);
        json_decref(modulesResult);
        return agent_core_error("SYMBOL_SOURCE_FAILED", "all selected module symbol sources failed");
    }
    json_t* data = json_object();
    json_object_set_new(data, "query", json_string(query));
    json_object_set_new(data, "matches", matches);
    char count[32] = {0};
    snprintf(count, sizeof(count), "%llu", (unsigned long long)json_array_size(matches));
    json_object_set_new(data, "count", json_string(count));
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "%s symbol match(es) for '%s'", count, query);
    result = agent_core_ok(summary, data);
    for(size_t i = 0; i < failures.size(); i++)
    {
        std::string source = "get_symbols:" + failures[i];
        agent_add_warning(result, "A module symbol source failed", source.c_str());
    }
    agent_set_pagination(result, capped, false);
    json_decref(modulesResult);
    return result;
}

static bool resolve_string_scope(json_t* effective, unsigned long long* base, unsigned long long* size,
    std::string* scopeName, json_t** outError)
{
    const char* module = json_string_value(json_object_get(effective, "module"));
    if(module)
    {
        json_t* params = json_object();
        unsigned long long address = 0;
        if(agent_address_to_uint64(module, &address))
        {
            char canonical[32] = {0};
            agent_format_address(address, canonical, sizeof(canonical));
            json_object_set_new(params, "addr", json_string(canonical));
        }
        else
            json_object_set_new(params, "name", json_string(module));
        json_t* info = invoke_bridge_command(CMD_GET_MODULE_INFO, params);
        json_decref(params);
        if(!bridge_result_ok(info))
        {
            *outError = agent_error_from_bridge(info, "strings module resolution");
            json_decref(info);
            return false;
        }
        const char* baseText = json_string_value(json_object_get(bridge_result_data(info), "base"));
        const char* name = json_string_value(json_object_get(bridge_result_data(info), "name"));
        bool ok = agent_address_to_uint64(baseText, base) &&
            agent_parse_quantity(json_object_get(bridge_result_data(info), "size"), 0, 1, ULLONG_MAX, size);
        if(name)
            *scopeName = name;
        json_decref(info);
        if(!ok)
        {
            *outError = agent_core_error("INVALID_RESPONSE", "module_info omitted valid base or size");
            return false;
        }
        return true;
    }
    const char* addressText = json_string_value(json_object_get(effective, "addr"));
    if(!agent_address_to_uint64(addressText, base) ||
        !agent_parse_quantity(json_object_get(effective, "size"), 0, 1, 0x40000000ULL, size) || *size > ULLONG_MAX - *base)
    {
        *outError = agent_core_error("INVALID_PARAM", "strings range is invalid or exceeds the x64 address space");
        return false;
    }
    *scopeName = "explicit_range";
    return true;
}

static void extract_strings(const std::vector<unsigned char>& bytes, unsigned long long base,
    size_t minimum, bool truncatedTail, std::vector<string_record>* records)
{
    for(size_t i = 0; i < bytes.size(); )
    {
        size_t start = i;
        while(i < bytes.size() && (bytes[i] == '\t' || bytes[i] == '\r' || bytes[i] == '\n' ||
            (bytes[i] >= 0x20 && bytes[i] <= 0x7E)))
            i++;
        if(i - start >= minimum)
        {
            string_record record;
            record.address = base + start;
            record.encodedSize = i - start;
            record.text.assign((const char*)&bytes[start], i - start);
            record.encoding = "ascii";
            record.partial = truncatedTail && i == bytes.size();
            records->push_back(record);
        }
        if(i == start)
            i++;
    }
    for(size_t alignment = 0; alignment < 2; alignment++)
    {
        size_t i = alignment;
        while(i + 1 < bytes.size())
        {
            size_t start = i;
            std::string text;
            while(i + 1 < bytes.size() && bytes[i + 1] == 0 &&
                (bytes[i] == '\t' || bytes[i] == '\r' || bytes[i] == '\n' || (bytes[i] >= 0x20 && bytes[i] <= 0x7E)))
            {
                text.push_back((char)bytes[i]);
                i += 2;
            }
            if(text.size() >= minimum)
            {
                string_record record;
                record.address = base + start;
                record.encodedSize = text.size() * 2;
                record.text = text;
                record.encoding = "utf-16le";
                record.partial = truncatedTail && i + 1 >= bytes.size();
                records->push_back(record);
            }
            if(i == start)
                i += 2;
        }
    }
}

json_t* agent_handle_strings(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    unsigned long long scopeBase = 0, scopeSize = 0;
    std::string scopeName;
    json_t* scopeError = NULL;
    if(!resolve_string_scope(effective, &scopeBase, &scopeSize, &scopeName, &scopeError))
        return scopeError;
    unsigned long long minimum = discover_quantity(effective, "min_length", 4);
    unsigned long long limit = discover_quantity(effective, "count", 100);
    const char* cursorText = json_string_value(json_object_get(effective, "cursor"));

    std::vector<scan_range> ranges;
    json_t* rangeError = NULL;
    if(!readable_ranges(&ranges, scopeBase, scopeSize, &rangeError))
        return rangeError;
    if(ranges.empty())
        return agent_core_error("NO_READABLE_RANGES", "string scan scope contains no readable committed ranges");

    unsigned long long binding = fnv1a("strings");
    binding = fnv1a(scopeName.c_str(), binding);
    binding ^= scopeBase; binding *= 1099511628211ULL;
    binding ^= scopeSize; binding *= 1099511628211ULL;
    binding ^= minimum; binding *= 1099511628211ULL;
    if(!bind_target_identity(&binding))
        return agent_core_error("TARGET_IDENTITY_UNAVAILABLE", "unable to bind strings cursor to the active target");
    binding = bind_ranges(binding, ranges);
    scan_cursor cursor = {0};
    if(!decode_cursor(cursorText, binding, &cursor) || cursor.rangeIndex > ranges.size())
        return agent_core_error("INVALID_CURSOR", "strings cursor does not match this scope and target layout");

    if((cursor.rangeIndex < ranges.size() && cursor.offset > ranges[cursor.rangeIndex].size) ||
        (cursor.rangeIndex == ranges.size() && cursor.offset != 0))
        return agent_core_error("INVALID_CURSOR", "strings cursor offset exceeds its readable range");

    json_t* strings = json_array();
    json_t* failedReadSamples = json_array();
    unsigned long long bytesRead = 0;
    unsigned long long bytesAttempted = 0;
    unsigned long long reads = 0;
    unsigned long long failedReads = 0;
    unsigned long long partialStrings = 0;
    bool more = false;
    bool budgetStopped = false;
    scan_cursor next = cursor;
    for(size_t rangeIndex = cursor.rangeIndex; rangeIndex < ranges.size() && !more; rangeIndex++)
    {
        const scan_range& range = ranges[rangeIndex];
        unsigned long long offset = rangeIndex == cursor.rangeIndex ? cursor.offset : 0;
        while(offset < range.size)
        {
            unsigned long long remaining = range.size - offset;
            size_t coreSize = (size_t)(remaining < AGENT_SCAN_CHUNK ? remaining : AGENT_SCAN_CHUNK);
            unsigned long long coreEnd = offset + coreSize;
            unsigned long long readStart = offset > AGENT_STRING_LOOKBEHIND ?
                offset - AGENT_STRING_LOOKBEHIND : 0;
            unsigned long long availableAfterCore = range.size - coreEnd;
            unsigned long long readEnd = coreEnd + (availableAfterCore < AGENT_STRING_LOOKAHEAD ?
                availableAfterCore : (unsigned long long)AGENT_STRING_LOOKAHEAD);
            size_t readSize = (size_t)(readEnd - readStart);
            if(readSize > AGENT_SCAN_BUDGET - bytesAttempted)
            {
                more = true;
                budgetStopped = true;
                next.rangeIndex = rangeIndex;
                next.offset = offset;
                break;
            }

            bytesAttempted += readSize;
            std::vector<unsigned char> bytes;
            if(!read_memory(range.base + readStart, readSize, &bytes))
            {
                failedReads++;
                record_scan_failure(failedReadSamples, range.base + readStart, readSize);
                offset = coreEnd;
                next.rangeIndex = rangeIndex;
                next.offset = offset;
                continue;
            }
            bytesRead += readSize;
            reads++;
            std::vector<string_record> records;
            extract_strings(bytes, range.base + readStart, (size_t)minimum, readEnd < range.size, &records);
            std::sort(records.begin(), records.end(), [](const string_record& left, const string_record& right) {
                if(left.address != right.address) return left.address < right.address;
                return left.encoding < right.encoding;
            });
            unsigned long long emitAddressStart = range.base + offset;
            unsigned long long emitAddressEnd = range.base + coreEnd;
            for(size_t i = 0; i < records.size(); i++)
            {
                if(records[i].address < emitAddressStart || records[i].address >= emitAddressEnd)
                    continue;
                if(json_array_size(strings) >= limit)
                {
                    more = true;
                    next.rangeIndex = rangeIndex;
                    next.offset = records[i].address - range.base;
                    break;
                }
                json_t* item = json_object();
                char addressText[32] = {0};
                agent_format_address(records[i].address, addressText, sizeof(addressText));
                json_object_set_new(item, "address", json_string(addressText));
                json_object_set_new(item, "text", json_stringn(records[i].text.c_str(), records[i].text.size()));
                json_object_set_new(item, "encoding", json_string(records[i].encoding.c_str()));
                char lengthText[32] = {0};
                snprintf(lengthText, sizeof(lengthText), "%llu", (unsigned long long)records[i].text.size());
                json_object_set_new(item, "length", json_string(lengthText));
                json_object_set_new(item, "source", json_string(range.source.c_str()));
                json_object_set_new(item, "partial", json_boolean(records[i].partial));
                if(records[i].partial)
                    partialStrings++;
                json_array_append_new(strings, item);
            }
            if(more)
                break;
            offset = coreEnd;
            next.rangeIndex = rangeIndex;
            next.offset = offset;
        }
        if(!more)
        {
            next.rangeIndex = rangeIndex + 1;
            next.offset = 0;
        }
    }
    if(next.rangeIndex < ranges.size())
        more = true;

    json_t* data = json_object();
    json_t* scope = json_object();
    char addressText[32] = {0};
    agent_format_address(scopeBase, addressText, sizeof(addressText));
    json_object_set_new(scope, "base", json_string(addressText));
    json_object_set_new(scope, "size", quantity_json((duint)scopeSize));
    json_object_set_new(scope, "name", json_string(scopeName.c_str()));
    json_object_set_new(data, "scope", scope);
    json_object_set_new(data, "strings", strings);
    char countText[32] = {0};
    snprintf(countText, sizeof(countText), "%llu", (unsigned long long)json_array_size(strings));
    json_object_set_new(data, "count", json_string(countText));
    set_scan_coverage(data, bytesRead, bytesAttempted, reads, failedReads, ranges.size(), failedReadSamples);
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "%s string(s) observed in %s", countText, scopeName.c_str());
    json_t* result = agent_core_ok(summary, data);
    std::string nextText;
    if(more)
    {
        next.binding = binding;
        nextText = encode_cursor(next);
    }
    agent_set_pagination(result, more, more, more ? nextText.c_str() : NULL);
    if(budgetStopped)
        agent_add_warning(result, "String scan stopped at the per-call budget; continue with cursor", "strings:SCAN_BUDGET");
    if(failedReads)
        agent_add_warning(result, "One or more readable-map ranges could not be read; results have incomplete coverage",
            "read_memory:strings");
    if(partialStrings)
        agent_add_warning(result, "One or more long strings exceeded the scanner lookahead and were returned partially",
            "strings:lookahead");
    return result;
}
