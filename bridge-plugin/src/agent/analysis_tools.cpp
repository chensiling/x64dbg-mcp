#include "bridge_plugin.h"

#include <limits.h>

static json_t* analysis_copy(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static unsigned long long analysis_quantity(json_t* effective, const char* name, unsigned long long fallback)
{
    unsigned long long value = fallback;
    agent_parse_quantity(json_object_get(effective, name), fallback, 0, ULLONG_MAX, &value);
    return value;
}

static json_t* invoke_module_info(const char* module, const char* fallbackAddress)
{
    json_t* params = json_object();
    unsigned long long numeric = 0;
    if(module && agent_address_to_uint64(module, &numeric))
    {
        char canonical[32] = {0};
        agent_format_address(numeric, canonical, sizeof(canonical));
        json_object_set_new(params, "addr", json_string(canonical));
    }
    else if(module)
        json_object_set_new(params, "name", json_string(module));
    else if(fallbackAddress)
        json_object_set_new(params, "addr", json_string(fallbackAddress));
    json_t* result = invoke_bridge_command(CMD_GET_MODULE_INFO, params);
    json_decref(params);
    return result;
}

static const char* current_ip_from_state(json_t** outStateResult, json_t** outError)
{
    *outStateResult = invoke_bridge_command(CMD_GET_DEBUG_STATE);
    if(!bridge_result_ok(*outStateResult))
    {
        *outError = agent_error_from_bridge(*outStateResult, "current debug context");
        return NULL;
    }
    json_t* current = json_object_get(bridge_result_data(*outStateResult), "current");
    const char* ip = json_is_object(current) ? json_string_value(json_object_get(current, "ip")) : NULL;
    if(!ip)
        *outError = agent_core_error("CURRENT_LOCATION_UNAVAILABLE", "paused debugger context omitted the current IP");
    return ip;
}

static bool contains_case_insensitive(const char* text, const char* needle)
{
    if(!text || !needle || !needle[0])
        return false;
    size_t needleLength = strlen(needle);
    for(const char* start = text; *start; start++)
    {
        if(_strnicmp(start, needle, needleLength) == 0)
            return true;
    }
    return false;
}

static const char* symbol_name(json_t* item)
{
    const char* name = json_string_value(json_object_get(item, "undecorated"));
    if(!name || !name[0])
        name = json_string_value(json_object_get(item, "decorated"));
    if(!name || !name[0])
        name = json_string_value(json_object_get(item, "name"));
    return name;
}

static void add_api_signals(json_t* result, json_t* imports)
{
    static const struct api_rule
    {
        const char* needle;
        const char* rule;
        const char* description;
    } rules[] = {
        {"VirtualAlloc", "memory_allocation_api", "Imports a virtual-memory allocation API"},
        {"VirtualProtect", "memory_protection_api", "Imports a memory-protection API"},
        {"WriteProcessMemory", "cross_process_write_api", "Imports a cross-process memory write API"},
        {"CreateRemoteThread", "remote_thread_api", "Imports a remote-thread API"},
        {"WinHttp", "network_api", "Imports a WinHTTP API"},
        {"Internet", "network_api", "Imports a WinINet-style API"},
        {"Crypt", "cryptography_api", "Imports a cryptography API"},
    };
    if(!json_is_array(imports))
        return;
    size_t index = 0;
    json_t* item = NULL;
    json_array_foreach(imports, index, item)
    {
        const char* name = symbol_name(item);
        for(size_t i = 0; i < sizeof(rules) / sizeof(rules[0]); i++)
        {
            if(!contains_case_insensitive(name, rules[i].needle))
                continue;
            json_t* signal = json_object();
            json_object_set_new(signal, "rule", json_string(rules[i].rule));
            json_object_set_new(signal, "description", json_string(rules[i].description));
            json_object_set_new(signal, "evidence", json_string(name ? name : ""));
            json_array_append_new(json_object_get(result, "signals"), signal);
            break;
        }
    }
}

json_t* agent_handle_module_summary(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* stateResult = NULL;
    json_t* error = NULL;
    const char* currentIp = current_ip_from_state(&stateResult, &error);
    if(!currentIp)
    {
        json_decref(stateResult);
        return error;
    }
    const char* requestedModule = json_string_value(json_object_get(effective, "module"));
    json_t* moduleResult = invoke_module_info(requestedModule, currentIp);
    if(!bridge_result_ok(moduleResult))
    {
        json_t* moduleError = agent_error_from_bridge(moduleResult, "module_summary module resolution");
        json_decref(moduleResult);
        json_decref(stateResult);
        return moduleError;
    }
    json_t* module = bridge_result_data(moduleResult);
    const char* moduleBase = json_string_value(json_object_get(module, "base"));
    const char* moduleName = json_string_value(json_object_get(module, "name"));
    const char* moduleSize = json_string_value(json_object_get(module, "size"));
    if(!moduleBase || !moduleName || !moduleSize)
    {
        json_decref(moduleResult);
        json_decref(stateResult);
        return agent_core_error("INVALID_RESPONSE", "module_info omitted module identity fields");
    }

    unsigned long long sampleLimit = analysis_quantity(effective, "count", 25);
    json_t* data = json_object();
    json_object_set_new(data, "module", analysis_copy(module));
    json_object_set_new(data, "scope", json_string(requestedModule ? "requested_module" : "current_ip_module"));
    json_t* result = agent_core_ok("Module evidence collected", data);

    json_t* enumParams = json_object();
    json_object_set_new(enumParams, "addr", json_string(moduleBase));
    json_t* importsResult = invoke_bridge_command(CMD_ENUM_IMPORTS, enumParams);
    json_t* exportsResult = invoke_bridge_command(CMD_ENUM_EXPORTS, enumParams);
    json_decref(enumParams);
    json_t* imports = NULL;
    if(bridge_result_ok(importsResult))
    {
        imports = json_object_get(bridge_result_data(importsResult), "imports");
        json_t* sample = json_array();
        if(json_is_array(imports))
        {
            size_t limit = json_array_size(imports) < sampleLimit ? json_array_size(imports) : (size_t)sampleLimit;
            for(size_t i = 0; i < limit; i++)
                json_array_append_new(sample, analysis_copy(json_array_get(imports, i)));
            char count[32] = {0};
            snprintf(count, sizeof(count), "%llu", (unsigned long long)json_array_size(imports));
            json_object_set_new(data, "import_count", json_string(count));
        }
        json_object_set_new(data, "imports", sample);
        add_api_signals(result, imports);
    }
    else
        agent_add_warning(result, "Module imports could not be enumerated", "enum_imports");
    if(bridge_result_ok(exportsResult))
    {
        json_t* exports = json_object_get(bridge_result_data(exportsResult), "exports");
        json_t* sample = json_array();
        if(json_is_array(exports))
        {
            size_t limit = json_array_size(exports) < sampleLimit ? json_array_size(exports) : (size_t)sampleLimit;
            for(size_t i = 0; i < limit; i++)
                json_array_append_new(sample, analysis_copy(json_array_get(exports, i)));
            char count[32] = {0};
            snprintf(count, sizeof(count), "%llu", (unsigned long long)json_array_size(exports));
            json_object_set_new(data, "export_count", json_string(count));
        }
        json_object_set_new(data, "exports", sample);
    }
    else
        agent_add_warning(result, "Module exports could not be enumerated", "enum_exports");

    json_t* symbolParams = json_object();
    json_object_set_new(symbolParams, "module_base", json_string(moduleBase));
    json_t* symbolsResult = invoke_bridge_command(CMD_GET_SYMBOLS, symbolParams);
    json_decref(symbolParams);
    if(bridge_result_ok(symbolsResult))
    {
        json_t* symbols = json_object_get(bridge_result_data(symbolsResult), "symbols");
        char count[32] = {0};
        snprintf(count, sizeof(count), "%llu", (unsigned long long)(json_is_array(symbols) ? json_array_size(symbols) : 0));
        json_object_set_new(data, "symbol_count", json_string(count));
    }
    else
        agent_add_warning(result, "Module symbols could not be enumerated", "get_symbols");

    unsigned long long baseValue = 0, sizeValue = 0;
    agent_address_to_uint64(moduleBase, &baseValue);
    agent_parse_quantity(json_object_get(module, "size"), 0, 0, ULLONG_MAX, &sizeValue);
    json_t* mapResult = invoke_bridge_command(CMD_GET_MEMORY_MAP);
    if(bridge_result_ok(mapResult))
    {
        json_t* pages = json_object_get(bridge_result_data(mapResult), "pages");
        json_t* executable = json_array();
        json_t* rwx = json_array();
        unsigned long long executableCount = 0;
        unsigned long long rwxCount = 0;
        if(json_is_array(pages))
        {
            size_t index = 0;
            json_t* page = NULL;
            json_array_foreach(pages, index, page)
            {
                unsigned long long pageBase = 0, protection = 0;
                const char* pageBaseText = json_string_value(json_object_get(page, "base"));
                const char* protectionText = json_string_value(json_object_get(page, "protect"));
                if(!agent_address_to_uint64(pageBaseText, &pageBase) || pageBase < baseValue || pageBase - baseValue >= sizeValue ||
                    !agent_address_to_uint64(protectionText, &protection))
                    continue;
                unsigned long long low = protection & 0xFF;
                bool isExecutable = low == 0x10 || low == 0x20 || low == 0x40 || low == 0x80;
                if(isExecutable)
                {
                    executableCount++;
                    if(json_array_size(executable) < sampleLimit)
                        json_array_append_new(executable, analysis_copy(page));
                }
                if(low == 0x40 || low == 0x80)
                {
                    rwxCount++;
                    if(json_array_size(rwx) < sampleLimit)
                        json_array_append_new(rwx, analysis_copy(page));
                }
            }
        }
        json_object_set_new(data, "executable_pages", executable);
        json_object_set_new(data, "rwx_pages", rwx);
        char pageCount[32] = {0};
        snprintf(pageCount, sizeof(pageCount), "%llu", executableCount);
        json_object_set_new(data, "executable_page_count", json_string(pageCount));
        snprintf(pageCount, sizeof(pageCount), "%llu", rwxCount);
        json_object_set_new(data, "rwx_page_count", json_string(pageCount));
        if(executableCount > sampleLimit || rwxCount > sampleLimit)
            agent_add_warning(result, "Module page samples were limited by count", "get_memory_map:sample_limit");
        if(rwxCount)
        {
            json_t* signal = json_object();
            json_object_set_new(signal, "rule", json_string("rwx_memory"));
            json_object_set_new(signal, "description", json_string("Module contains writable executable memory"));
            snprintf(pageCount, sizeof(pageCount), "%llu", rwxCount);
            json_object_set_new(signal, "count", json_string(pageCount));
            json_array_append_new(json_object_get(result, "signals"), signal);
        }
    }
    else
        agent_add_warning(result, "Module memory pages could not be enumerated", "get_memory_map");

    // Reuse the native string scanner through its C++ handler without crossing MCP or HTTP.
    json_t* stringArgs = json_object();
    json_object_set_new(stringArgs, "module", json_string(moduleName));
    json_object_set_new(stringArgs, "min_length", json_string("4"));
    char sampleText[32] = {0};
    snprintf(sampleText, sizeof(sampleText), "%llu", sampleLimit);
    json_object_set_new(stringArgs, "count", json_string(sampleText));
    json_t* stringResult = agent_handle_strings(stringArgs, stringArgs);
    if(json_is_true(json_object_get(stringResult, "ok")))
    {
        json_t* stringData = json_object_get(stringResult, "data");
        json_object_set_new(data, "strings", analysis_copy(json_object_get(stringData, "strings")));
        json_object_set_new(data, "string_count_observed", analysis_copy(json_object_get(stringData, "count")));
        json_object_set_new(data, "string_scan_coverage", analysis_copy(json_object_get(stringData, "coverage")));
        json_t* stringLimitations = json_object_get(stringResult, "limitations");
        json_object_set_new(data, "string_scan_limitations", analysis_copy(stringLimitations));
        if(json_is_object(stringLimitations) &&
            (json_is_true(json_object_get(stringLimitations, "partial")) ||
                json_is_true(json_object_get(stringLimitations, "has_more"))))
            agent_add_warning(result, "Module string sample is partial or has additional pages",
                "strings:module_summary");
    }
    else
        agent_add_warning(result, "Module string sample could not be collected", "strings");
    json_decref(stringResult);
    json_decref(stringArgs);

    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "Module %s at %s summarized", moduleName, moduleBase);
    json_object_set_new(data, "summary", json_string(summary));
    json_t* observation = json_object();
    json_object_set_new(observation, "type", json_string("module_identity"));
    json_object_set_new(observation, "name", json_string(moduleName));
    json_object_set_new(observation, "base", json_string(moduleBase));
    json_object_set_new(observation, "size", json_string(moduleSize));
    json_array_append_new(json_object_get(result, "observations"), observation);

    json_decref(mapResult);
    json_decref(symbolsResult);
    json_decref(importsResult);
    json_decref(exportsResult);
    json_decref(moduleResult);
    json_decref(stateResult);
    return result;
}

static json_t* current_registers(json_t** outError)
{
    json_t* result = invoke_bridge_command(CMD_GET_REGISTERS);
    if(!bridge_result_ok(result))
    {
        *outError = agent_error_from_bridge(result, "get_registers");
        json_decref(result);
        return NULL;
    }
    return result;
}

json_t* agent_handle_analyze_function(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* error = NULL;
    json_t* registersResult = current_registers(&error);
    if(!registersResult)
        return error;
    const char* addr = json_string_value(json_object_get(effective, "addr"));
    if(!addr)
    {
        addr = json_string_value(json_object_get(bridge_result_data(registersResult), "rip"));
        if(!addr)
            addr = json_string_value(json_object_get(bridge_result_data(registersResult), "eip"));
    }
    if(!addr)
    {
        json_decref(registersResult);
        return agent_core_error("CURRENT_LOCATION_UNAVAILABLE", "analyze_function requires addr or current RIP/EIP");
    }
    unsigned long long count = analysis_quantity(effective, "count", 80);

    json_t* functionParams = json_object();
    json_object_set_new(functionParams, "addr", json_string(addr));
    json_t* functionResult = invoke_bridge_command(CMD_GET_FUNCTION_INFO, functionParams);
    json_decref(functionParams);
    json_t* functionData = bridge_result_ok(functionResult) ? bridge_result_data(functionResult) : NULL;
    bool verifiedBoundary = functionData && json_is_true(json_object_get(functionData, "ok"));
    const char* start = verifiedBoundary ? json_string_value(json_object_get(functionData, "start")) : addr;
    const char* end = verifiedBoundary ? json_string_value(json_object_get(functionData, "end")) : NULL;

    json_t* disasmParams = json_object();
    json_object_set_new(disasmParams, "addr", json_string(start));
    char countText[32] = {0};
    snprintf(countText, sizeof(countText), "%llu", count);
    json_object_set_new(disasmParams, "count", json_string(countText));
    if(end)
        json_object_set_new(disasmParams, "end", json_string(end));
    json_t* disasmResult = invoke_bridge_command(CMD_DISASSEMBLE, disasmParams);
    json_decref(disasmParams);
    if(!bridge_result_ok(disasmResult))
    {
        json_t* disasmError = agent_error_from_bridge(disasmResult, "analyze_function disassembly");
        json_decref(disasmResult);
        json_decref(functionResult);
        json_decref(registersResult);
        return disasmError;
    }
    json_t* instructions = json_object_get(bridge_result_data(disasmResult), "instructions");
    if(!json_is_array(instructions))
    {
        json_decref(disasmResult);
        json_decref(functionResult);
        json_decref(registersResult);
        return agent_core_error("INVALID_RESPONSE", "disassemble omitted instructions");
    }

    json_t* calls = json_array();
    json_t* branches = json_array();
    size_t index = 0;
    json_t* instruction = NULL;
    json_array_foreach(instructions, index, instruction)
    {
        if(json_is_true(json_object_get(instruction, "call")))
        {
            json_t* call = json_object();
            json_object_set_new(call, "address", analysis_copy(json_object_get(instruction, "address")));
            json_object_set_new(call, "target", analysis_copy(json_object_get(instruction, "branch_target")));
            json_object_set_new(call, "instruction", analysis_copy(json_object_get(instruction, "instruction")));
            json_t* details = json_object_get(instruction, "symbol_details");
            json_object_set_new(call, "symbol", analysis_copy(json_is_object(details) ? json_object_get(details, "symbol") : NULL));
            json_array_append_new(calls, call);
        }
        else if(json_is_true(json_object_get(instruction, "branch")))
        {
            json_t* branch = json_object();
            json_object_set_new(branch, "address", analysis_copy(json_object_get(instruction, "address")));
            json_object_set_new(branch, "target", analysis_copy(json_object_get(instruction, "branch_target")));
            json_object_set_new(branch, "mnemonic", analysis_copy(json_object_get(instruction, "mnemonic")));
            json_array_append_new(branches, branch);
        }
    }

    json_t* data = json_object();
    json_object_set_new(data, "addr", json_string(addr));
    json_t* boundary = json_object();
    json_object_set_new(boundary, "verified", json_boolean(verifiedBoundary));
    json_object_set_new(boundary, "source", json_string(verifiedBoundary ? "DbgFunctionGet" : "forward_window"));
    json_object_set_new(boundary, "start", json_string(start));
    json_object_set_new(boundary, "end", end ? json_string(end) : json_null());
    json_object_set_new(data, "boundary", boundary);
    json_object_set_new(data, "calls", calls);
    json_object_set_new(data, "branches", branches);
    char instructionCount[32] = {0};
    snprintf(instructionCount, sizeof(instructionCount), "%llu", (unsigned long long)json_array_size(instructions));
    json_object_set_new(data, "instruction_count", json_string(instructionCount));
    if(json_is_true(json_object_get(effective, "include_disasm")))
        json_object_set_new(data, "disasm", analysis_copy(instructions));

    json_t* xrefParams = json_object();
    json_object_set_new(xrefParams, "addr", json_string(start));
    json_t* xrefResult = invoke_bridge_command(CMD_GET_XREFS, xrefParams);
    json_decref(xrefParams);
    json_t* result = agent_core_ok("Function evidence collected", data);
    if(bridge_result_ok(xrefResult))
    {
        json_t* xrefs = json_object_get(bridge_result_data(xrefResult), "xrefs");
        json_object_set_new(data, "xrefs", analysis_copy(xrefs));
        if(json_is_array(xrefs) && json_array_size(xrefs) == 0)
            agent_add_warning(result, "Empty DbgXrefGet result is unverified", "get_xrefs:EMPTY_UNVERIFIED");
    }
    else
        agent_add_warning(result, "Function xrefs could not be collected", "get_xrefs");
    if(!verifiedBoundary)
        agent_add_warning(result, "Function boundary is unverified; counts describe only the observed window", "get_function_info:BOUNDARY_UNVERIFIED");
    if(json_array_size(instructions) >= count)
        agent_set_pagination(result, true, false);

    json_t* moduleResult = invoke_module_info(NULL, addr);
    if(bridge_result_ok(moduleResult))
        json_object_set_new(data, "module", analysis_copy(bridge_result_data(moduleResult)));
    else
        agent_add_warning(result, "Function module could not be resolved", "get_module_info");

    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "%s function evidence at %s: %s instruction(s), %llu call(s)",
        verifiedBoundary ? "Verified" : "Observed", start, instructionCount,
        (unsigned long long)json_array_size(calls));
    json_object_set_new(data, "summary", json_string(summary));
    json_t* observation = json_object();
    json_object_set_new(observation, "type", json_string("instruction_coverage"));
    json_object_set_new(observation, "start", json_string(start));
    json_object_set_new(observation, "end", end ? json_string(end) : json_null());
    json_object_set_new(observation, "count", json_string(instructionCount));
    json_array_append_new(json_object_get(result, "observations"), observation);

    json_decref(moduleResult);
    json_decref(xrefResult);
    json_decref(disasmResult);
    json_decref(functionResult);
    json_decref(registersResult);
    return result;
}

static bool decode_little_endian_qword(const char* hex, unsigned long long* value)
{
    if(!hex || strlen(hex) < 16 || !value)
        return false;
    unsigned long long result = 0;
    for(size_t i = 0; i < 8; i++)
    {
        char byteText[3] = {hex[i * 2], hex[i * 2 + 1], 0};
        char* end = NULL;
        unsigned long byte = strtoul(byteText, &end, 16);
        if(!end || *end)
            return false;
        result |= ((unsigned long long)byte) << (i * 8);
    }
    *value = result;
    return true;
}

static json_t* argument_record(const char* location, json_t* value)
{
    json_t* item = json_object();
    json_object_set_new(item, "location", json_string(location));
    json_object_set_new(item, "value", analysis_copy(value));
    return item;
}

json_t* agent_handle_current_call_args(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* error = NULL;
    json_t* registersResult = current_registers(&error);
    if(!registersResult)
        return error;
    json_t* registers = bridge_result_data(registersResult);
    const char* ip = json_string_value(json_object_get(registers, "rip"));
    const char* rsp = json_string_value(json_object_get(registers, "rsp"));
    if(!ip || !rsp)
    {
        json_decref(registersResult);
        return agent_core_error("UNSUPPORTED_ARCHITECTURE", "current_call_args requires x64 RIP and RSP registers");
    }

    const char* registerNames[] = {"rcx", "rdx", "r8", "r9"};
    json_t* args = json_array();
    for(size_t i = 0; i < 4; i++)
        json_array_append_new(args, argument_record(registerNames[i], json_object_get(registers, registerNames[i])));

    unsigned long long rspValue = 0;
    if(!agent_address_to_uint64(rsp, &rspValue))
    {
        json_decref(registersResult);
        return agent_core_error("INVALID_RESPONSE", "get_registers returned a non-canonical RSP value");
    }
    unsigned long long stackCount = analysis_quantity(effective, "stack_args", 4);
    json_t* stackArgs = json_array();
    unsigned long long stackReadFailures = 0;
    unsigned long long stackDecodeFailures = 0;
    for(unsigned long long i = 0; i < stackCount; i++)
    {
        unsigned long long address = rspValue + 0x28 + i * 8;
        char addressText[32] = {0};
        agent_format_address(address, addressText, sizeof(addressText));
        json_t* params = json_object();
        json_object_set_new(params, "addr", json_string(addressText));
        json_object_set_new(params, "size", json_string("8"));
        json_t* memory = invoke_bridge_command(CMD_READ_MEMORY, params);
        json_decref(params);
        json_t* item = json_object();
        char indexText[32] = {0};
        snprintf(indexText, sizeof(indexText), "%llu", i + 5);
        json_object_set_new(item, "index", json_string(indexText));
        json_object_set_new(item, "address", json_string(addressText));
        if(bridge_result_ok(memory))
        {
            const char* bytes = json_string_value(json_object_get(bridge_result_data(memory), "data"));
            unsigned long long value = 0;
            if(decode_little_endian_qword(bytes, &value))
            {
                char valueText[32] = {0};
                agent_format_address(value, valueText, sizeof(valueText));
                json_object_set_new(item, "value", json_string(valueText));
            }
            else
            {
                json_object_set_new(item, "value", json_null());
                stackDecodeFailures++;
            }
        }
        else
        {
            json_object_set_new(item, "value", json_null());
            stackReadFailures++;
        }
        json_array_append_new(stackArgs, item);
        json_decref(memory);
    }

    json_t* disasmParams = json_object();
    json_object_set_new(disasmParams, "addr", json_string(ip));
    json_object_set_new(disasmParams, "count", json_string("1"));
    json_t* disasm = invoke_bridge_command(CMD_DISASSEMBLE, disasmParams);
    json_decref(disasmParams);
    json_t* currentInstruction = NULL;
    bool isCall = false;
    if(bridge_result_ok(disasm))
    {
        json_t* instructions = json_object_get(bridge_result_data(disasm), "instructions");
        if(json_is_array(instructions) && json_array_size(instructions))
        {
            currentInstruction = json_array_get(instructions, 0);
            isCall = json_is_true(json_object_get(currentInstruction, "call"));
        }
    }

    json_t* data = json_object();
    json_object_set_new(data, "ip", json_string(ip));
    json_object_set_new(data, "calling_convention", json_string("Windows x64"));
    json_object_set_new(data, "register_args", args);
    json_object_set_new(data, "stack_args", stackArgs);
    json_object_set_new(data, "current_instruction", analysis_copy(currentInstruction));
    json_object_set_new(data, "is_call", json_boolean(isCall));
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "Windows x64 call arguments at %s", ip);
    json_t* result = agent_core_ok(summary, data);
    if(!isCall)
        agent_add_warning(result, "Current instruction is not a CALL; arguments are a register and stack snapshot", "current_instruction:not_call");
    if(!bridge_result_ok(disasm))
        agent_add_warning(result, "Current instruction could not be decoded", "disassemble");
    if(stackReadFailures)
        agent_add_warning(result, "One or more stack arguments could not be read", "read_memory:stack_args");
    if(stackDecodeFailures)
        agent_add_warning(result, "One or more stack arguments returned invalid byte data", "read_memory:stack_args_decode");
    json_decref(disasm);
    json_decref(registersResult);
    return result;
}
