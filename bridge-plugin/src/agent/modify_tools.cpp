#include "bridge_plugin.h"

#include <algorithm>
#include <limits.h>
#include <string>
#include <vector>

struct undo_entry
{
    std::string pluginId;
    std::string targetPid;
    std::string targetImage;
    std::string targetGeneration;
    std::string address;
    std::string originalBytes;
    std::string patchBytes;
    unsigned long long sequence;
};

static SRWLOCK g_undoLock = SRWLOCK_INIT;
static std::vector<undo_entry> g_undoHistory;
static unsigned long long g_undoSequence = 0;
static const size_t MAX_UNDO_HISTORY = 256;

static json_t* modify_copy(json_t* value)
{
    return value ? json_deep_copy(value) : json_null();
}

static json_t* address_params(const char* address)
{
    json_t* params = json_object();
    json_object_set_new(params, "addr", json_string(address));
    return params;
}

static json_t* invoke_breakpoint_command(const char* method, const char* address, const char* type)
{
    json_t* params = address_params(address);
    if(type)
        json_object_set_new(params, "type", json_string(type));
    json_t* result = invoke_bridge_command(method, params);
    json_decref(params);
    return result;
}

static json_t* make_verification(json_t* before, json_t* requested, json_t* observed,
    bool matched, const char* method)
{
    json_t* verification = json_object();
    json_object_set_new(verification, "before", modify_copy(before));
    json_object_set_new(verification, "requested", modify_copy(requested));
    json_object_set_new(verification, "observed", modify_copy(observed));
    json_object_set_new(verification, "matched", json_boolean(matched));
    json_object_set_new(verification, "method", json_string(method));
    return verification;
}

static bool normalized_hex(const char* input, std::string* output, size_t maximumBytes = MAX_MEMORY_READ_SIZE)
{
    if(!input || !output)
        return false;
    output->clear();
    const char* p = input;
    while(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == '_' || *p == '-')
        p++;
    if(p[0] == '0' && (p[1] == 'x' || p[1] == 'X'))
        p += 2;
    for(; *p; p++)
    {
        if(*p == ' ' || *p == '\t' || *p == '\r' || *p == '\n' || *p == ',' || *p == '_' || *p == '-')
            continue;
        if(!((*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F')))
            return false;
        output->push_back((char)toupper((unsigned char)*p));
        if(output->size() > maximumBytes * 2)
            return false;
    }
    return !output->empty() && output->size() % 2 == 0;
}

static std::string context_string(json_t* context, const char* field)
{
    const char* value = json_string_value(json_object_get(context, field));
    return value ? value : "";
}

static bool capture_target_key(undo_entry* entry)
{
    json_t* context = NULL;
    if(!build_debug_context(&context) || !context)
        return false;
    entry->pluginId = context_string(context, "plugin_id");
    entry->targetPid = context_string(context, "target_pid");
    entry->targetImage = context_string(context, "target_image");
    entry->targetGeneration = context_string(context, "target_generation");
    json_decref(context);
    return !entry->pluginId.empty() && !entry->targetPid.empty() && !entry->targetGeneration.empty();
}

static bool same_target(const undo_entry& left, const undo_entry& right)
{
    return left.pluginId == right.pluginId && left.targetPid == right.targetPid &&
        left.targetImage == right.targetImage && left.targetGeneration == right.targetGeneration;
}

static bool push_undo(const char* address, const std::string& original, const std::string& patch)
{
    undo_entry entry;
    if(!capture_target_key(&entry))
        return false;
    entry.address = address;
    entry.originalBytes = original;
    entry.patchBytes = patch;
    AcquireSRWLockExclusive(&g_undoLock);
    entry.sequence = ++g_undoSequence;
    g_undoHistory.push_back(entry);
    while(g_undoHistory.size() > MAX_UNDO_HISTORY)
        g_undoHistory.erase(g_undoHistory.begin());
    ReleaseSRWLockExclusive(&g_undoLock);
    return true;
}

void agent_reset_undo_history()
{
    AcquireSRWLockExclusive(&g_undoLock);
    g_undoHistory.clear();
    g_undoSequence = 0;
    ReleaseSRWLockExclusive(&g_undoLock);
}

static bool read_memory_hex(const char* address, size_t size, std::string* output, json_t** outError)
{
    json_t* params = address_params(address);
    char sizeText[32] = {0};
    snprintf(sizeText, sizeof(sizeText), "%llu", (unsigned long long)size);
    json_object_set_new(params, "size", json_string(sizeText));
    json_t* result = invoke_bridge_command(CMD_READ_MEMORY, params);
    json_decref(params);
    if(!bridge_result_ok(result))
    {
        *outError = agent_error_from_bridge(result, "read_memory");
        json_decref(result);
        return false;
    }
    const char* data = json_string_value(json_object_get(bridge_result_data(result), "data"));
    bool ok = normalized_hex(data, output, size) && output->size() == size * 2;
    json_decref(result);
    if(!ok)
        *outError = agent_core_error("INVALID_RESPONSE", "read_memory returned invalid or incomplete bytes");
    return ok;
}

static json_t* write_memory_result(const char* address, const std::string& bytes)
{
    json_t* params = address_params(address);
    json_object_set_new(params, "data", json_string(bytes.c_str()));
    json_t* result = invoke_bridge_command(CMD_WRITE_MEMORY, params);
    json_decref(params);
    return result;
}

static json_t* rollback_memory(const char* address, const std::string& original)
{
    json_t* write = write_memory_result(address, original);
    std::string observed;
    json_t* readError = NULL;
    bool readOk = read_memory_hex(address, original.size() / 2, &observed, &readError);
    if(readError)
        json_decref(readError);
    json_t* rollback = json_object();
    json_object_set_new(rollback, "write_ok", json_boolean(bridge_result_ok(write)));
    json_object_set_new(rollback, "observed", readOk ? json_string(observed.c_str()) : json_null());
    json_object_set_new(rollback, "matched", json_boolean(readOk && _stricmp(observed.c_str(), original.c_str()) == 0));
    json_decref(write);
    return rollback;
}

// Width in bits for scalar registers whose writes x64dbg truncates to the
// register width; 0 means unknown here, callers fall back to exact compare.
static int register_width_bits(const char* name)
{
    struct register_width
    {
        const char* name;
        int bits;
    };
    static const register_width widths[] = {
        {"rax", 64}, {"rbx", 64}, {"rcx", 64}, {"rdx", 64},
        {"rsi", 64}, {"rdi", 64}, {"rbp", 64}, {"rsp", 64},
        {"r8", 64}, {"r9", 64}, {"r10", 64}, {"r11", 64},
        {"r12", 64}, {"r13", 64}, {"r14", 64}, {"r15", 64}, {"rip", 64},
        {"eax", 32}, {"ebx", 32}, {"ecx", 32}, {"edx", 32},
        {"esi", 32}, {"edi", 32}, {"ebp", 32}, {"esp", 32},
        {"r8d", 32}, {"r9d", 32}, {"r10d", 32}, {"r11d", 32},
        {"r12d", 32}, {"r13d", 32}, {"r14d", 32}, {"r15d", 32},
        {"eip", 32}, {"eflags", 32}, {"rflags", 32}, {"mxcsr", 32},
        {"ax", 16}, {"bx", 16}, {"cx", 16}, {"dx", 16},
        {"si", 16}, {"di", 16}, {"bp", 16}, {"sp", 16},
        {"r8w", 16}, {"r9w", 16}, {"r10w", 16}, {"r11w", 16},
        {"r12w", 16}, {"r13w", 16}, {"r14w", 16}, {"r15w", 16},
        {"cs", 16}, {"ss", 16}, {"ds", 16}, {"es", 16}, {"fs", 16}, {"gs", 16},
        {"al", 8}, {"bl", 8}, {"cl", 8}, {"dl", 8},
        {"sil", 8}, {"dil", 8}, {"bpl", 8}, {"spl", 8},
        {"r8b", 8}, {"r9b", 8}, {"r10b", 8}, {"r11b", 8},
        {"r12b", 8}, {"r13b", 8}, {"r14b", 8}, {"r15b", 8},
        {"ah", 8}, {"bh", 8}, {"ch", 8}, {"dh", 8}
    };
    if(!name)
        return 0;
    for(size_t i = 0; i < sizeof(widths) / sizeof(widths[0]); i++)
    {
        if(_stricmp(name, widths[i].name) == 0)
            return widths[i].bits;
    }
    return 0;
}

static bool register_value_matches(const char* name, const std::string& requested, const std::string& observed)
{
    int bits = register_width_bits(name);
    if(bits <= 0)
        return _stricmp(observed.c_str(), requested.c_str()) == 0;
    unsigned long long requestedNumber = 0;
    unsigned long long observedNumber = 0;
    if(!agent_address_to_uint64(requested.c_str(), &requestedNumber) ||
        !agent_address_to_uint64(observed.c_str(), &observedNumber))
        return false;
    unsigned long long mask = bits >= 64 ? ~0ULL : ((1ULL << bits) - 1);
    return observedNumber == (requestedNumber & mask);
}

static bool read_register(const char* name, std::string* value, json_t** outError)
{
    json_t* params = json_object();
    json_object_set_new(params, "name", json_string(name));
    json_t* result = invoke_bridge_command(CMD_GET_REGISTERS, params);
    json_decref(params);
    if(!bridge_result_ok(result))
    {
        *outError = agent_error_from_bridge(result, "get_registers");
        json_decref(result);
        return false;
    }
    const char* observed = json_string_value(json_object_get(bridge_result_data(result), "value"));
    if(!observed)
    {
        *outError = agent_core_error("INVALID_RESPONSE", "get_registers omitted the requested register value");
        json_decref(result);
        return false;
    }
    *value = observed;
    json_decref(result);
    return true;
}

json_t* agent_handle_set(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* name = json_string_value(json_object_get(effective, "name"));
    const char* expression = json_string_value(json_object_get(effective, "value"));
    json_t* error = NULL;
    std::string before;
    if(!read_register(name, &before, &error))
        return error;

    json_t* evaluateParams = json_object();
    json_object_set_new(evaluateParams, "expression", json_string(expression));
    json_t* evaluated = invoke_bridge_command(CMD_EVALUATE, evaluateParams);
    json_decref(evaluateParams);
    if(!bridge_result_ok(evaluated))
    {
        json_t* evalError = agent_error_from_bridge(evaluated, "validate register expression");
        json_decref(evaluated);
        return evalError;
    }
    const char* requested = json_string_value(json_object_get(bridge_result_data(evaluated), "value"));
    if(!requested)
    {
        json_decref(evaluated);
        return agent_core_error("INVALID_RESPONSE", "evaluate omitted the requested register value");
    }
    std::string requestedValue = requested;
    json_decref(evaluated);

    json_t* params = json_object();
    json_object_set_new(params, "name", json_string(name));
    json_object_set_new(params, "value", json_string(expression));
    json_t* mutation = invoke_bridge_command(CMD_SET_REGISTER, params);
    json_decref(params);

    std::string observed;
    json_t* readbackError = NULL;
    bool readback = read_register(name, &observed, &readbackError);
    bool matched = readback && register_value_matches(name, requestedValue, observed);
    json_t* beforeValue = json_string(before.c_str());
    json_t* requestedJson = json_string(requestedValue.c_str());
    json_t* observedValue = readback ? json_string(observed.c_str()) : json_null();
    json_t* verification = make_verification(beforeValue, requestedJson, observedValue, matched, "get_registers");
    json_decref(beforeValue);
    json_decref(requestedJson);
    json_decref(observedValue);

    if(!bridge_result_ok(mutation) || !matched)
    {
        json_t* rollbackParams = json_object();
        json_object_set_new(rollbackParams, "name", json_string(name));
        json_object_set_new(rollbackParams, "value", json_string(before.c_str()));
        json_t* rollbackWrite = invoke_bridge_command(CMD_SET_REGISTER, rollbackParams);
        json_decref(rollbackParams);
        std::string rollbackObserved;
        json_t* rollbackError = NULL;
        bool rollbackRead = read_register(name, &rollbackObserved, &rollbackError);
        if(rollbackError) json_decref(rollbackError);
        json_t* rollback = json_object();
        json_object_set_new(rollback, "write_ok", json_boolean(bridge_result_ok(rollbackWrite)));
        json_object_set_new(rollback, "observed", rollbackRead ? json_string(rollbackObserved.c_str()) : json_null());
        json_object_set_new(rollback, "matched", json_boolean(rollbackRead && _stricmp(rollbackObserved.c_str(), before.c_str()) == 0));
        json_object_set_new(verification, "rollback", rollback);
        json_decref(rollbackWrite);

        json_t* failure = NULL;
        if(!bridge_result_ok(mutation))
            failure = agent_error_from_bridge(mutation, "set register");
        else if(readbackError)
            failure = readbackError;
        else
            failure = agent_core_error("VERIFICATION_FAILED", "register readback did not match the requested value");
        if(readbackError && failure != readbackError)
            json_decref(readbackError);
        agent_core_set_verification(failure, verification);
        json_decref(mutation);
        return failure;
    }
    if(readbackError)
        json_decref(readbackError);
    json_decref(mutation);

    json_t* data = json_object();
    json_object_set_new(data, "name", json_string(name));
    json_object_set_new(data, "old", json_string(before.c_str()));
    json_object_set_new(data, "requested", json_string(requestedValue.c_str()));
    json_object_set_new(data, "new", json_string(observed.c_str()));
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "%s changed from %s to %s", name, before.c_str(), observed.c_str());
    json_t* result = agent_core_ok(summary, data);
    agent_core_set_verification(result, verification);
    return result;
}

json_t* agent_handle_patch(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* address = json_string_value(json_object_get(effective, "addr"));
    std::string patchBytes;
    const char* instruction = json_string_value(json_object_get(effective, "instruction"));
    const char* rawBytes = json_string_value(json_object_get(effective, "bytes"));

    if(instruction)
    {
        json_t* params = address_params(address);
        json_object_set_new(params, "instruction", json_string(instruction));
        json_object_set_new(params, "write", json_string("false"));
        json_t* assembled = invoke_bridge_command(CMD_ASSEMBLE, params);
        json_decref(params);
        if(!bridge_result_ok(assembled))
        {
            json_t* error = agent_error_from_bridge(assembled, "assemble patch");
            json_decref(assembled);
            return error;
        }
        const char* bytes = json_string_value(json_object_get(bridge_result_data(assembled), "bytes"));
        bool valid = normalized_hex(bytes, &patchBytes, 32);
        json_decref(assembled);
        if(!valid)
            return agent_core_error("ASSEMBLE_FAILED", "assembler returned no valid machine bytes");
    }
    else if(rawBytes)
    {
        if(!normalized_hex(rawBytes, &patchBytes))
            return agent_core_error("INVALID_PARAM", "bytes must be non-empty even-length hexadecimal data");
    }
    else
    {
        unsigned long long count = 0;
        if(!agent_parse_quantity(json_object_get(effective, "nop_count"), 0, 1, 64, &count))
            return agent_core_error("INVALID_PARAM", "nop_count must be between 1 and 64");
        patchBytes.assign((size_t)count * 2, '0');
        for(size_t i = 0; i < (size_t)count; i++)
        {
            patchBytes[i * 2] = '9';
            patchBytes[i * 2 + 1] = '0';
        }
    }

    json_t* readError = NULL;
    std::string original;
    if(!read_memory_hex(address, patchBytes.size() / 2, &original, &readError))
        return readError;

    json_t* mutation = write_memory_result(address, patchBytes);
    std::string observed;
    json_t* readbackError = NULL;
    bool readback = read_memory_hex(address, patchBytes.size() / 2, &observed, &readbackError);
    bool matched = readback && _stricmp(observed.c_str(), patchBytes.c_str()) == 0;
    json_t* beforeValue = json_string(original.c_str());
    json_t* requestedValue = json_string(patchBytes.c_str());
    json_t* observedValue = readback ? json_string(observed.c_str()) : json_null();
    json_t* verification = make_verification(beforeValue, requestedValue, observedValue, matched, "read_memory");
    json_decref(beforeValue);
    json_decref(requestedValue);
    json_decref(observedValue);

    if(!bridge_result_ok(mutation) || !matched)
    {
        json_object_set_new(verification, "rollback", rollback_memory(address, original));
        json_t* failure = NULL;
        if(!bridge_result_ok(mutation))
            failure = agent_error_from_bridge(mutation, "write patch");
        else if(readbackError)
            failure = readbackError;
        else
            failure = agent_core_error("VERIFICATION_FAILED", "patch readback did not match requested bytes");
        if(readbackError && failure != readbackError)
            json_decref(readbackError);
        agent_core_set_verification(failure, verification);
        json_decref(mutation);
        return failure;
    }
    if(readbackError)
        json_decref(readbackError);
    json_decref(mutation);
    bool undoRecorded = push_undo(address, original, patchBytes);

    json_t* data = json_object();
    json_object_set_new(data, "addr", json_string(address));
    json_object_set_new(data, "old", json_string(original.c_str()));
    json_object_set_new(data, "bytes", json_string(patchBytes.c_str()));
    char size[32] = {0};
    snprintf(size, sizeof(size), "%llu", (unsigned long long)patchBytes.size() / 2);
    json_object_set_new(data, "size", json_string(size));
    if(instruction)
        json_object_set_new(data, "instruction", json_string(instruction));
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "Patched %s byte(s) at %s", size, address);
    json_t* result = agent_core_ok(summary, data);
    agent_core_set_verification(result, verification);
    if(!undoRecorded)
        agent_add_warning(result,
            "Patch succeeded, but its undo record could not be bound to the active target",
            "undo_history:target_identity");
    return result;
}

json_t* agent_handle_undo(json_t* arguments, json_t* effective)
{
    (void)arguments;
    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    const char* requestedAddress = json_string_value(json_object_get(effective, "addr"));
    undo_entry currentTarget;
    if(!capture_target_key(&currentTarget))
        return agent_core_error("TARGET_IDENTITY_UNAVAILABLE", "unable to bind undo history to the active target");

    undo_entry selected;
    bool found = false;
    size_t selectedIndex = 0;
    AcquireSRWLockShared(&g_undoLock);
    for(size_t i = g_undoHistory.size(); i > 0; i--)
    {
        const undo_entry& candidate = g_undoHistory[i - 1];
        if(same_target(candidate, currentTarget) && (!requestedAddress || _stricmp(candidate.address.c_str(), requestedAddress) == 0))
        {
            selected = candidate;
            selectedIndex = i - 1;
            found = true;
            break;
        }
    }
    ReleaseSRWLockShared(&g_undoLock);
    if(!found)
        return agent_core_error("NOTHING_TO_UNDO", requestedAddress ? "no patch can be undone at this address" : "no patch can be undone for this target");

    std::string before;
    json_t* readError = NULL;
    if(!read_memory_hex(selected.address.c_str(), selected.originalBytes.size() / 2, &before, &readError))
        return readError;
    json_t* mutation = write_memory_result(selected.address.c_str(), selected.originalBytes);
    std::string observed;
    json_t* readbackError = NULL;
    bool readback = read_memory_hex(selected.address.c_str(), selected.originalBytes.size() / 2, &observed, &readbackError);
    bool matched = readback && _stricmp(observed.c_str(), selected.originalBytes.c_str()) == 0;
    json_t* beforeValue = json_string(before.c_str());
    json_t* requestedValue = json_string(selected.originalBytes.c_str());
    json_t* observedValue = readback ? json_string(observed.c_str()) : json_null();
    json_t* verification = make_verification(beforeValue, requestedValue, observedValue, matched, "read_memory");
    json_decref(beforeValue);
    json_decref(requestedValue);
    json_decref(observedValue);
    if(!bridge_result_ok(mutation) || !matched)
    {
        json_object_set_new(verification, "rollback", rollback_memory(selected.address.c_str(), before));
        json_t* failure = !bridge_result_ok(mutation) ? agent_error_from_bridge(mutation, "undo patch") :
            readbackError ? readbackError : agent_core_error("VERIFICATION_FAILED", "undo readback did not match original bytes");
        if(readbackError && failure != readbackError)
            json_decref(readbackError);
        agent_core_set_verification(failure, verification);
        json_decref(mutation);
        return failure;
    }
    if(readbackError) json_decref(readbackError);
    json_decref(mutation);

    AcquireSRWLockExclusive(&g_undoLock);
    if(selectedIndex < g_undoHistory.size() && g_undoHistory[selectedIndex].sequence == selected.sequence)
        g_undoHistory.erase(g_undoHistory.begin() + selectedIndex);
    ReleaseSRWLockExclusive(&g_undoLock);

    json_t* data = json_object();
    json_object_set_new(data, "addr", json_string(selected.address.c_str()));
    json_object_set_new(data, "replaced", json_string(before.c_str()));
    json_object_set_new(data, "restored", json_string(observed.c_str()));
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "Restored original bytes at %s", selected.address.c_str());
    json_t* result = agent_core_ok(summary, data);
    agent_core_set_verification(result, verification);
    return result;
}

static json_t* breakpoint_items(json_t* result)
{
    return bridge_result_ok(result) ? json_object_get(bridge_result_data(result), "breakpoints") : NULL;
}

static json_t* find_breakpoint(json_t* items, const char* address, const char* type = NULL)
{
    if(!json_is_array(items))
        return NULL;
    size_t index = 0;
    json_t* item = NULL;
    json_array_foreach(items, index, item)
    {
        const char* candidate = json_string_value(json_object_get(item, "address"));
        const char* candidateType = json_string_value(json_object_get(item, "type"));
        if(candidate && _stricmp(candidate, address) == 0 &&
            (!type || (candidateType && _stricmp(candidateType, type) == 0)))
            return item;
    }
    return NULL;
}

static json_t* breakpoint_view(json_t* item)
{
    if(!json_is_object(item))
        return json_null();
    json_t* view = json_object();
    json_t* address = json_object_get(item, "address");
    json_object_set_new(view, "addr", modify_copy(address));
    json_object_set_new(view, "address", modify_copy(address));
    const char* fields[] = {
        "enabled", "active", "singleshoot", "name", "module", "slot", "type", "type_ex",
        "hw_size", "hit_count", "fast_resume", "silent", "break_condition", "log_text",
        "log_condition", "command_text", "command_condition"
    };
    for(size_t i = 0; i < sizeof(fields) / sizeof(fields[0]); i++)
    {
        json_t* value = json_object_get(item, fields[i]);
        if(value)
            json_object_set_new(view, fields[i], modify_copy(value));
    }
    json_t* breakCondition = json_object_get(item, "break_condition");
    json_object_set_new(view, "condition", breakCondition ? modify_copy(breakCondition) : json_string(""));
    const char* type = json_string_value(json_object_get(item, "type"));
    if(type && strcmp(type, "hardware") == 0)
    {
        json_t* typeExValue = json_object_get(item, "type_ex");
        json_t* hwSizeValue = json_object_get(item, "hw_size");
        unsigned long long typeEx = 0;
        unsigned long long hwSize = 0;
        bool typeExOk = typeExValue && agent_parse_quantity(typeExValue, 0, 0, 2, &typeEx);
        bool hwSizeOk = hwSizeValue && agent_parse_quantity(hwSizeValue, 0, 0, 3, &hwSize);
        const char* hwTypeName = !typeExOk ? NULL :
            typeEx == 0 ? "access" : typeEx == 1 ? "write" : "execute";
        const char* hwSizeName = !hwSizeOk ? NULL :
            hwSize == 0 ? "byte" : hwSize == 1 ? "word" : hwSize == 2 ? "dword" : "qword";
        json_object_set_new(view, "hw_type", hwTypeName ? json_string(hwTypeName) : json_null());
        json_object_set_new(view, "hw_size_name", hwSizeName ? json_string(hwSizeName) : json_null());
    }
    return view;
}

static json_t* validate_condition_expression(const std::string& expression)
{
    if(expression.empty())
        return NULL;
    if(expression.size() >= MAX_CONDITIONAL_EXPR_SIZE)
        return agent_core_error("INVALID_PARAM", "combined breakpoint condition is empty or too long");
    json_t* params = json_object();
    json_object_set_new(params, "expression", json_string(expression.c_str()));
    json_t* evaluated = invoke_bridge_command(CMD_EVALUATE, params);
    json_decref(params);
    if(!bridge_result_ok(evaluated))
    {
        json_t* error = agent_error_from_bridge(evaluated, "validate breakpoint condition");
        json_decref(evaluated);
        return error;
    }
    json_decref(evaluated);
    return NULL;
}

static std::string combined_condition(json_t* effective)
{
    const char* condition = json_string_value(json_object_get(effective, "condition"));
    if(condition)
        return condition;
    json_t* conditions = json_object_get(effective, "conditions");
    const char* op = json_string_value(json_object_get(effective, "op"));
    const char* joiner = op && strcmp(op, "or") == 0 ? "||" : "&&";
    std::string combined;
    if(json_is_array(conditions))
    {
        size_t index = 0;
        json_t* item = NULL;
        json_array_foreach(conditions, index, item)
        {
            const char* expression = json_string_value(item);
            if(!expression || !expression[0])
                return std::string();
            if(!combined.empty())
                combined += joiner;
            combined += "(";
            combined += expression;
            combined += ")";
        }
    }
    return combined;
}

static json_t* list_breakpoints_or_error(json_t** outError)
{
    json_t* result = invoke_bridge_command(CMD_GET_BREAKPOINTS);
    if(!bridge_result_ok(result) || !json_is_array(breakpoint_items(result)))
    {
        *outError = bridge_result_ok(result) ? agent_core_error("INVALID_RESPONSE", "get_breakpoints omitted breakpoints") :
            agent_error_from_bridge(result, "get_breakpoints");
        json_decref(result);
        return NULL;
    }
    return result;
}

static json_t* rollback_new_breakpoint(const char* address, const char* type)
{
    json_t* command = invoke_breakpoint_command(CMD_DELETE_BREAKPOINT, address, type);
    json_t* readbackError = NULL;
    json_t* list = list_breakpoints_or_error(&readbackError);
    json_t* observed = list ? find_breakpoint(breakpoint_items(list), address, type) : NULL;
    json_t* rollback = json_object();
    json_object_set_new(rollback, "attempted", json_true());
    json_object_set_new(rollback, "command_ok", json_boolean(bridge_result_ok(command)));
    json_object_set_new(rollback, "observed", breakpoint_view(observed));
    json_object_set_new(rollback, "matched", json_boolean(list && !observed));
    if(readbackError)
    {
        json_object_set_new(rollback, "readback_error", modify_copy(json_object_get(readbackError, "error")));
        json_decref(readbackError);
    }
    if(list)
        json_decref(list);
    json_decref(command);
    return rollback;
}

static bool supported_breakpoint_type(const char* type)
{
    return type && (strcmp(type, "normal") == 0 || strcmp(type, "hardware") == 0 ||
        strcmp(type, "memory") == 0);
}

static bool breakpoint_views_equal(json_t* expected, json_t* observed)
{
    if(!json_is_object(expected) || !json_is_object(observed))
        return false;
    json_t* expectedView = breakpoint_view(expected);
    json_t* observedView = breakpoint_view(observed);
    bool equal = json_equal(expectedView, observedView) != 0;
    json_decref(expectedView);
    json_decref(observedView);
    return equal;
}

static json_t* unsupported_restore_fields(json_t* snapshot)
{
    json_t* fields = json_array();
    struct boolean_field
    {
        const char* name;
        bool defaultValue;
    };
    static const boolean_field booleans[] = {
        {"singleshoot", false}, {"fast_resume", false}, {"silent", false}
    };
    for(size_t i = 0; i < sizeof(booleans) / sizeof(booleans[0]); i++)
    {
        json_t* value = json_object_get(snapshot, booleans[i].name);
        if(json_is_boolean(value) && (json_is_true(value) != booleans[i].defaultValue))
            json_array_append_new(fields, json_string(booleans[i].name));
    }
    static const char* textFields[] = {
        "name", "log_text", "log_condition", "command_text", "command_condition"
    };
    for(size_t i = 0; i < sizeof(textFields) / sizeof(textFields[0]); i++)
    {
        const char* value = json_string_value(json_object_get(snapshot, textFields[i]));
        if(value && value[0])
            json_array_append_new(fields, json_string(textFields[i]));
    }
    unsigned long long hitCount = 0;
    json_t* hitCountValue = json_object_get(snapshot, "hit_count");
    if(hitCountValue && agent_parse_quantity(hitCountValue, 0, 0, ULLONG_MAX, &hitCount) && hitCount != 0)
        json_array_append_new(fields, json_string("hit_count"));
    return fields;
}

static json_t* restore_breakpoint(json_t* snapshot)
{
    json_t* rollback = json_object();
    const char* address = json_string_value(json_object_get(snapshot, "address"));
    const char* type = json_string_value(json_object_get(snapshot, "type"));
    json_object_set_new(rollback, "attempted", json_false());
    if(!address || !supported_breakpoint_type(type))
    {
        json_object_set_new(rollback, "matched", json_false());
        json_object_set_new(rollback, "error", json_string("breakpoint snapshot cannot be restored by this bridge"));
        return rollback;
    }

    json_t* initialError = NULL;
    json_t* initialList = list_breakpoints_or_error(&initialError);
    json_t* initial = initialList ? find_breakpoint(breakpoint_items(initialList), address, type) : NULL;
    json_t* initialView = breakpoint_view(initial);
    if(initial && breakpoint_views_equal(snapshot, initial))
    {
        json_object_set_new(rollback, "observed", initialView);
        json_object_set_new(rollback, "matched", json_true());
        if(initialList) json_decref(initialList);
        if(initialError) json_decref(initialError);
        return rollback;
    }
    bool existed = initial != NULL;
    if(initialList) json_decref(initialList);
    if(initialError) json_decref(initialError);
    json_decref(initialView);

    json_object_set_new(rollback, "attempted", json_true());
    bool commandOk = true;
    bool recreated = !existed;
    json_t* snapshotView = breakpoint_view(snapshot);
    if(!existed)
    {
        json_t* params = address_params(address);
        json_object_set_new(params, "type", json_string(type));
        const char* hwType = json_string_value(json_object_get(snapshotView, "hw_type"));
        const char* hwSize = json_string_value(json_object_get(snapshotView, "hw_size_name"));
        json_object_set_new(params, "hw_type", json_string(hwType ? hwType : "execute"));
        json_object_set_new(params, "hw_size", json_string(hwSize ? hwSize : "dword"));
        json_t* create = invoke_bridge_command(CMD_SET_BREAKPOINT, params);
        json_decref(params);
        commandOk = bridge_result_ok(create);
        json_object_set_new(rollback, "create_ok", json_boolean(commandOk));
        json_decref(create);
    }

    json_t* currentError = NULL;
    json_t* currentList = list_breakpoints_or_error(&currentError);
    json_t* current = currentList ? find_breakpoint(breakpoint_items(currentList), address, type) : NULL;
    if(current)
    {
        const char* expectedCondition = json_string_value(json_object_get(snapshot, "break_condition"));
        const char* currentCondition = json_string_value(json_object_get(current, "break_condition"));
        expectedCondition = expectedCondition ? expectedCondition : "";
        currentCondition = currentCondition ? currentCondition : "";
        if(strcmp(expectedCondition, currentCondition) != 0)
        {
            json_t* params = address_params(address);
            json_object_set_new(params, "type", json_string(type));
            json_object_set_new(params, "condition", json_string(expectedCondition));
            json_t* condition = invoke_bridge_command(CMD_SET_BREAKPOINT_CONDITION, params);
            json_decref(params);
            bool conditionOk = bridge_result_ok(condition);
            commandOk = commandOk && conditionOk;
            json_object_set_new(rollback, "condition_ok", json_boolean(conditionOk));
            json_decref(condition);
        }

        json_t* expectedEnabled = json_object_get(snapshot, "enabled");
        json_t* currentEnabled = json_object_get(current, "enabled");
        if(json_is_boolean(expectedEnabled) && json_is_boolean(currentEnabled) &&
            json_is_true(expectedEnabled) != json_is_true(currentEnabled))
        {
            json_t* toggle = invoke_breakpoint_command(CMD_TOGGLE_BREAKPOINT, address, type);
            bool toggleOk = bridge_result_ok(toggle);
            commandOk = commandOk && toggleOk;
            json_object_set_new(rollback, "toggle_ok", json_boolean(toggleOk));
            json_decref(toggle);
        }
    }
    else
        commandOk = false;
    if(currentList) json_decref(currentList);
    if(currentError) json_decref(currentError);

    json_t* finalError = NULL;
    json_t* finalList = list_breakpoints_or_error(&finalError);
    json_t* finalBreakpoint = finalList ? find_breakpoint(breakpoint_items(finalList), address, type) : NULL;
    json_t* finalView = breakpoint_view(finalBreakpoint);
    bool matched = finalBreakpoint && breakpoint_views_equal(snapshot, finalBreakpoint);
    json_t* unsupported = recreated ? unsupported_restore_fields(snapshot) : json_array();
    if(json_array_size(unsupported) != 0)
        matched = false;
    json_object_set_new(rollback, "command_ok", json_boolean(commandOk));
    json_object_set_new(rollback, "observed", finalView);
    json_object_set_new(rollback, "matched", json_boolean(matched));
    json_object_set_new(rollback, "unsupported_fields", unsupported);
    if(finalError)
    {
        json_object_set_new(rollback, "readback_error", modify_copy(json_object_get(finalError, "error")));
        json_decref(finalError);
    }
    if(finalList) json_decref(finalList);
    json_decref(snapshotView);
    return rollback;
}

static bool breakpoint_collections_equal(json_t* expected, json_t* observed)
{
    if(!json_is_array(expected) || !json_is_array(observed) ||
        json_array_size(expected) != json_array_size(observed))
        return false;
    size_t index = 0;
    json_t* item = NULL;
    json_array_foreach(expected, index, item)
    {
        const char* address = json_string_value(json_object_get(item, "address"));
        const char* type = json_string_value(json_object_get(item, "type"));
        json_t* candidate = find_breakpoint(observed, address, type);
        if(!candidate || !breakpoint_views_equal(item, candidate))
            return false;
    }
    return true;
}

static bool rollback_matched(json_t* rollback)
{
    return json_is_object(rollback) && json_is_true(json_object_get(rollback, "matched"));
}

json_t* agent_handle_breakpoint(json_t* arguments, json_t* effective)
{
    (void)arguments;
    const char* action = json_string_value(json_object_get(effective, "action"));
    json_t* error = NULL;
    if(strcmp(action, "list") == 0)
    {
        json_t* list = list_breakpoints_or_error(&error);
        if(!list)
            return error;
        json_t* items = breakpoint_items(list);
        json_t* views = json_array();
        size_t index = 0;
        json_t* item = NULL;
        json_array_foreach(items, index, item)
            json_array_append_new(views, breakpoint_view(item));
        json_t* data = json_object();
        json_object_set_new(data, "breakpoints", views);
        char count[32] = {0};
        snprintf(count, sizeof(count), "%llu", (unsigned long long)json_array_size(items));
        json_object_set_new(data, "count", json_string(count));
        char summary[128] = {0};
        snprintf(summary, sizeof(summary), "%s breakpoint(s)", count);
        json_decref(list);
        return agent_core_ok(summary, data);
    }

    json_t* precondition = NULL;
    if(!agent_require_paused(&precondition))
        return precondition;
    json_t* beforeList = list_breakpoints_or_error(&error);
    if(!beforeList)
        return error;
    json_t* beforeItems = breakpoint_items(beforeList);

    if(strcmp(action, "clear_all") == 0)
    {
        size_t deleted = 0;
        bool commandsOk = true;
        size_t index = 0;
        json_t* item = NULL;
        json_array_foreach(beforeItems, index, item)
        {
            const char* type = json_string_value(json_object_get(item, "type"));
            const char* address = json_string_value(json_object_get(item, "address"));
            if(!address || !supported_breakpoint_type(type))
            {
                commandsOk = false;
                continue;
            }
            json_t* mutation = invoke_breakpoint_command(CMD_DELETE_BREAKPOINT, address, type);
            bool mutationOk = bridge_result_ok(mutation);
            commandsOk = commandsOk && mutationOk;
            if(mutationOk)
                deleted++;
            json_decref(mutation);
        }
        json_t* observedList = list_breakpoints_or_error(&error);
        json_t* observedItems = observedList ? breakpoint_items(observedList) : NULL;
        bool matched = commandsOk && json_is_array(observedItems) && json_array_size(observedItems) == 0;
        json_t* requested = json_string("no breakpoints");
        json_t* verification = make_verification(beforeItems, requested, observedItems, matched, "get_breakpoints");
        json_decref(requested);
        if(!matched)
        {
            json_t* rollbacks = json_array();
            bool restoreItemsMatched = true;
            bool restoreAttempted = false;
            json_array_foreach(beforeItems, index, item)
            {
                const char* type = json_string_value(json_object_get(item, "type"));
                if(!supported_breakpoint_type(type))
                    continue;
                json_t* itemRollback = restore_breakpoint(item);
                restoreItemsMatched = restoreItemsMatched && rollback_matched(itemRollback);
                restoreAttempted = restoreAttempted || json_is_true(json_object_get(itemRollback, "attempted"));
                json_array_append_new(rollbacks, itemRollback);
            }
            json_t* restoreError = NULL;
            json_t* restoredList = list_breakpoints_or_error(&restoreError);
            json_t* restoredItems = restoredList ? breakpoint_items(restoredList) : NULL;
            bool restored = restoreItemsMatched && breakpoint_collections_equal(beforeItems, restoredItems);
            json_t* rollback = json_object();
            json_object_set_new(rollback, "attempted", json_boolean(restoreAttempted));
            json_object_set_new(rollback, "matched", json_boolean(restored));
            json_object_set_new(rollback, "items", rollbacks);
            json_object_set_new(rollback, "observed", modify_copy(restoredItems));
            if(restoreError)
            {
                json_object_set_new(rollback, "readback_error", modify_copy(json_object_get(restoreError, "error")));
                json_decref(restoreError);
            }
            json_object_set_new(verification, "rollback", rollback);

            json_t* failure = error ? error : agent_core_error(commandsOk ? "VERIFICATION_FAILED" :
                "BREAKPOINT_FAILED", "clear_all failed independent readback verification");
            agent_core_set_verification(failure, verification);
            if(!restored)
                agent_add_warning(failure, "Breakpoint collection could not be fully restored after clear_all failure",
                    "breakpoint:clear_all_rollback");
            if(restoredList) json_decref(restoredList);
            if(observedList) json_decref(observedList);
            json_decref(beforeList);
            return failure;
        }
        json_t* data = json_object();
        char count[32] = {0};
        snprintf(count, sizeof(count), "%llu", (unsigned long long)deleted);
        json_object_set_new(data, "cleared", json_string(count));
        json_object_set_new(data, "breakpoints", json_array());
        json_t* result = agent_core_ok("All breakpoints cleared", data);
        agent_core_set_verification(result, verification);
        json_decref(observedList);
        json_decref(beforeList);
        return result;
    }

    const char* address = json_string_value(json_object_get(effective, "addr"));
    const char* requestedType = json_string_value(json_object_get(effective, "type"));
    json_t* before = find_breakpoint(beforeItems, address, requestedType);
    json_t* mutation = NULL;
    std::string requestedCondition;
    if(strcmp(action, "set") == 0)
    {
        if(before)
        {
            json_t* details = json_object();
            json_object_set_new(details, "breakpoint", breakpoint_view(before));
            json_decref(beforeList);
            return agent_core_error("ALREADY_EXISTS", "breakpoint already exists at the requested address", details);
        }
        requestedCondition = combined_condition(effective);
        if(json_t* conditionError = validate_condition_expression(requestedCondition))
        {
            json_decref(beforeList);
            return conditionError;
        }
        json_t* params = address_params(address);
        const char* type = json_string_value(json_object_get(effective, "type"));
        const char* hwType = json_string_value(json_object_get(effective, "hw_type"));
        const char* hwSize = json_string_value(json_object_get(effective, "hw_size"));
        json_object_set_new(params, "type", json_string(type));
        json_object_set_new(params, "hw_type", json_string(hwType));
        json_object_set_new(params, "hw_size", json_string(hwSize));
        mutation = invoke_bridge_command(CMD_SET_BREAKPOINT, params);
        json_decref(params);
        if(bridge_result_ok(mutation) && !requestedCondition.empty())
        {
            json_t* conditionParams = address_params(address);
            json_object_set_new(conditionParams, "type", json_string(requestedType));
            json_object_set_new(conditionParams, "condition", json_string(requestedCondition.c_str()));
            json_t* conditionMutation = invoke_bridge_command(CMD_SET_BREAKPOINT_CONDITION, conditionParams);
            json_decref(conditionParams);
            if(!bridge_result_ok(conditionMutation))
            {
                json_decref(mutation);
                mutation = conditionMutation;
            }
            else
                json_decref(conditionMutation);
        }
    }
    else if(strcmp(action, "delete") == 0)
    {
        if(!before)
        {
            json_decref(beforeList);
            return agent_core_error("NOT_FOUND", "breakpoint not found at the requested address");
        }
        mutation = invoke_breakpoint_command(CMD_DELETE_BREAKPOINT, address, requestedType);
    }
    else if(strcmp(action, "toggle") == 0)
    {
        if(!before)
        {
            json_decref(beforeList);
            return agent_core_error("NOT_FOUND", "breakpoint not found at the requested address");
        }
        mutation = invoke_breakpoint_command(CMD_TOGGLE_BREAKPOINT, address, requestedType);
    }
    else if(strcmp(action, "condition") == 0)
    {
        if(!before)
        {
            json_decref(beforeList);
            return agent_core_error("NOT_FOUND", "breakpoint not found at the requested address");
        }
        requestedCondition = combined_condition(effective);
        if(requestedCondition.empty() || requestedCondition.size() >= MAX_CONDITIONAL_EXPR_SIZE)
        {
            json_decref(beforeList);
            return agent_core_error("INVALID_PARAM", "combined breakpoint condition is empty or too long");
        }
        if(json_t* conditionError = validate_condition_expression(requestedCondition))
        {
            json_decref(beforeList);
            return conditionError;
        }
        json_t* params = address_params(address);
        json_object_set_new(params, "type", json_string(requestedType));
        json_object_set_new(params, "condition", json_string(requestedCondition.c_str()));
        mutation = invoke_bridge_command(CMD_SET_BREAKPOINT_CONDITION, params);
        json_decref(params);
    }

    if(!mutation || !bridge_result_ok(mutation))
    {
        json_t* failure = mutation ? agent_error_from_bridge(mutation, "breakpoint mutation") :
            agent_core_error("INVALID_ACTION", "unsupported breakpoint action");
        json_t* requested = json_object();
        json_object_set_new(requested, "action", json_string(action));
        json_object_set_new(requested, "addr", json_string(address));
        json_object_set_new(requested, "type", json_string(requestedType));
        if(!requestedCondition.empty())
            json_object_set_new(requested, "condition", json_string(requestedCondition.c_str()));
        json_t* beforeView = breakpoint_view(before);
        json_t* verification = make_verification(beforeView, requested, NULL, false, "get_breakpoints");
        json_t* rollback = strcmp(action, "set") == 0 ?
            rollback_new_breakpoint(address, requestedType) : restore_breakpoint(before);
        bool restored = rollback_matched(rollback);
        json_object_set_new(verification, "rollback", rollback);
        agent_core_set_verification(failure, verification);
        if(!restored)
            agent_add_warning(failure, "Breakpoint state could not be fully restored after mutation failure",
                "breakpoint:rollback");
        json_decref(beforeView);
        json_decref(requested);
        if(mutation) json_decref(mutation);
        json_decref(beforeList);
        return failure;
    }
    json_decref(mutation);

    json_t* observedList = list_breakpoints_or_error(&error);
    if(!observedList)
    {
        json_t* requested = json_object();
        json_object_set_new(requested, "action", json_string(action));
        json_object_set_new(requested, "addr", json_string(address));
        json_object_set_new(requested, "type", json_string(requestedType));
        if(!requestedCondition.empty())
            json_object_set_new(requested, "condition", json_string(requestedCondition.c_str()));
        json_t* beforeView = breakpoint_view(before);
        json_t* verification = make_verification(beforeView, requested, NULL, false, "get_breakpoints");
        json_t* rollback = strcmp(action, "set") == 0 ?
            rollback_new_breakpoint(address, requestedType) : restore_breakpoint(before);
        bool restored = rollback_matched(rollback);
        json_object_set_new(verification, "rollback", rollback);
        agent_core_set_verification(error, verification);
        if(!restored)
            agent_add_warning(error, "Breakpoint state could not be fully restored after readback failure",
                "breakpoint:rollback");
        json_decref(beforeView);
        json_decref(requested);
        json_decref(beforeList);
        return error;
    }
    json_t* observed = find_breakpoint(breakpoint_items(observedList), address, requestedType);
    bool matched = false;
    if(strcmp(action, "set") == 0)
    {
        const char* observedCondition = observed ? json_string_value(json_object_get(observed, "break_condition")) : NULL;
        bool enabled = observed && json_is_true(json_object_get(observed, "enabled"));
        bool hardwareMatched = true;
        if(observed && strcmp(requestedType, "hardware") == 0)
        {
            json_t* view = breakpoint_view(observed);
            const char* observedHwType = json_string_value(json_object_get(view, "hw_type"));
            const char* observedHwSize = json_string_value(json_object_get(view, "hw_size_name"));
            hardwareMatched = observedHwType && observedHwSize &&
                strcmp(observedHwType, json_string_value(json_object_get(effective, "hw_type"))) == 0 &&
                strcmp(observedHwSize, json_string_value(json_object_get(effective, "hw_size"))) == 0;
            json_decref(view);
        }
        matched = observed != NULL && enabled && hardwareMatched && (requestedCondition.empty() ||
            (observedCondition && strcmp(observedCondition, requestedCondition.c_str()) == 0));
    }
    else if(strcmp(action, "delete") == 0)
        matched = observed == NULL;
    else if(strcmp(action, "toggle") == 0)
    {
        json_t* expected = breakpoint_view(before);
        json_t* beforeEnabled = json_object_get(before, "enabled");
        if(json_is_boolean(beforeEnabled))
            json_object_set_new(expected, "enabled", json_boolean(!json_is_true(beforeEnabled)));
        json_t* observedState = breakpoint_view(observed);
        matched = json_is_boolean(beforeEnabled) && json_equal(expected, observedState) != 0;
        json_decref(observedState);
        json_decref(expected);
    }
    else if(strcmp(action, "condition") == 0)
    {
        json_t* expected = breakpoint_view(before);
        json_object_set_new(expected, "break_condition", json_string(requestedCondition.c_str()));
        json_object_set_new(expected, "condition", json_string(requestedCondition.c_str()));
        json_t* observedState = breakpoint_view(observed);
        matched = json_equal(expected, observedState) != 0;
        json_decref(observedState);
        json_decref(expected);
    }
    json_t* requested = json_object();
    json_object_set_new(requested, "action", json_string(action));
    json_object_set_new(requested, "addr", json_string(address));
    json_object_set_new(requested, "type", json_string(requestedType));
    if(!requestedCondition.empty())
        json_object_set_new(requested, "condition", json_string(requestedCondition.c_str()));
    json_t* beforeView = breakpoint_view(before);
    json_t* observedView = breakpoint_view(observed);
    json_t* verification = make_verification(beforeView, requested, observedView, matched, "get_breakpoints");
    json_decref(beforeView);
    json_decref(observedView);
    json_decref(requested);
    if(!matched)
    {
        json_t* rollback = strcmp(action, "set") == 0 ?
            rollback_new_breakpoint(address, requestedType) : restore_breakpoint(before);
        bool restored = rollback_matched(rollback);
        json_object_set_new(verification, "rollback", rollback);
        json_t* failure = agent_core_error("VERIFICATION_FAILED", "breakpoint readback did not match the requested state");
        agent_core_set_verification(failure, verification);
        if(!restored)
            agent_add_warning(failure, "Breakpoint state could not be fully restored after verification failure",
                "breakpoint:rollback");
        json_decref(observedList);
        json_decref(beforeList);
        return failure;
    }

    json_t* data = json_object();
    json_object_set_new(data, "action", json_string(action));
    json_object_set_new(data, "addr", json_string(address));
    if(strcmp(action, "delete") == 0)
        json_object_set_new(data, "deleted", json_true());
    else
        json_object_set_new(data, "breakpoint", breakpoint_view(observed));
    if(strcmp(action, "toggle") == 0)
        json_object_set_new(data, "enabled", modify_copy(json_object_get(observed, "enabled")));
    if(strcmp(action, "condition") == 0)
        json_object_set_new(data, "condition", json_string(requestedCondition.c_str()));
    char summary[256] = {0};
    snprintf(summary, sizeof(summary), "Breakpoint %s verified at %s", action, address);
    json_t* result = agent_core_ok(summary, data);
    agent_core_set_verification(result, verification);
    json_decref(observedList);
    json_decref(beforeList);
    return result;
}
