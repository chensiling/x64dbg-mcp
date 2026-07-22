#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Disassembly helpers
// ---------------------------------------------------------------------------

static const char* disasm_instruction_type_name(DISASM_INSTRTYPE type)
{
    switch(type)
    {
    case instr_branch:
        return "branch";
    case instr_stack:
        return "stack";
    default:
        return "normal";
    }
}

static void copy_instruction_token(instruction_token_span token, char* out, size_t outSize)
{
    if(!out || !outSize)
        return;
    out[0] = '\0';
    if(!token.begin)
        return;
    size_t length = token.length;
    if(length >= outSize)
        length = outSize - 1;
    for(size_t i = 0; i < length; i++)
        out[i] = instruction_ascii_lower(token.begin[i]);
    out[length] = '\0';
}

static json_t* build_memory_read_fact(duint address, size_t width)
{
    json_t* read = json_object();
    json_object_set_new(read, "method", json_string("DbgMemRead"));
    json_object_set_new(read, "width", quantity_json(duint(width)));

    if(width == 0 || width > 64)
    {
        json_object_set_new(read, "available", json_false());
        json_object_set_new(read, "scalar_available", json_false());
        json_object_set_new(read, "limitation", json_string("declared operand width is unavailable or unsupported; value omitted"));
        return read;
    }

    unsigned char bytes[64] = {0};
    bool readOk = DbgMemRead(address, bytes, duint(width));
    json_object_set_new(read, "available", json_boolean(readOk));
    bool scalarAvailable = can_publish_memory_scalar(width, readOk, sizeof(duint));
    json_object_set_new(read, "scalar_available", json_boolean(scalarAvailable));
    if(!readOk)
    {
        json_object_set_new(read, "limitation", json_string("memory read failed for the full declared operand width; value omitted"));
        return read;
    }

    char encoded[129] = {0};
    hex_encode(bytes, width, encoded);
    json_object_set_new(read, "bytes", json_string(encoded));
    if(scalarAvailable)
    {
        duint scalar = 0;
        memcpy(&scalar, bytes, width);
        json_object_set_new(read, "scalar_value", addr_json(scalar));
        json_object_set_new(read, "byte_order", json_string("little"));
    }
    return read;
}

static json_t* build_unavailable_memory_read(size_t width, const char* limitation)
{
    json_t* read = json_object();
    json_object_set_new(read, "method", json_string("DbgMemRead"));
    json_object_set_new(read, "width", quantity_json(duint(width)));
    json_object_set_new(read, "available", json_false());
    json_object_set_new(read, "scalar_available", json_false());
    json_object_set_new(read, "limitation", json_string(limitation));
    return read;
}

json_t* describe_disasm_address(duint addr, char* outDisplay, size_t displaySize, char* outSymbol, size_t symbolSize)
{
    char addressText[32] = {0};
    snprintf(addressText, sizeof(addressText), "%016llX", (unsigned long long)addr);
    if(outDisplay && displaySize)
        snprintf(outDisplay, displaySize, "%s", addressText);
    if(outSymbol && symbolSize)
        outSymbol[0] = '\0';

    json_t* details = json_object();
    json_object_set_new(details, "address", addr_json(addr));
    json_object_set_new(details, "address_text", json_string(addressText));

    const DBGFUNCTIONS* funcs = DbgFunctions();
    duint base = funcs && funcs->ModBaseFromAddr ? funcs->ModBaseFromAddr(addr) : 0;
    char module[MAX_MODULE_SIZE] = {0};
    if(base && funcs && funcs->ModNameFromAddr)
    {
        funcs->ModNameFromAddr(addr, module, false);
        json_object_set_new(details, "module", json_string(module));
        json_object_set_new(details, "module_base", addr_json(base));
        json_object_set_new(details, "rva", addr_json(addr - base));
    }

    bool hasSymbol = false;
    char qualified[512] = {0};
    SYMBOLINFO sym = {0};
    if(DbgGetSymbolInfoAt(addr, &sym))
    {
        const char* name = sym.undecoratedSymbol && sym.undecoratedSymbol[0] ? sym.undecoratedSymbol : sym.decoratedSymbol;
        if(name && name[0])
        {
            hasSymbol = true;
            duint displacement = addr >= sym.addr ? addr - sym.addr : 0;
            if(module[0])
                snprintf(qualified, sizeof(qualified), "%s.%s", module, name);
            else
                snprintf(qualified, sizeof(qualified), "%s", name);
            if(displacement)
                snprintf(qualified + strlen(qualified), sizeof(qualified) - strlen(qualified), "+0x%llX", (unsigned long long)displacement);

            json_object_set_new(details, "symbol", json_string(qualified));
            json_object_set_new(details, "symbol_name", json_string(name));
            json_object_set_new(details, "symbol_addr", addr_json(sym.addr));
            json_object_set_new(details, "symbol_displacement", addr_json(displacement));
            json_object_set_new(details, "symbol_ordinal", quantity_json(duint(sym.ordinal)));
            if(sym.decoratedSymbol && sym.decoratedSymbol[0])
                json_object_set_new(details, "decorated", json_string(sym.decoratedSymbol));
            if(sym.undecoratedSymbol && sym.undecoratedSymbol[0])
                json_object_set_new(details, "undecorated", json_string(sym.undecoratedSymbol));
        }
        if(sym.freeDecorated && sym.decoratedSymbol)
            BridgeFree(sym.decoratedSymbol);
        if(sym.freeUndecorated && sym.undecoratedSymbol)
            BridgeFree(sym.undecoratedSymbol);
    }

    char label[MAX_LABEL_SIZE] = {0};
    if(!hasSymbol && DbgGetLabelAt(addr, SEG_DEFAULT, label) && label[0])
    {
        if(module[0])
            snprintf(qualified, sizeof(qualified), "%s.%s", module, label);
        else
            snprintf(qualified, sizeof(qualified), "%s", label);
        json_object_set_new(details, "symbol", json_string(qualified));
        json_object_set_new(details, "label", json_string(label));
        hasSymbol = true;
    }

    char comment[MAX_COMMENT_SIZE] = {0};
    if(DbgGetCommentAt(addr, comment) && comment[0])
        json_object_set_new(details, "comment", json_string(comment));

    char display[640] = {0};
    if(hasSymbol && qualified[0])
    {
        snprintf(display, sizeof(display), "%s <%s>", addressText, qualified);
        if(outSymbol && symbolSize)
            snprintf(outSymbol, symbolSize, "%s", qualified);
    }
    else if(module[0] && base)
    {
        snprintf(qualified, sizeof(qualified), "%s+0x%llX", module, (unsigned long long)(addr - base));
        snprintf(display, sizeof(display), "%s <%s>", addressText, qualified);
    }
    else
    {
        snprintf(display, sizeof(display), "%s", addressText);
    }
    json_object_set_new(details, "display", json_string(display));
    if(outDisplay && displaySize)
        snprintf(outDisplay, displaySize, "%s", display);

    return details;
}

// ---------------------------------------------------------------------------
// Structured operand facts
// ---------------------------------------------------------------------------

static void copy_register_name(instruction_token_span token, char* out, size_t outSize)
{
    token = instruction_trim_token(token);
    if(token.length >= 3 && token.begin[0] == '{' && token.begin[token.length - 1] == '}')
    {
        token.begin++;
        token.length -= 2;
    }
    copy_instruction_token(token, out, outSize);
}

static bool read_paused_register(const char* name, duint* outValue)
{
    if(!name || !name[0] || !outValue)
        return false;
    if(!DbgIsDebugging() || DbgIsRunning())
        return false;
    bool success = false;
    duint value = DbgEval(name, &success);
    if(!success)
        return false;
    *outValue = value;
    return true;
}

// Computes base + index*scale + displacement. Register terms require a paused target;
// rip-relative operands are already resolved to an absolute address by DbgDisasmFastAt.
static bool resolve_memory_effective_address(const memory_operand_parts* parts, const BASIC_INSTRUCTION_INFO* basicinfo, duint* outAddress)
{
    if(!parts || !basicinfo || !outAddress || parts->segment_override)
        return false;

    if(parts->has_base && instruction_token_equals(parts->base_register, "rip"))
    {
        if((basicinfo->type & TYPE_MEMORY) == 0)
            return false;
        *outAddress = basicinfo->memory.value;
        return true;
    }

    duint effective = 0;
    if(parts->has_base)
    {
        char baseName[16] = {0};
        copy_register_name(parts->base_register, baseName, sizeof(baseName));
        duint baseValue = 0;
        if(!read_paused_register(baseName, &baseValue))
            return false;
        effective = baseValue;
    }
    if(parts->has_index)
    {
        char indexName[16] = {0};
        copy_register_name(parts->index_register, indexName, sizeof(indexName));
        duint indexValue = 0;
        if(!read_paused_register(indexName, &indexValue))
            return false;
        effective += indexValue * duint(parts->scale);
    }
    if((basicinfo->type & TYPE_MEMORY) != 0)
        effective += basicinfo->memory.value;
    *outAddress = effective;
    return true;
}

struct operand_parse_result
{
    json_t* operands;
    bool hasMemoryOperand;
    bool memoryAddressKnown;
    duint memoryAddress;
};

// Text parsing decides operand count, order and type; immediate/displacement/branch
// values come from DbgDisasmFastAt. Any uncertainty yields a NULL operands array.
static operand_parse_result build_instruction_operands(instruction_token_span mnemonic, const BASIC_INSTRUCTION_INFO* basicinfo, bool decoded, duint instructionAddress, duint instructionSize)
{
    operand_parse_result result = {};
    if(!basicinfo || !decoded || !mnemonic.begin)
        return result;

    instruction_operand_list operandList = split_instruction_operands(mnemonic.begin + mnemonic.length);
    if(operandList.overflow || operandList.malformed)
        return result;

    bool hasBranchTarget = (basicinfo->type & TYPE_ADDR) != 0;
    bool ripRelative = false;
    size_t immediateCount = 0;
    size_t memoryCount = 0;
    int kinds[6] = {0};
    memory_operand_parts memoryParts = {};
    bool parsed = true;
    for(size_t i = 0; i < operandList.count && parsed; i++)
    {
        instruction_token_span token = instruction_trim_token(operandList.tokens[i]);
        bool targetSlot = hasBranchTarget && i + 1 == operandList.count;
        if(register_width_bits(token))
            kinds[i] = instruction_operand_register;
        else if(is_memory_token(token))
        {
            kinds[i] = instruction_operand_memory;
            memoryCount++;
            memory_operand_parts parsedMemory = parse_memory_operand(token);
            if(!parsedMemory.valid)
                parsed = false;
            else
                memoryParts = parsedMemory;
        }
        else if(is_immediate_token(token))
        {
            kinds[i] = instruction_operand_immediate;
            immediateCount++;
        }
        else if(targetSlot)
            kinds[i] = instruction_operand_immediate;   // symbolic branch target text
        else
            parsed = false;
    }
    if(immediateCount > 1 || memoryCount > 1)
        parsed = false;   // DbgDisasmFastAt only reports the last immediate / memory operand
    if(immediateCount == 1 && (basicinfo->type & (TYPE_VALUE | TYPE_ADDR)) == 0)
        parsed = false;   // no authoritative immediate value available
    if(memoryCount == 1)
    {
        ripRelative = memoryParts.has_base && instruction_token_equals(memoryParts.base_register, "rip");
        if(ripRelative && (basicinfo->type & TYPE_MEMORY) == 0)
            parsed = false;
        if(memoryParts.has_displacement && (basicinfo->type & TYPE_MEMORY) == 0)
            parsed = false;
        if(!ripRelative && !memoryParts.has_displacement && (basicinfo->type & TYPE_MEMORY) != 0)
            parsed = false;
    }
    if(!parsed)
        return result;

    json_t* operands = json_array();
    json_t* memoryOperand = NULL;
    for(size_t i = 0; i < operandList.count; i++)
    {
        instruction_token_span token = instruction_trim_token(operandList.tokens[i]);
        bool targetSlot = hasBranchTarget && i + 1 == operandList.count;
        json_t* operand = json_object();
        if(kinds[i] == instruction_operand_register)
        {
            char name[16] = {0};
            copy_register_name(token, name, sizeof(name));
            json_object_set_new(operand, "type", json_string("register"));
            json_object_set_new(operand, "name", json_string(name));
            json_object_set_new(operand, "width_bits", quantity_json(duint(register_width_bits(token))));
        }
        else if(kinds[i] == instruction_operand_immediate)
        {
            json_object_set_new(operand, "type", json_string("immediate"));
            json_object_set_new(operand, "value", addr_json(targetSlot ? basicinfo->addr : basicinfo->value.value));
            if((basicinfo->type & TYPE_VALUE) != 0 && basicinfo->value.size > 0)
                json_object_set_new(operand, "width_bits", quantity_json(duint(basicinfo->value.size) * 8));
        }
        else
        {
            char baseName[16] = {0};
            char indexName[16] = {0};
            if(memoryParts.has_base)
                copy_register_name(memoryParts.base_register, baseName, sizeof(baseName));
            if(memoryParts.has_index)
                copy_register_name(memoryParts.index_register, indexName, sizeof(indexName));
            json_object_set_new(operand, "type", json_string("memory"));
            if(basicinfo->memory.size > 0)
                json_object_set_new(operand, "width_bits", quantity_json(duint(basicinfo->memory.size) * 8));
            json_object_set_new(operand, "base_register", baseName[0] ? json_string(baseName) : json_null());
            json_object_set_new(operand, "index_register", indexName[0] ? json_string(indexName) : json_null());
            json_object_set_new(operand, "scale", quantity_json(duint(memoryParts.scale)));
            duint displacement = 0;
            if((basicinfo->type & TYPE_MEMORY) != 0)
            {
                displacement = basicinfo->memory.value;
                if(ripRelative)
                    displacement -= instructionAddress + instructionSize;   // report the raw displacement
            }
            json_object_set_new(operand, "displacement", addr_json(displacement));
            memoryOperand = operand;
        }
        if(targetSlot)
        {
            json_object_set_new(operand, "role", json_string("branch_target"));
            json_t* targetDetails = describe_disasm_address(basicinfo->addr, NULL, 0, NULL, 0);
            json_t* resolved = json_object();
            json_t* module = json_object_get(targetDetails, "module");
            json_t* symbol = json_object_get(targetDetails, "symbol");
            if(module)
                json_object_set_new(resolved, "module", json_incref(module));
            if(symbol)
                json_object_set_new(resolved, "symbol", json_incref(symbol));
            if(json_object_size(resolved))
                json_object_set_new(operand, "resolved", resolved);
            else
                json_decref(resolved);
            json_decref(targetDetails);
        }
        json_array_append_new(operands, operand);
    }
    result.operands = operands;
    if(memoryOperand)
    {
        result.hasMemoryOperand = true;
        duint effective = 0;
        if(resolve_memory_effective_address(&memoryParts, basicinfo, &effective))
        {
            result.memoryAddressKnown = true;
            result.memoryAddress = effective;
            json_object_set_new(memoryOperand, "effective_address", addr_json(effective));
        }
    }
    return result;
}

void handle_disassemble(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;
    duint count = 1;
    duint endAddr = 0;
    get_int_param(params, "count", 1, &count);
    if(json_object_get(params, "end"))
    {
        duint e = 0;
        if(!require_addr_param(params, "end", id, &e, out_resp))
            return;
        if(e > addr)
            endAddr = e;
    }
    if(count < 1) count = 1;
    if(count > 256) count = 256;

    json_t* instructions = json_array();
    char* text = (char*)BridgeAlloc(HTTP_BUFFER_SIZE);
    size_t textLen = 0;
    if(text)
    {
        textLen += snprintf(text + textLen, HTTP_BUFFER_SIZE - textLen,
            "%-56s  %-30s  %s\n",
            "Address / Symbol",
            "Bytes",
            "Instruction");
        textLen += snprintf(text + textLen, HTTP_BUFFER_SIZE - textLen,
            "%-56s  %-30s  %s\n",
            "--------------------------------------------------------",
            "------------------------------",
            "----------------");
    }
    duint cur = addr;
    int i = 0;
    while(i < (int)count && (!endAddr || cur < endAddr))
    {
        BASIC_INSTRUCTION_INFO basicinfo = {0};
        DbgDisasmFastAt(cur, &basicinfo);

        DISASM_INSTR instr = {0};
        DbgDisasmAt(cur, &instr);
        int instructionSize = basicinfo.size > 0 ? basicinfo.size : instr.instr_size;

        json_t* entry = json_object();
        char display[640] = {0};
        char symbol[512] = {0};
        char addressText[32] = {0};
        snprintf(addressText, sizeof(addressText), "%016llX", (unsigned long long)cur);
        json_t* symbolDetails = describe_disasm_address(cur, display, sizeof(display), symbol, sizeof(symbol));
        json_object_set_new(entry, "address", addr_json(cur));
        json_object_set_new(entry, "address_text", json_string(addressText));
        json_object_set_new(entry, "display", json_string(display[0] ? display : ""));
        if(symbol[0])
            json_object_set_new(entry, "symbol", json_string(symbol));
        json_object_set_new(entry, "symbol_details", symbolDetails);
        json_object_set_new(entry, "instruction", json_string(instr.instruction));
        instruction_text_parts instructionParts = parse_instruction_text(instr.instruction);
        char mnemonic[64] = {0};
        copy_instruction_token(instructionParts.mnemonic, mnemonic, sizeof(mnemonic));
        json_object_set_new(entry, "mnemonic", json_string(mnemonic));
        json_object_set_new(entry, "mnemonic_source", json_string("instruction_text_after_prefixes"));
        json_t* prefixes = json_array();
        for(size_t prefixIndex = 0; prefixIndex < instructionParts.prefixCount; prefixIndex++)
        {
            char prefix[32] = {0};
            copy_instruction_token(instructionParts.prefixes[prefixIndex], prefix, sizeof(prefix));
            json_array_append_new(prefixes, json_string(prefix));
        }
        json_object_set_new(entry, "prefixes", prefixes);
        json_object_set_new(entry, "instruction_type", json_string(disasm_instruction_type_name(instr.type)));
        bool decoded = instructionSize > 0 && mnemonic[0] && strcmp(mnemonic, "???") != 0;
        json_object_set_new(entry, "decoded", json_boolean(decoded));
        json_object_set_new(entry, "size", quantity_json(instructionSize > 0 ? duint(instructionSize) : 0));
        json_object_set_new(entry, "branch", json_boolean(basicinfo.branch));
        json_object_set_new(entry, "call", json_boolean(basicinfo.call));
        json_object_set_new(entry, "branch_kind", json_string(basicinfo.call ? "call" : basicinfo.branch ? "branch" : "none"));
        bool hasBranchTarget = (basicinfo.type & TYPE_ADDR) != 0;
        json_object_set_new(entry, "has_branch_target", json_boolean(hasBranchTarget));
        if(hasBranchTarget)
        {
            json_object_set_new(entry, "branch_target", addr_json(basicinfo.addr));
            json_object_set_new(entry, "branch_dest", addr_json(basicinfo.addr));
        }

        operand_parse_result operandFacts = build_instruction_operands(
            instructionParts.mnemonic, &basicinfo, decoded, cur,
            duint(instructionSize > 0 ? instructionSize : 0));
        json_object_set_new(entry, "operands_parsed", json_boolean(operandFacts.operands != NULL));
        if(operandFacts.operands)
            json_object_set_new(entry, "operands", operandFacts.operands);

        if((basicinfo.type & TYPE_VALUE) != 0)
        {
            json_t* immediate = json_object();
            json_object_set_new(immediate, "value", addr_json(basicinfo.value.value));
            json_object_set_new(immediate, "size", quantity_json(duint(basicinfo.value.size)));
            json_object_set_new(entry, "immediate", immediate);
        }
        if((basicinfo.type & TYPE_MEMORY) != 0 || operandFacts.hasMemoryOperand)
        {
            json_t* memory = json_object();
            json_object_set_new(memory, "expression", json_string(basicinfo.memory.mnemonic));
            json_object_set_new(memory, "displacement_or_address", addr_json(basicinfo.memory.value));
            json_object_set_new(memory, "size", quantity_json(duint(basicinfo.memory.size)));
            json_object_set_new(memory, "has_displacement_metadata", json_boolean((basicinfo.type & TYPE_MEMORY) != 0));
            if(operandFacts.memoryAddressKnown)
            {
                json_object_set_new(memory, "effective_address", addr_json(operandFacts.memoryAddress));
                size_t memoryWidth = select_memory_read_width(true, true, size_t(basicinfo.memory.size));
                json_object_set_new(memory, "read", build_memory_read_fact(operandFacts.memoryAddress, memoryWidth));
            }
            else
                json_object_set_new(memory, "read", build_unavailable_memory_read(
                    size_t(basicinfo.memory.size), "effective address is unavailable; value omitted"));
            json_object_set_new(entry, "memory", memory);
        }
        char bytesText[96] = {0};
        if(instructionSize > 0 && instructionSize <= 32)
        {
            unsigned char bytes[32] = {0};
            bool bytesOk = DbgMemRead(cur, bytes, duint(instructionSize));
            json_object_set_new(entry, "bytes_ok", json_boolean(bytesOk));
            if(bytesOk)
            {
                char hex[65] = {0};
                char spaced[96] = {0};
                hex_encode(bytes, size_t(instructionSize), hex);
                for(int j = 0; j < instructionSize; j++)
                {
                    char* out = spaced + j * 3;
                    if(j + 1 < instructionSize)
                        snprintf(out, 4, "%02X ", bytes[j]);
                    else
                        snprintf(out, 3, "%02X", bytes[j]);
                }
                json_object_set_new(entry, "bytes", json_string(hex));
                json_object_set_new(entry, "bytes_text", json_string(spaced));
                snprintf(bytesText, sizeof(bytesText), "%s", spaced);
            }
        }
        char line[1024] = {0};
        snprintf(line, sizeof(line), "%-56s  %-30s  %s",
            display[0] ? display : addressText,
            bytesText,
            instr.instruction);
        json_object_set_new(entry, "line", json_string(line));
        if(text && textLen < HTTP_BUFFER_SIZE - 2)
        {
            int written = snprintf(text + textLen, HTTP_BUFFER_SIZE - textLen, "%s\n", line);
            if(written > 0)
                textLen += (size_t)written < HTTP_BUFFER_SIZE - textLen ? (size_t)written : HTTP_BUFFER_SIZE - textLen - 1;
        }
        json_array_append_new(instructions, entry);

        i++;
        if(instructionSize <= 0 || cur > ~duint(0) - duint(instructionSize))
            break;
        cur += duint(instructionSize);
    }

    json_t* data = json_object();
    json_object_set_new(data, "address", addr_json(addr));
    json_object_set_new(data, "count", quantity_json(count));
    if(text)
    {
        json_object_set_new(data, "text", json_string(text));
        BridgeFree(text);
    }
    json_object_set_new(data, "instructions", instructions);
    *out_resp = build_value_response(id, data);
}

// ---------------------------------------------------------------------------
// Assemble / Run-to / Set EIP
// ---------------------------------------------------------------------------

void handle_assemble(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;
    if(!json_is_string(json_object_get(params, "instruction")))
    {
        *out_resp = build_error_response_code(id, "INVALID_PARAM", "assemble requires instruction (string)");
        return;
    }
    const char* instruction = json_string_value(json_object_get(params, "instruction"));

    char error[MAX_ERROR_SIZE] = {0};
    unsigned char bytes[32] = {0};
    int assembledSize = 0;
    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->Assemble)
    {
        *out_resp = build_error_response_code(id, "UNAVAILABLE", "assembler API is unavailable");
        return;
    }
    bool ok = funcs->Assemble(addr, bytes, &assembledSize, instruction, error);
    if(!ok || assembledSize <= 0 || assembledSize > (int)sizeof(bytes))
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", error[0] ? error : "assemble failed");
        return;
    }

    bool shouldWrite = true;
    json_t* writeValue = json_object_get(params, "write");
    if(json_is_string(writeValue))
    {
        const char* writeText = json_string_value(writeValue);
        if(writeText && (_stricmp(writeText, "false") == 0 || strcmp(writeText, "0") == 0))
            shouldWrite = false;
    }

    if(shouldWrite && !DbgMemWrite(addr, bytes, (duint)assembledSize))
    {
        *out_resp = build_error_response_code(id, "WRITE_FAILED", "failed to write assembled bytes");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "instruction", json_string(instruction));
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "write", json_boolean(shouldWrite));
    json_object_set_new(data, "written", quantity_json(shouldWrite ? (duint)assembledSize : 0));
    json_object_set_new(data, "size", quantity_json((duint)assembledSize));
    char hex[65] = {0};
    hex_encode(bytes, (size_t)assembledSize, hex);
    json_object_set_new(data, "bytes", json_string(hex));
    *out_resp = build_value_response(id, data);
}

