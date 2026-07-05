#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Disassembly helpers
// ---------------------------------------------------------------------------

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
            json_object_set_new(details, "symbol_ordinal", json_integer(sym.ordinal));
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

void handle_disassemble(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!get_addr_param(params, "addr", &addr))
    {
        *out_resp = build_error_response(id, "disassemble requires addr (hex string)");
        return;
    }
    duint count = 1;
    duint endAddr = 0;
    get_int_param(params, "count", 1, &count);
    if(json_is_string(json_object_get(params, "end")))
    {
        duint e = 0;
        if(!get_addr_param(params, "end", &e))
        {
            *out_resp = build_error_response(id, "disassemble end must be a 0x hex string");
            return;
        }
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
        json_object_set_new(entry, "size", addr_json(basicinfo.size));
        char bytesText[96] = {0};
        if(basicinfo.size > 0 && basicinfo.size <= 32)
        {
            unsigned char bytes[32] = {0};
            bool bytesOk = DbgMemRead(cur, bytes, basicinfo.size);
            json_object_set_new(entry, "bytes_ok", json_boolean(bytesOk));
            if(bytesOk)
            {
                char hex[65] = {0};
                char spaced[96] = {0};
                hex_encode(bytes, basicinfo.size, hex);
                for(int j = 0; j < basicinfo.size; j++)
                {
                    char* out = spaced + j * 3;
                    if(j + 1 < basicinfo.size)
                        snprintf(out, 4, "%02X ", bytes[j]);
                    else
                        snprintf(out, 3, "%02X", bytes[j]);
                }
                json_object_set_new(entry, "bytes", json_string(hex));
                json_object_set_new(entry, "bytes_text", json_string(spaced));
                snprintf(bytesText, sizeof(bytesText), "%s", spaced);
            }
        }
        if(basicinfo.branch)
        {
            json_object_set_new(entry, "branch", json_true());
            json_object_set_new(entry, "branch_dest", addr_json(basicinfo.addr));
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
        if(basicinfo.size <= 0)
            break;
        cur += basicinfo.size;
    }

    json_t* data = json_object();
    json_object_set_new(data, "address", addr_json(addr));
    json_object_set_new(data, "count", addr_json(count));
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
    if(!get_addr_param(params, "addr", &addr) ||
       !json_is_string(json_object_get(params, "instruction")))
    {
        *out_resp = build_error_response(id, "assemble requires addr (hex string) and instruction (string)");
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
    json_object_set_new(data, "written", addr_json(shouldWrite ? (duint)assembledSize : 0));
    json_object_set_new(data, "size", addr_json((duint)assembledSize));
    char hex[65] = {0};
    hex_encode(bytes, (size_t)assembledSize, hex);
    json_object_set_new(data, "bytes", json_string(hex));
    *out_resp = build_value_response(id, data);
}

