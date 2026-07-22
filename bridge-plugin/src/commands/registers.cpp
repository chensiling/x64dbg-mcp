#include "bridge_plugin.h"
#include <string.h>
#include <cmath>

// ---------------------------------------------------------------------------
// Registers
// ---------------------------------------------------------------------------

static bool is_scalar_register_name(const char* name)
{
    static const char* names[] = {
        "rax", "rbx", "rcx", "rdx", "rsp", "rbp", "rsi", "rdi",
        "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rip",
        "eax", "ebx", "ecx", "edx", "esp", "ebp", "esi", "edi",
        "r8d", "r9d", "r10d", "r11d", "r12d", "r13d", "r14d", "r15d", "eip",
        "ax", "bx", "cx", "dx", "sp", "bp", "si", "di",
        "r8w", "r9w", "r10w", "r11w", "r12w", "r13w", "r14w", "r15w", "ip",
        "al", "ah", "bl", "bh", "cl", "ch", "dl", "dh", "spl", "bpl", "sil", "dil",
        "r8b", "r9b", "r10b", "r11b", "r12b", "r13b", "r14b", "r15b",
        "cax", "cbx", "ccx", "cdx", "csp", "cbp", "csi", "cdi", "cip",
        "eflags", "rflags", "cs", "ds", "es", "fs", "gs", "ss",
        "dr0", "dr1", "dr2", "dr3", "dr6", "dr7", "mxcsr",
    };

    if(!name || !name[0])
        return false;
    for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        if(_stricmp(name, names[i]) == 0)
            return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// Register value resolution (deterministic derivations for LLM consumers)
// ---------------------------------------------------------------------------

// Translate MEMORY_BASIC_INFORMATION.Protect to an "rwx"-style triplet.
static const char* protection_string(DWORD protect)
{
    switch(protect & 0xFF)
    {
    case PAGE_READONLY:
        return "r--";
    case PAGE_READWRITE:
    case PAGE_WRITECOPY:
        return "rw-";
    case PAGE_EXECUTE:
        return "--x";
    case PAGE_EXECUTE_READ:
        return "r-x";
    case PAGE_EXECUTE_READWRITE:
    case PAGE_EXECUTE_WRITECOPY:
        return "rwx";
    default:
        return "---";
    }
}

// Classify a full-width register value. At most one page query per call;
// fields that cannot be resolved are omitted rather than guessed.
static json_t* resolve_register_value(duint value)
{
    json_t* resolved = json_object();
    if(value == 0)
    {
        json_object_set_new(resolved, "kind", json_string("zero"));
        return resolved;
    }

    MEMORY_BASIC_INFORMATION mbi = {0};
    HANDLE process = DbgGetProcessHandle();
    SIZE_T queried = process ? VirtualQueryEx(process, (LPCVOID)value, &mbi, sizeof(mbi)) : 0;
    if(!queried || mbi.State != MEM_COMMIT)
    {
        if(value < 0x10000)
        {
            json_object_set_new(resolved, "kind", json_string("small_int"));
            json_object_set_new(resolved, "value", quantity_json(value));
        }
        else
        {
            json_object_set_new(resolved, "kind", json_string("unmapped"));
        }
        return resolved;
    }

    const char* protection = protection_string(mbi.Protect);
    bool executable = strchr(protection, 'x') != NULL;
    json_object_set_new(resolved, "kind", json_string(executable ? "code_pointer" : "data_pointer"));
    json_object_set_new(resolved, "protection", json_string(protection));

    const DBGFUNCTIONS* funcs = DbgFunctions();
    char module[MAX_MODULE_SIZE] = {0};
    if(funcs && funcs->ModNameFromAddr && funcs->ModNameFromAddr(value, module, true) && module[0])
        json_object_set_new(resolved, "module", json_string(module));

    char symbol[512] = {0};
    json_t* details = describe_disasm_address(value, NULL, 0, symbol, sizeof(symbol));
    if(details)
        json_decref(details);
    if(symbol[0])
        json_object_set_new(resolved, "symbol", json_string(symbol));
    return resolved;
}

// ---------------------------------------------------------------------------
// xmm floating-point decoding helpers
// ---------------------------------------------------------------------------

// JSON has no NaN/Inf, so decoded floats are always emitted as strings.
static void format_double_bits(ULONGLONG bits, char* out, size_t out_size)
{
    double d;
    memcpy(&d, &bits, sizeof(d));
    switch(std::fpclassify(d))
    {
    case FP_NAN:
        snprintf(out, out_size, "NaN");
        break;
    case FP_INFINITE:
        snprintf(out, out_size, std::signbit(d) ? "-Inf" : "+Inf");
        break;
    case FP_ZERO:
        snprintf(out, out_size, std::signbit(d) ? "-0.0" : "0.0");
        break;
    default:
        snprintf(out, out_size, "%.17g", d);
        break;
    }
}

static void format_float_bits(DWORD bits, char* out, size_t out_size)
{
    float f;
    memcpy(&f, &bits, sizeof(f));
    switch(std::fpclassify(f))
    {
    case FP_NAN:
        snprintf(out, out_size, "NaN");
        break;
    case FP_INFINITE:
        snprintf(out, out_size, std::signbit(f) ? "-Inf" : "+Inf");
        break;
    case FP_ZERO:
        snprintf(out, out_size, std::signbit(f) ? "-0.0" : "0.0");
        break;
    default:
        snprintf(out, out_size, "%.9g", f);
        break;
    }
}

void handle_get_registers(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    const char* filterName = json_string_value(json_object_get(params, "name"));

    REGDUMP_AVX512 regdump = {0};
    if(!DbgGetRegDumpEx(&regdump, sizeof(REGDUMP_AVX512)))
    {
        *out_resp = build_error_response(id, "Failed to get register dump");
        return;
    }

    REGISTERCONTEXT_AVX512* ctx = &regdump.regcontext;

    if(filterName)
    {
        if(!is_scalar_register_name(filterName))
        {
            *out_resp = build_error_response_code(id, "INVALID_REGISTER", "name is not a supported scalar register");
            return;
        }
        bool success = false;
        duint val = DbgEval(filterName, &success);
        if(!success)
        {
            *out_resp = build_error_response_code(id, "INVALID_REGISTER", "register is unavailable in the current debugger state");
            return;
        }
        json_t* data = json_object();
        json_object_set_new(data, "name", json_string(filterName));
        json_object_set_new(data, "value", addr_json(val));
        json_object_set_new(data, "ok", json_true());
        *out_resp = build_value_response(id, data);
        return;
    }

    json_t* regs = json_object();
#ifdef _WIN64
    json_object_set_new(regs, "rax", addr_json(ctx->cax));
    json_object_set_new(regs, "rbx", addr_json(ctx->cbx));
    json_object_set_new(regs, "rcx", addr_json(ctx->ccx));
    json_object_set_new(regs, "rdx", addr_json(ctx->cdx));
    json_object_set_new(regs, "rsp", addr_json(ctx->csp));
    json_object_set_new(regs, "rbp", addr_json(ctx->cbp));
    json_object_set_new(regs, "rsi", addr_json(ctx->csi));
    json_object_set_new(regs, "rdi", addr_json(ctx->cdi));
    json_object_set_new(regs, "r8",  addr_json(ctx->r8));
    json_object_set_new(regs, "r9",  addr_json(ctx->r9));
    json_object_set_new(regs, "r10", addr_json(ctx->r10));
    json_object_set_new(regs, "r11", addr_json(ctx->r11));
    json_object_set_new(regs, "r12", addr_json(ctx->r12));
    json_object_set_new(regs, "r13", addr_json(ctx->r13));
    json_object_set_new(regs, "r14", addr_json(ctx->r14));
    json_object_set_new(regs, "r15", addr_json(ctx->r15));
    json_object_set_new(regs, "rip", addr_json(ctx->cip));
#else
    json_object_set_new(regs, "eax", addr_json(ctx->cax));
    json_object_set_new(regs, "ebx", addr_json(ctx->cbx));
    json_object_set_new(regs, "ecx", addr_json(ctx->ccx));
    json_object_set_new(regs, "edx", addr_json(ctx->cdx));
    json_object_set_new(regs, "esp", addr_json(ctx->csp));
    json_object_set_new(regs, "ebp", addr_json(ctx->cbp));
    json_object_set_new(regs, "esi", addr_json(ctx->csi));
    json_object_set_new(regs, "edi", addr_json(ctx->cdi));
    json_object_set_new(regs, "eip", addr_json(ctx->cip));
#endif

#ifdef _WIN64
    // Deterministic per-register classification; keyed by register name so the
    // flat "rax": "0x..." value fields above stay unchanged.
    json_t* resolved = json_object();
    json_object_set_new(resolved, "rax", resolve_register_value(ctx->cax));
    json_object_set_new(resolved, "rbx", resolve_register_value(ctx->cbx));
    json_object_set_new(resolved, "rcx", resolve_register_value(ctx->ccx));
    json_object_set_new(resolved, "rdx", resolve_register_value(ctx->cdx));
    json_object_set_new(resolved, "rsp", resolve_register_value(ctx->csp));
    json_object_set_new(resolved, "rbp", resolve_register_value(ctx->cbp));
    json_object_set_new(resolved, "rsi", resolve_register_value(ctx->csi));
    json_object_set_new(resolved, "rdi", resolve_register_value(ctx->cdi));
    json_object_set_new(resolved, "r8",  resolve_register_value(ctx->r8));
    json_object_set_new(resolved, "r9",  resolve_register_value(ctx->r9));
    json_object_set_new(resolved, "r10", resolve_register_value(ctx->r10));
    json_object_set_new(resolved, "r11", resolve_register_value(ctx->r11));
    json_object_set_new(resolved, "r12", resolve_register_value(ctx->r12));
    json_object_set_new(resolved, "r13", resolve_register_value(ctx->r13));
    json_object_set_new(resolved, "r14", resolve_register_value(ctx->r14));
    json_object_set_new(resolved, "r15", resolve_register_value(ctx->r15));
    json_object_set_new(resolved, "rip", resolve_register_value(ctx->cip));
    json_object_set_new(regs, "resolved", resolved);
#endif

    json_object_set_new(regs, "eflags", addr_json(ctx->eflags));

    json_t* segs = json_object();
    json_object_set_new(segs, "cs", addr_json(ctx->cs));
    json_object_set_new(segs, "ds", addr_json(ctx->ds));
    json_object_set_new(segs, "es", addr_json(ctx->es));
    json_object_set_new(segs, "fs", addr_json(ctx->fs));
    json_object_set_new(segs, "gs", addr_json(ctx->gs));
    json_object_set_new(segs, "ss", addr_json(ctx->ss));
    json_object_set_new(regs, "segments", segs);

    json_t* drs = json_object();
    json_object_set_new(drs, "dr0", addr_json(ctx->dr0));
    json_object_set_new(drs, "dr1", addr_json(ctx->dr1));
    json_object_set_new(drs, "dr2", addr_json(ctx->dr2));
    json_object_set_new(drs, "dr3", addr_json(ctx->dr3));
    json_object_set_new(drs, "dr6", addr_json(ctx->dr6));
    json_object_set_new(drs, "dr7", addr_json(ctx->dr7));
    json_object_set_new(regs, "debug_regs", drs);

    json_object_set_new(regs, "mxcsr", addr_json(ctx->MxCsr));

#ifdef _WIN64
    json_t* xmm = json_object();
    json_t* xmm_decode = json_object();
    for(int i = 0; i < 16; i++)
    {
        char name[8];
        char buf[64];
        snprintf(name, sizeof(name), "xmm%d", i);
        snprintf(buf, sizeof(buf), "0x%016llX%016llX",
            ctx->ZmmRegisters[i].Low.Low.High,
            ctx->ZmmRegisters[i].Low.Low.Low);
        json_object_set_new(xmm, name, json_string(buf));

        ULONGLONG low_bits = ctx->ZmmRegisters[i].Low.Low.Low;
        char double_buf[64];
        char float_buf[64];
        format_double_bits(low_bits, double_buf, sizeof(double_buf));
        format_float_bits((DWORD)(low_bits & 0xFFFFFFFF), float_buf, sizeof(float_buf));
        json_t* decoded = json_object();
        json_object_set_new(decoded, "as_double", json_string(double_buf));
        json_object_set_new(decoded, "as_float", json_string(float_buf));
        json_object_set_new(xmm_decode, name, decoded);
    }
    json_object_set_new(regs, "xmm", xmm);
    json_object_set_new(regs, "xmm_decode", xmm_decode);
    // Known limitation: x87 80-bit ST0-ST7 values are not decoded.
#endif

    unsigned long long efl = ctx->eflags;
    json_t* flags = json_object();
    json_object_set_new(flags, "cf", json_boolean((efl & 1) != 0));
    json_object_set_new(flags, "pf", json_boolean((efl & 4) != 0));
    json_object_set_new(flags, "af", json_boolean((efl & 16) != 0));
    json_object_set_new(flags, "zf", json_boolean((efl & 64) != 0));
    json_object_set_new(flags, "sf", json_boolean((efl & 128) != 0));
    json_object_set_new(flags, "tf", json_boolean((efl & 256) != 0));
    json_object_set_new(flags, "if_", json_boolean((efl & 512) != 0));
    json_object_set_new(flags, "df", json_boolean((efl & 1024) != 0));
    json_object_set_new(flags, "of", json_boolean((efl & 2048) != 0));
    // Uppercase aliases (CF=bit0, PF=bit2, AF=bit4, ZF=bit6, SF=bit7, TF=bit8,
    // IF=bit9, DF=bit10, OF=bit11); the lowercase keys above are kept for
    // backwards compatibility.
    json_object_set_new(flags, "CF", json_boolean((efl & 1) != 0));
    json_object_set_new(flags, "PF", json_boolean((efl & 4) != 0));
    json_object_set_new(flags, "AF", json_boolean((efl & 16) != 0));
    json_object_set_new(flags, "ZF", json_boolean((efl & 64) != 0));
    json_object_set_new(flags, "SF", json_boolean((efl & 128) != 0));
    json_object_set_new(flags, "TF", json_boolean((efl & 256) != 0));
    json_object_set_new(flags, "IF", json_boolean((efl & 512) != 0));
    json_object_set_new(flags, "DF", json_boolean((efl & 1024) != 0));
    json_object_set_new(flags, "OF", json_boolean((efl & 2048) != 0));
    json_object_set_new(regs, "flags", flags);

    *out_resp = build_value_response(id, regs);
}

void handle_set_register(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    if(!json_is_string(json_object_get(params, "name")) ||
       !json_is_string(json_object_get(params, "value")))
    {
        *out_resp = build_error_response(id, "set_register requires name (string) and value (string)");
        return;
    }
    const char* name = json_string_value(json_object_get(params, "name"));
    const char* valueExpression = json_string_value(json_object_get(params, "value"));
    if(!is_scalar_register_name(name))
    {
        *out_resp = build_error_response_code(id, "INVALID_REGISTER", "name is not a supported scalar register");
        return;
    }

    bool expressionOk = false;
    duint value = DbgEval(valueExpression, &expressionOk);
    if(!expressionOk)
    {
        *out_resp = build_error_response_code(id, "INVALID_EXPRESSION", "register value is not a valid x64dbg expression");
        return;
    }

    if(!DbgValSetScalar(name, value))
    {
        *out_resp = build_error_response_code(id, "COMMAND_FAILED", "failed to set register");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_true());
    json_object_set_new(data, "name", json_string(name));
    json_object_set_new(data, "expression", json_string(valueExpression));
    json_object_set_new(data, "value", addr_json(value));
    *out_resp = build_value_response(id, data);
}

void handle_evaluate(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    if(!json_is_string(json_object_get(params, "expression")))
    {
        *out_resp = build_error_response(id, "evaluate requires expression (string)");
        return;
    }
    const char* expr = json_string_value(json_object_get(params, "expression"));

    bool success = false;
    duint value = DbgEval(expr, &success);
    if(!success)
    {
        *out_resp = build_error_response_code(id, "INVALID_EXPRESSION", "expression is not valid in the current debugger context");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "value", addr_json(value));
    json_object_set_new(data, "success", json_true());
    *out_resp = build_value_response(id, data);
}

