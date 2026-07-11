#include "bridge_plugin.h"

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
    for(int i = 0; i < 16; i++)
    {
        char name[8];
        char buf[64];
        snprintf(name, sizeof(name), "xmm%d", i);
        snprintf(buf, sizeof(buf), "0x%016llX%016llX",
            ctx->ZmmRegisters[i].Low.Low.High,
            ctx->ZmmRegisters[i].Low.Low.Low);
        json_object_set_new(xmm, name, json_string(buf));
    }
    json_object_set_new(regs, "xmm", xmm);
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

