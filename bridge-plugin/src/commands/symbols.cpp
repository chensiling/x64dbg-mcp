#include "bridge_plugin.h"

void handle_get_symbols(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint base = 0;
    if(!require_addr_param(params, "module_base", id, &base, out_resp))
        return;

    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->ModBaseFromAddr)
    {
        *out_resp = build_error_response_code(id, "UNAVAILABLE", "module lookup API is unavailable");
        return;
    }
    duint resolvedBase = funcs->ModBaseFromAddr(base);
    if(!resolvedBase)
    {
        *out_resp = build_error_response_code(id, "NOT_FOUND", "module not found for module_base");
        return;
    }

    struct symbol_context
    {
        json_t* symbols;
    } ctx = { json_array() };

    bool enumOk = DbgSymbolEnum(resolvedBase, [](const SYMBOLPTR* sym, void* user) -> bool {
        struct symbol_context* c = (struct symbol_context*)user;
        SYMBOLINFO info = {0};
        DbgGetSymbolInfo(sym, &info);

        json_t* s = json_object();
        json_object_set_new(s, "address", addr_json(info.addr));
        if(info.decoratedSymbol)
            json_object_set_new(s, "decorated", json_string(info.decoratedSymbol));
        if(info.undecoratedSymbol)
            json_object_set_new(s, "undecorated", json_string(info.undecoratedSymbol));

        const char* symtype = "symbol";
        switch(info.type)
        {
        case sym_import: symtype = "import"; break;
        case sym_export: symtype = "export"; break;
        case sym_symbol: symtype = "symbol"; break;
        }
        json_object_set_new(s, "type", json_string(symtype));

        if(info.freeDecorated) BridgeFree(info.decoratedSymbol);
        if(info.freeUndecorated) BridgeFree(info.undecoratedSymbol);

        json_array_append_new(c->symbols, s);
        return true;
    }, &ctx);
    if(!enumOk)
    {
        json_decref(ctx.symbols);
        *out_resp = build_error_response_code(id, "SOURCE_FAILED", "failed to enumerate module symbols");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "module_base", addr_json(resolvedBase));
    json_object_set_new(data, "symbols", ctx.symbols);
    *out_resp = build_value_response(id, data);
}

void handle_get_function_info(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    duint start = 0, end = 0;
    bool ok = DbgFunctionGet(addr, &start, &end);

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_boolean(ok));
    if(ok)
    {
        json_object_set_new(data, "start", addr_json(start));
        json_object_set_new(data, "end", addr_json(end));
        json_object_set_new(data, "size", quantity_json(end - start));
    }
    *out_resp = build_value_response(id, data);
}

void handle_get_xrefs(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;

    // DbgXrefGet returns false when the refcount is 0, so the count is
    // queried first: 0 is a valid empty result ("no recorded references"),
    // and only a fetch failure after a positive count is a real error.
    size_t count = DbgGetXrefCountAt(addr);
    XREF_INFO xrefInfo = {0};
    if(count > 0 && !DbgXrefGet(addr, &xrefInfo))
    {
        *out_resp = build_error_response_code(id, "XREF_UNAVAILABLE", "xref fetch failed although references were recorded");
        return;
    }

    json_t* xrefs = json_array();
    if(xrefInfo.references)
    {
        for(duint i = 0; i < xrefInfo.refcount; i++)
        {
            json_t* xr = json_object();
            json_object_set_new(xr, "addr", addr_json(xrefInfo.references[i].addr));
            const char* typeStr = "unknown";
            switch(xrefInfo.references[i].type)
            {
            case XREF_DATA: typeStr = "data"; break;
            case XREF_JMP:  typeStr = "jump"; break;
            case XREF_CALL: typeStr = "call"; break;
            }
            json_object_set_new(xr, "type", json_string(typeStr));
            json_array_append_new(xrefs, xr);
        }
        BridgeFree(xrefInfo.references);
    }

    json_t* data = json_object();
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "count", quantity_json((duint)count));
    json_object_set_new(data, "xrefs", xrefs);
    *out_resp = build_value_response(id, data);
}

