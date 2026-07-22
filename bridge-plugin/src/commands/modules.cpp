#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Modules and symbols
// ---------------------------------------------------------------------------

void handle_get_modules(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->ModNameFromAddr || !funcs->ModSizeFromAddr)
    {
        *out_resp = build_error_response_code(id, "UNAVAILABLE", "module lookup API is unavailable");
        return;
    }

    MEMMAP mm = {0};
    if(!DbgMemMap(&mm) || mm.count < 0 || (mm.count > 0 && !mm.page))
    {
        if(mm.page)
            BridgeFree(mm.page);
        *out_resp = build_error_response_code(id, "SOURCE_FAILED", "failed to enumerate the debugger memory map");
        return;
    }

    json_t* mods = json_array();
    duint lastBase = 0;
    for(int i = 0; i < mm.count; i++)
    {
        if(mm.page[i].mbi.Type != MEM_IMAGE)
            continue;
        duint allocBase = (duint)mm.page[i].mbi.AllocationBase;
        if(!allocBase)
        {
            BridgeFree(mm.page);
            json_decref(mods);
            *out_resp = build_error_response_code(id, "SOURCE_FAILED", "memory map contained an image without an allocation base");
            return;
        }
        if(allocBase == lastBase)
            continue;

        char modName[MAX_MODULE_SIZE] = {0};
        duint modSize = funcs->ModSizeFromAddr(allocBase);
        if(!funcs->ModNameFromAddr(allocBase, modName, true) || !modName[0] || !modSize)
        {
            BridgeFree(mm.page);
            json_decref(mods);
            *out_resp = build_error_response_code(id, "SOURCE_FAILED", "memory map contained an image that module lookup could not resolve");
            return;
        }

        lastBase = allocBase;
        json_t* mod = json_object();
        json_object_set_new(mod, "base", addr_json(allocBase));
        json_object_set_new(mod, "size", addr_json(modSize));
        json_object_set_new(mod, "name", json_string(modName));
        json_array_append_new(mods, mod);
    }
    BridgeFree(mm.page);

    json_t* data = json_object();
    json_object_set_new(data, "modules", mods);
    *out_resp = build_value_response(id, data);
}

void handle_get_module_info(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    const char* modname = NULL;

    if(json_object_get(params, "addr"))
    {
        if(!require_addr_param(params, "addr", id, &addr, out_resp))
            return;
    }
    else if(json_is_string(json_object_get(params, "name")))
        modname = json_string_value(json_object_get(params, "name"));
    else
    {
        *out_resp = build_error_response(id, "get_module_info requires addr (hex string) or name (string)");
        return;
    }

    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(!funcs || !funcs->ModBaseFromAddr || !funcs->ModBaseFromName ||
       !funcs->ModNameFromAddr || !funcs->ModPathFromAddr || !funcs->ModSizeFromAddr)
    {
        *out_resp = build_error_response_code(id, "UNAVAILABLE", "module lookup API is unavailable");
        return;
    }

    duint base = modname ? funcs->ModBaseFromName(modname) : funcs->ModBaseFromAddr(addr);
    if(!base)
    {
        *out_resp = build_error_response_code(id, "NOT_FOUND", "module not found");
        return;
    }

    char name[MAX_MODULE_SIZE] = {0};
    char path[MAX_PATH * 4] = {0};
    duint size = funcs->ModSizeFromAddr(base);
    if(!funcs->ModNameFromAddr(base, name, true) || !name[0] ||
       funcs->ModPathFromAddr(base, path, int(sizeof(path))) <= 0 || !path[0] || !size)
    {
        *out_resp = build_error_response_code(id, "SOURCE_FAILED", "module metadata lookup failed");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "base", addr_json(base));
    json_object_set_new(data, "name", json_string(name));
    json_object_set_new(data, "path", json_string(path));
    json_object_set_new(data, "size", quantity_json(size));
    *out_resp = build_value_response(id, data);
}

void handle_enum_imports(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint base = 0;
    const char* modname = NULL;

    if(json_object_get(params, "addr"))
    {
        if(!require_addr_param(params, "addr", id, &base, out_resp))
            return;
    }
    else if(json_is_string(json_object_get(params, "name")))
        modname = json_string_value(json_object_get(params, "name"));
    else
    {
        *out_resp = build_error_response(id, "enum_imports requires addr (hex string) or name (string)");
        return;
    }

    if(!base && modname)
        base = DbgModBaseFromName(modname);
    if(!base)
    {
        *out_resp = build_error_response(id, "Module not found");
        return;
    }

    Script::Module::ModuleInfo modInfo = {0};
    if(!Script::Module::InfoFromAddr(base, &modInfo))
    {
        *out_resp = build_error_response(id, "Module info not available");
        return;
    }

    BridgeList<Script::Module::ModuleImport> list;
    if(!Script::Module::GetImports(&modInfo, &list))
    {
        *out_resp = build_error_response(id, "Failed to enumerate imports");
        return;
    }

    json_t* imports = json_array();
    for(int i = 0; i < list.Count(); i++)
    {
        json_t* s = json_object();
        json_object_set_new(s, "iat_rva", addr_json(list[i].iatRva));
        json_object_set_new(s, "iat_va", addr_json(list[i].iatVa));
        if(list[i].ordinal == (duint)-1)
            json_object_set_new(s, "ordinal", json_null());
        else
            json_object_set_new(s, "ordinal", quantity_json(list[i].ordinal));
        json_object_set_new(s, "name", json_string(list[i].name));
        json_object_set_new(s, "undecorated_name", json_string(list[i].undecoratedName));
        json_array_append_new(imports, s);
    }

    json_t* data = json_object();
    json_object_set_new(data, "module", json_string(modInfo.name));
    json_object_set_new(data, "module_base", addr_json(modInfo.base));
    json_object_set_new(data, "count", quantity_json((duint)list.Count()));
    json_object_set_new(data, "imports", imports);
    *out_resp = build_value_response(id, data);
}

void handle_enum_exports(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint base = 0;
    const char* modname = NULL;

    if(json_object_get(params, "addr"))
    {
        if(!require_addr_param(params, "addr", id, &base, out_resp))
            return;
    }
    else if(json_is_string(json_object_get(params, "name")))
        modname = json_string_value(json_object_get(params, "name"));
    else
    {
        *out_resp = build_error_response(id, "enum_exports requires addr (hex string) or name (string)");
        return;
    }

    if(!base && modname)
        base = DbgModBaseFromName(modname);
    if(!base)
    {
        *out_resp = build_error_response(id, "Module not found");
        return;
    }

    Script::Module::ModuleInfo modInfo = {0};
    if(!Script::Module::InfoFromAddr(base, &modInfo))
    {
        *out_resp = build_error_response(id, "Module info not available");
        return;
    }

    BridgeList<Script::Module::ModuleExport> list;
    if(!Script::Module::GetExports(&modInfo, &list))
    {
        *out_resp = build_error_response(id, "Failed to enumerate exports");
        return;
    }

    json_t* exports = json_array();
    for(int i = 0; i < list.Count(); i++)
    {
        json_t* s = json_object();
        json_object_set_new(s, "ordinal", quantity_json(list[i].ordinal));
        json_object_set_new(s, "rva", addr_json(list[i].rva));
        json_object_set_new(s, "va", addr_json(list[i].va));
        json_object_set_new(s, "forwarded", json_boolean(list[i].forwarded));
        json_object_set_new(s, "forward_name", json_string(list[i].forwardName));
        json_object_set_new(s, "name", json_string(list[i].name));
        json_object_set_new(s, "undecorated_name", json_string(list[i].undecoratedName));
        json_array_append_new(exports, s);
    }

    json_t* data = json_object();
    json_object_set_new(data, "module", json_string(modInfo.name));
    json_object_set_new(data, "module_base", addr_json(modInfo.base));
    json_object_set_new(data, "count", quantity_json((duint)list.Count()));
    json_object_set_new(data, "exports", exports);
    *out_resp = build_value_response(id, data);
}

