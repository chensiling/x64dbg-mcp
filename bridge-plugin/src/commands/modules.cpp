#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Modules and symbols
// ---------------------------------------------------------------------------

void handle_get_modules(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    json_t* mods = json_array();
    MEMMAP mm = {0};

    if(DbgMemMap(&mm))
    {
        duint lastBase = 0;
        for(int i = 0; i < mm.count; i++)
        {
            duint allocBase = (duint)mm.page[i].mbi.AllocationBase;
            if(mm.page[i].mbi.Type == MEM_IMAGE && allocBase != lastBase)
            {
                lastBase = allocBase;
                char modName[MAX_MODULE_SIZE] = {0};
                DbgFunctions()->ModNameFromAddr(allocBase, modName, true);

                json_t* mod = json_object();
                json_object_set_new(mod, "base", addr_json(allocBase));
                duint modSize = DbgFunctions()->ModSizeFromAddr(allocBase);
                json_object_set_new(mod, "size", addr_json(modSize));
                json_object_set_new(mod, "name", json_string(modName));
                json_array_append_new(mods, mod);
            }
        }
        BridgeFree(mm.page);
    }

    json_t* data = json_object();
    json_object_set_new(data, "modules", mods);
    *out_resp = build_value_response(id, data);
}

void handle_get_module_info(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    const char* modname = NULL;

    if(json_is_string(json_object_get(params, "addr")))
    {
        if(!get_addr_param(params, "addr", &addr))
        {
            *out_resp = build_error_response(id, "get_module_info addr must be a 0x hex string");
            return;
        }
    }
    else if(json_is_string(json_object_get(params, "name")))
        modname = json_string_value(json_object_get(params, "name"));
    else
    {
        *out_resp = build_error_response(id, "get_module_info requires addr (hex string) or name (string)");
        return;
    }

    json_t* data = json_object();
    duint base = modname ? DbgModBaseFromName(modname) : addr;
    if(base)
    {
        char name[MAX_MODULE_SIZE] = {0};
        char path[MAX_PATH] = {0};
        DbgFunctions()->ModNameFromAddr(base, name, true);
        DbgFunctions()->ModPathFromAddr(base, path, MAX_PATH);
        json_object_set_new(data, "base", addr_json(base));
        json_object_set_new(data, "name", json_string(name));
        json_object_set_new(data, "path", json_string(path));

        duint size = DbgFunctions()->ModSizeFromAddr(base);
        json_object_set_new(data, "size", addr_json(size));
    }

    *out_resp = build_value_response(id, data);
}

void handle_enum_imports(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint base = 0;
    const char* modname = NULL;

    if(json_is_string(json_object_get(params, "addr")))
    {
        if(!get_addr_param(params, "addr", &base))
        {
            *out_resp = build_error_response(id, "enum_imports addr must be a 0x hex string");
            return;
        }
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
        json_object_set_new(s, "ordinal", addr_json(list[i].ordinal));
        json_object_set_new(s, "name", json_string(list[i].name));
        json_object_set_new(s, "undecorated_name", json_string(list[i].undecoratedName));
        json_array_append_new(imports, s);
    }

    json_t* data = json_object();
    json_object_set_new(data, "module", json_string(modInfo.name));
    json_object_set_new(data, "module_base", addr_json(modInfo.base));
    json_object_set_new(data, "count", json_integer(list.Count()));
    json_object_set_new(data, "imports", imports);
    *out_resp = build_value_response(id, data);
}

void handle_enum_exports(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint base = 0;
    const char* modname = NULL;

    if(json_is_string(json_object_get(params, "addr")))
    {
        if(!get_addr_param(params, "addr", &base))
        {
            *out_resp = build_error_response(id, "enum_exports addr must be a 0x hex string");
            return;
        }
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
        json_object_set_new(s, "ordinal", addr_json(list[i].ordinal));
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
    json_object_set_new(data, "count", json_integer(list.Count()));
    json_object_set_new(data, "exports", exports);
    *out_resp = build_value_response(id, data);
}

