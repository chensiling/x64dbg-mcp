#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Memory read/write
// ---------------------------------------------------------------------------

void handle_read_memory(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    duint size = 256;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;
    if(!get_int_param(params, "size", 256, &size) || size < 1)
    {
        *out_resp = build_error_response(id, "read_memory size must be a positive string integer");
        return;
    }
    if(size > MAX_MEMORY_READ_SIZE)
    {
        *out_resp = build_error_response_code(id, "RESPONSE_TOO_LARGE", "read_memory size exceeds 64KB limit");
        return;
    }
    unsigned char* buf = (unsigned char*)BridgeAlloc(size);
    if(!buf || !DbgMemRead(addr, buf, size))
    {
        if(buf) BridgeFree(buf);
        *out_resp = build_error_response_code(id, "READ_FAILED", "Failed to read memory");
        return;
    }

    char* hex = (char*)BridgeAlloc(size * 2 + 1);
    if(!hex)
    {
        BridgeFree(buf);
        *out_resp = build_error_response_code(id, "READ_FAILED", "Failed to allocate hex buffer");
        return;
    }
    hex_encode(buf, size, hex);
    BridgeFree(buf);

    json_t* data = json_object();
    json_object_set_new(data, "data", json_string(hex));
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "size", quantity_json(size));
    *out_resp = build_value_response(id, data);
    BridgeFree(hex);
}

void handle_write_memory(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!require_addr_param(params, "addr", id, &addr, out_resp))
        return;
    if(!json_is_string(json_object_get(params, "data")))
    {
        *out_resp = build_error_response_code(id, "INVALID_PARAM", "write_memory requires data (hex string)");
        return;
    }
    const char* hex = json_string_value(json_object_get(params, "data"));
    size_t hexLen = strlen(hex);
    size_t digitCount = 0;
    for(const char* p = hex; *p; p++)
    {
        if(*p == ' ' || *p == '\t' || *p == '\n' || *p == '\r')
            continue;
        bool isHex = (*p >= '0' && *p <= '9') || (*p >= 'a' && *p <= 'f') || (*p >= 'A' && *p <= 'F');
        if(!isHex)
        {
            *out_resp = build_error_response(id, "write_memory data must contain only hex bytes");
            return;
        }
        digitCount++;
    }
    if(digitCount == 0 || (digitCount % 2) != 0)
    {
        *out_resp = build_error_response(id, "write_memory data must contain an even number of hex digits");
        return;
    }

    unsigned char* buf = (unsigned char*)BridgeAlloc(hexLen / 2 + 1);
    size_t decodedLen = hex_decode(hex, buf);
    bool ok = DbgMemWrite(addr, buf, (duint)decodedLen);
    BridgeFree(buf);

    if(!ok)
    {
        *out_resp = build_error_response_code(id, "WRITE_FAILED", "Failed to write memory");
        return;
    }

    json_t* data = json_object();
    json_object_set_new(data, "written", quantity_json(decodedLen));
    *out_resp = build_value_response(id, data);
}

// ---------------------------------------------------------------------------
// Memory map
// ---------------------------------------------------------------------------

void handle_get_memory_map(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    MEMMAP mm = {0};
    if(!DbgMemMap(&mm))
    {
        *out_resp = build_error_response(id, "Failed to get memory map");
        return;
    }

    json_t* pages = json_array();
    for(int i = 0; i < mm.count; i++)
    {
        json_t* page = json_object();
        json_object_set_new(page, "base", addr_json((duint)mm.page[i].mbi.BaseAddress));
        json_object_set_new(page, "size", quantity_json((duint)mm.page[i].mbi.RegionSize));
        json_object_set_new(page, "state", addr_json(mm.page[i].mbi.State));
        json_object_set_new(page, "protect", addr_json(mm.page[i].mbi.Protect));
        json_object_set_new(page, "type", addr_json(mm.page[i].mbi.Type));
        json_object_set_new(page, "info", json_string(mm.page[i].info));
        json_array_append_new(pages, page);
    }
    BridgeFree(mm.page);

    json_t* data = json_object();
    json_object_set_new(data, "pages", pages);
    *out_resp = build_value_response(id, data);
}

