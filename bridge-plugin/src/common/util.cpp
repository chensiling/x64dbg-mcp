#include "bridge_plugin.h"

#include <charconv>

void hex_encode(const unsigned char* data, size_t len, char* out)
{
    for(size_t i = 0; i < len; i++)
        sprintf(out + i * 2, "%02X", data[i]);
    out[len * 2] = '\0';
}

// Decodes hex text into bytes. Separators (space/tab/CR/LF) may appear
// anywhere and are ignored, so "1 2" means the single byte 0x12. Stops at
// the first invalid character; a trailing odd nibble is dropped.
size_t hex_decode(const char* hex, unsigned char* out)
{
    size_t len = 0;
    int hi = -1;
    for(const char* p = hex; *p; p++)
    {
        char c = *p;
        if(c == ' ' || c == '\t' || c == '\n' || c == '\r')
            continue;
        int v = -1;
        if(c >= '0' && c <= '9')
            v = c - '0';
        else if(c >= 'a' && c <= 'f')
            v = c - 'a' + 10;
        else if(c >= 'A' && c <= 'F')
            v = c - 'A' + 10;
        else
            break;
        if(hi < 0)
            hi = v;
        else
        {
            out[len++] = (unsigned char)((hi << 4) | v);
            hi = -1;
        }
    }
    return len;
}

void log_msg(const char* format, ...)
{
    char buf[2048];
    va_list args;
    va_start(args, format);
    vsnprintf(buf, sizeof(buf), format, args);
    va_end(args);
    _plugin_logputs(buf);
}

bool get_addr_param(json_t* params, const char* key, duint* out)
{
    json_t* val = json_object_get(params, key);
    if(!json_is_string(val) || !out)
        return false;

    uint64_t parsed = 0;
    if(!parse_address_text_strict(json_string_value(val), &parsed))
        return false;
    if(parsed > uint64_t(~duint(0)))
        return false;
    *out = duint(parsed);
    return true;
}

bool require_addr_param(json_t* params, const char* key, const char* id, duint* out, json_t** out_resp)
{
    json_t* value = json_object_get(params, key);
    if(!value)
    {
        char message[128] = {0};
        snprintf(message, sizeof(message), "%s is required", key);
        *out_resp = build_error_response_code(id, "INVALID_PARAM", message);
        return false;
    }
    if(!get_addr_param(params, key, out))
    {
        char message[192] = {0};
        snprintf(message, sizeof(message), "%s must match ^0[xX][0-9A-Fa-f]+$ and fit the target pointer width", key);
        *out_resp = build_error_response_code(id, "INVALID_ADDRESS", message);
        return false;
    }
    return true;
}

bool get_int_param(json_t* params, const char* key, duint defaultVal, duint* out)
{
    json_t* val = json_object_get(params, key);
    if(!val)
    {
        *out = defaultVal;
        return true;
    }
    if(json_is_string(val))
    {
        const char* text = json_string_value(val);
        if(!text || !text[0])
            return false;
        // Strict decimal only: rejects octal ("010"), signs and overflow.
        unsigned long long parsed = 0;
        const char* end = text + strlen(text);
        std::from_chars_result result = std::from_chars(text, end, parsed, 10);
        if(result.ec != std::errc() || result.ptr != end)
            return false;
        *out = (duint)parsed;
        return true;
    }
    return false;
}

json_t* addr_json(duint value)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "0x%llX", (unsigned long long)value);
    return json_string(buf);
}

// Quantities (sizes, counts, PIDs, counters) cross the JSON boundary as
// decimal strings; addr_json is reserved for machine words (addresses,
// register values, immediates, bit patterns).
json_t* quantity_json(duint value)
{
    char buf[32];
    snprintf(buf, sizeof(buf), "%llu", (unsigned long long)value);
    return json_string(buf);
}

json_t* json_string_safe(const char* value)
{
    return json_string(value ? value : "");
}

json_t* build_value_response(const char* id, json_t* data)
{
    json_t* resp = json_object();
    json_object_set_new(resp, "id", json_string_safe(id));
    if(data)
        json_object_set_new(resp, "result", data);
    else
        json_object_set_new(resp, "error", json_string("no data"));
    return resp;
}

static const char* classify_error_code(const char* msg)
{
    if(!msg)
        return "COMMAND_FAILED";
    if(strstr(msg, "requires") || strstr(msg, "must") || strstr(msg, "Invalid") || strstr(msg, "invalid"))
        return "INVALID_PARAM";
    if(strstr(msg, "read") || strstr(msg, "Read"))
        return "READ_FAILED";
    if(strstr(msg, "write") || strstr(msg, "Write"))
        return "WRITE_FAILED";
    if(strstr(msg, "not found"))
        return "NOT_FOUND";
    if(strstr(msg, "unavailable"))
        return "UNAVAILABLE";
    if(strstr(msg, "too large") || strstr(msg, "exceeds"))
        return "RESPONSE_TOO_LARGE";
    return "COMMAND_FAILED";
}

json_t* build_error_response_code(const char* id, const char* code, const char* msg)
{
    json_t* resp = json_object();
    json_object_set_new(resp, "id", json_string_safe(id));
    json_t* error = json_object();
    json_object_set_new(error, "code", json_string_safe(code ? code : "COMMAND_FAILED"));
    json_object_set_new(error, "message", json_string_safe(msg));
    json_object_set_new(resp, "error", error);
    return resp;
}

json_t* build_error_response(const char* id, const char* msg)
{
    return build_error_response_code(id, classify_error_code(msg), msg);
}
