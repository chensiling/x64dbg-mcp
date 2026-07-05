#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Labels
// ---------------------------------------------------------------------------

void handle_get_label(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!get_addr_param(params, "addr", &addr))
    {
        *out_resp = build_error_response(id, "get_label requires addr (hex string)");
        return;
    }

    char label[MAX_LABEL_SIZE] = {0};
    bool ok = DbgGetLabelAt(addr, SEG_DEFAULT, label);

    json_t* data = json_object();
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "label", json_string(label));
    json_object_set_new(data, "ok", json_boolean(ok));
    *out_resp = build_value_response(id, data);
}

void handle_set_label(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!get_addr_param(params, "addr", &addr) ||
       !json_is_string(json_object_get(params, "label")))
    {
        *out_resp = build_error_response(id, "set_label requires addr (hex string) and label (string)");
        return;
    }
    const char* label = json_string_value(json_object_get(params, "label"));

    bool ok = DbgSetLabelAt(addr, label);

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_boolean(ok));
    *out_resp = build_value_response(id, data);
}

// ---------------------------------------------------------------------------
// Comments
// ---------------------------------------------------------------------------

void handle_get_comment(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!get_addr_param(params, "addr", &addr))
    {
        *out_resp = build_error_response(id, "get_comment requires addr (hex string)");
        return;
    }

    char comment[MAX_COMMENT_SIZE] = {0};
    bool ok = DbgGetCommentAt(addr, comment);

    json_t* data = json_object();
    json_object_set_new(data, "addr", addr_json(addr));
    json_object_set_new(data, "comment", json_string(comment));
    json_object_set_new(data, "ok", json_boolean(ok));
    *out_resp = build_value_response(id, data);
}

void handle_set_comment(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint addr = 0;
    if(!get_addr_param(params, "addr", &addr) ||
       !json_is_string(json_object_get(params, "comment")))
    {
        *out_resp = build_error_response(id, "set_comment requires addr (hex string) and comment (string)");
        return;
    }
    const char* comment = json_string_value(json_object_get(params, "comment"));

    bool ok = DbgSetCommentAt(addr, comment);

    json_t* data = json_object();
    json_object_set_new(data, "ok", json_boolean(ok));
    *out_resp = build_value_response(id, data);
}

// ---------------------------------------------------------------------------
// Enumeration
// ---------------------------------------------------------------------------

void handle_enum_labels(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    BridgeList<Script::Label::LabelInfo> list;
    if(!Script::Label::GetList(&list))
    {
        *out_resp = build_error_response(id, "Failed to enumerate labels");
        return;
    }

    json_t* labels = json_array();
    for(int i = 0; i < list.Count(); i++)
    {
        json_t* s = json_object();
        json_object_set_new(s, "module", json_string(list[i].mod));
        json_object_set_new(s, "rva", addr_json(list[i].rva));
        json_object_set_new(s, "text", json_string(list[i].text));
        json_object_set_new(s, "manual", json_boolean(list[i].manual));
        json_array_append_new(labels, s);
    }

    json_t* data = json_object();
    json_object_set_new(data, "count", json_integer(list.Count()));
    json_object_set_new(data, "labels", labels);
    *out_resp = build_value_response(id, data);
}

void handle_enum_comments(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    BridgeList<Script::Comment::CommentInfo> list;
    if(!Script::Comment::GetList(&list))
    {
        *out_resp = build_error_response(id, "Failed to enumerate comments");
        return;
    }

    json_t* comments = json_array();
    for(int i = 0; i < list.Count(); i++)
    {
        json_t* s = json_object();
        json_object_set_new(s, "module", json_string(list[i].mod));
        json_object_set_new(s, "rva", addr_json(list[i].rva));
        json_object_set_new(s, "text", json_string(list[i].text));
        json_object_set_new(s, "manual", json_boolean(list[i].manual));
        json_array_append_new(comments, s);
    }

    json_t* data = json_object();
    json_object_set_new(data, "count", json_integer(list.Count()));
    json_object_set_new(data, "comments", comments);
    *out_resp = build_value_response(id, data);
}

