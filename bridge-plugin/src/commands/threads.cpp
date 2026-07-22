#include "bridge_plugin.h"

// ---------------------------------------------------------------------------
// Call stack
// ---------------------------------------------------------------------------

json_t* describe_stack_address(duint addr)
{
    json_t* details = json_object();
    json_object_set_new(details, "address", addr_json(addr));

    if(!addr)
    {
        json_object_set_new(details, "display", json_string(""));
        return details;
    }

    const DBGFUNCTIONS* funcs = DbgFunctions();
    duint base = funcs && funcs->ModBaseFromAddr ? funcs->ModBaseFromAddr(addr) : 0;
    char module[MAX_MODULE_SIZE] = {0};
    char label[MAX_LABEL_SIZE] = {0};
    char comment[MAX_COMMENT_SIZE] = {0};

    if(base && funcs && funcs->ModNameFromAddr)
    {
        funcs->ModNameFromAddr(addr, module, true);
        json_object_set_new(details, "module", json_string(module));
        json_object_set_new(details, "module_base", addr_json(base));
        json_object_set_new(details, "rva", addr_json(addr - base));
    }

    if(DbgGetLabelAt(addr, SEG_DEFAULT, label) && label[0])
        json_object_set_new(details, "label", json_string(label));
    if(DbgGetCommentAt(addr, comment) && comment[0])
        json_object_set_new(details, "comment", json_string(comment));

    char display[512] = {0};
    if(module[0] && label[0])
        snprintf(display, sizeof(display), "%s.%s", module, label);
    else if(module[0] && base)
        snprintf(display, sizeof(display), "%s+0x%llX", module, (unsigned long long)(addr - base));
    else if(label[0])
        snprintf(display, sizeof(display), "%s", label);
    else
        snprintf(display, sizeof(display), "0x%llX", (unsigned long long)addr);
    json_object_set_new(details, "display", json_string(display));

    return details;
}

void handle_get_call_stack(json_t* req, json_t* params, json_t** out_resp)
{
    const char* id = json_string_value(json_object_get(req, "id"));
    duint stackWords = 4;
    get_int_param(params, "stack_words", 4, &stackWords);
    if(stackWords > 16)
        stackWords = 16;

    DBGCALLSTACK cs = {0};
    DbgFunctions()->GetCallStack(&cs);

    json_t* frames = json_array();
    for(int i = 0; i < cs.total; i++)
    {
        json_t* frame = json_object();
        json_object_set_new(frame, "addr", addr_json(cs.entries[i].addr));
        json_object_set_new(frame, "from", addr_json(cs.entries[i].from));
        json_object_set_new(frame, "to", addr_json(cs.entries[i].to));
        if(cs.entries[i].comment[0])
            json_object_set_new(frame, "comment", json_string(cs.entries[i].comment));

        json_object_set_new(frame, "index", json_integer(i));
        json_object_set_new(frame, "current", json_boolean(i == 0));
        json_object_set_new(frame, "stack_addr", addr_json(cs.entries[i].addr));
        json_object_set_new(frame, "return_to", addr_json(cs.entries[i].to));
        json_object_set_new(frame, "from_details", describe_stack_address(cs.entries[i].from));
        json_object_set_new(frame, "to_details", describe_stack_address(cs.entries[i].to));
        if(i + 1 < cs.total && cs.entries[i + 1].addr > cs.entries[i].addr)
        {
            json_object_set_new(frame, "next_stack_addr", addr_json(cs.entries[i + 1].addr));
            json_object_set_new(frame, "frame_size", addr_json(cs.entries[i + 1].addr - cs.entries[i].addr));
        }

        json_t* stack = json_array();
        for(duint word = 0; word < stackWords; word++)
        {
            duint stackAddr = cs.entries[i].addr + word * sizeof(duint);
            duint value = 0;
            bool ok = DbgMemRead(stackAddr, &value, sizeof(value));
            json_t* item = json_object();
            json_object_set_new(item, "addr", addr_json(stackAddr));
            json_object_set_new(item, "value", addr_json(value));
            json_object_set_new(item, "ok", json_boolean(ok));
            if(ok)
                json_object_set_new(item, "details", describe_stack_address(value));
            json_array_append_new(stack, item);
        }
        json_object_set_new(frame, "stack_words", stack);

        json_array_append_new(frames, frame);
    }
    if(cs.entries) BridgeFree(cs.entries);

    json_t* data = json_object();
    json_object_set_new(data, "total", quantity_json((duint)cs.total));
    json_object_set_new(data, "stack_words", quantity_json(stackWords));
    json_object_set_new(data, "callstack", frames);
    *out_resp = build_value_response(id, data);
}

// ---------------------------------------------------------------------------
// Threads
// ---------------------------------------------------------------------------

void handle_get_threads(json_t* req, json_t* params, json_t** out_resp)
{
    (void)params;
    const char* id = json_string_value(json_object_get(req, "id"));

    THREADLIST tl = {0};
    DbgGetThreadList(&tl);

    json_t* threads = json_array();
    for(int i = 0; i < tl.count; i++)
    {
        json_t* t = json_object();
        json_object_set_new(t, "number", quantity_json(tl.list[i].BasicInfo.ThreadNumber));
        json_object_set_new(t, "thread_id", quantity_json(tl.list[i].BasicInfo.ThreadId));
        json_object_set_new(t, "handle", addr_json((duint)tl.list[i].BasicInfo.Handle));
        json_object_set_new(t, "start_addr", addr_json(tl.list[i].BasicInfo.ThreadStartAddress));
        json_object_set_new(t, "local_base", addr_json(tl.list[i].BasicInfo.ThreadLocalBase));
        json_object_set_new(t, "name", json_string(tl.list[i].BasicInfo.threadName));
        json_object_set_new(t, "cip", addr_json(tl.list[i].ThreadCip));
        json_object_set_new(t, "suspend_count", quantity_json(tl.list[i].SuspendCount));
        json_object_set_new(t, "priority", quantity_json(tl.list[i].Priority));
        json_object_set_new(t, "wait_reason", quantity_json(tl.list[i].WaitReason));
        json_array_append_new(threads, t);
    }
    if(tl.list) BridgeFree(tl.list);

    json_t* data = json_object();
    json_object_set_new(data, "threads", threads);
    json_object_set_new(data, "current_thread", quantity_json((duint)tl.CurrentThread));
    *out_resp = build_value_response(id, data);
}

