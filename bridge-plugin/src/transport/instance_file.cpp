#include "bridge_plugin.h"

void get_target_hint(char* out, size_t outSize)
{
    if(!out || outSize == 0)
        return;
    out[0] = '\0';
    if(!DbgIsDebugging())
        return;

    duint cip = DbgValFromString("cip");
    char module[MAX_MODULE_SIZE] = {0};
    char path[MAX_PATH] = {0};
    if(DbgGetModuleAt(cip, module) && module[0])
        snprintf(out, outSize, "%s", module);

    const DBGFUNCTIONS* functions = DbgFunctions();
    if(functions && functions->ModPathFromAddr &&
        functions->ModPathFromAddr(cip, path, MAX_PATH) && path[0])
    {
        snprintf(out, outSize, "%s", path);
    }
}

json_t* build_instance_info_json()
{
    char url[128];
    char targetHint[MAX_PATH] = {0};
    snprintf(url, sizeof(url), "http://%s:%u", HTTP_HOST, (unsigned int)g_httpPort);
    get_target_hint(targetHint, sizeof(targetHint));

    json_t* info = json_object();
    json_object_set_new(info, "ok", json_true());
    json_object_set_new(info, "transport", json_string("streamable-http"));
    json_object_set_new(info, "server", json_string(MCP_SERVER_NAME));
    json_object_set_new(info, "version", json_string(MCP_SERVER_VERSION));
    json_object_set_new(info, "protocol_version", json_string(MCP_PROTOCOL_VERSION));
    json_object_set_new(info, "host", json_string(HTTP_HOST));
    json_object_set_new(info, "port", quantity_json(g_httpPort));
    json_object_set_new(info, "url", json_string(url));
    json_object_set_new(info, "pid", quantity_json(GetCurrentProcessId()));
    json_object_set_new(info, "state", json_string(get_debug_state_string()));
    json_object_set_new(info, "target_hint", json_string(targetHint));
    return info;
}

void delete_instance_file()
{
    if(g_instanceFile[0])
    {
        DeleteFileA(g_instanceFile);
        g_instanceFile[0] = '\0';
    }
}

bool write_instance_file()
{
    char tempPath[MAX_PATH] = {0};
    DWORD tempLen = GetTempPathA(MAX_PATH, tempPath);
    if(tempLen == 0 || tempLen >= MAX_PATH)
        return false;

    char rootDir[MAX_PATH] = {0};
    char instanceDir[MAX_PATH] = {0};
    snprintf(rootDir, sizeof(rootDir), "%s%s", tempPath, HTTP_INSTANCE_ROOT);
    CreateDirectoryA(rootDir, NULL);
    snprintf(instanceDir, sizeof(instanceDir), "%s\\%s", rootDir, HTTP_INSTANCE_DIR);
    CreateDirectoryA(instanceDir, NULL);
    snprintf(g_instanceFile, sizeof(g_instanceFile), "%s\\%lu.json", instanceDir, GetCurrentProcessId());

    json_t* info = build_instance_info_json();
    char* text = json_dumps(info, JSON_INDENT(2));
    json_decref(info);
    if(!text)
        return false;

    char tempFile[MAX_PATH] = {0};
    snprintf(tempFile, sizeof(tempFile), "%s.tmp", g_instanceFile);
    HANDLE file = CreateFileA(tempFile, GENERIC_WRITE, FILE_SHARE_READ, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if(file == INVALID_HANDLE_VALUE)
    {
        DWORD createError = GetLastError();
        free(text);
        log_msg("[MCP Bridge] Failed to create instance temp file (error %lu)", createError);
        return false;
    }

    DWORD length = (DWORD)strlen(text);
    DWORD written = 0;
    BOOL ok = WriteFile(file, text, length, &written, NULL);
    DWORD writeError = GetLastError();
    CloseHandle(file);
    free(text);
    if(ok != TRUE || written != length)
    {
        DeleteFileA(tempFile);
        log_msg("[MCP Bridge] Failed to write instance temp file completely (error %lu)", writeError);
        return false;
    }
    if(!MoveFileExA(tempFile, g_instanceFile, MOVEFILE_REPLACE_EXISTING))
    {
        DWORD moveError = GetLastError();
        DeleteFileA(tempFile);
        log_msg("[MCP Bridge] Failed to publish instance file (error %lu)", moveError);
        return false;
    }
    return true;
}
