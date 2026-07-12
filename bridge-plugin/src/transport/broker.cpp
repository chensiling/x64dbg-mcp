#include "bridge_plugin.h"
#include <bcrypt.h>

#define BROKER_LIFECYCLE_PROTOCOL "1"
#define BROKER_OWNER_HEADER "X-X64dbg-MCP-Owner-Token"
#define BROKER_IO_TIMEOUT_MS 750
#define BROKER_START_ATTEMPTS 20
#define BROKER_START_INTERVAL_MS 250
#define BROKER_START_TIMEOUT_MS 5000

static owned_handle g_brokerJob = {NULL};
static emergency_handle g_emergencyBroker = {NULL};
static SRWLOCK g_brokerLock = SRWLOCK_INIT;
static broker_action_gate g_brokerActionGate = {SRWLOCK_INIT, 0, 0};
static DWORD g_brokerPid = 0;
static char g_ownerPid[16] = {0};
static char g_ownerCreationTime[17] = {0};
static char g_ownerInstanceId[33] = {0};
static char g_ownerToken[65] = {0};
static char g_brokerInstanceId[33] = {0};
static volatile LONG g_conflictLogged = 0;
static volatile LONG g_conflictDialogShown = 0;
static volatile LONG g_downLogged = 0;
static volatile LONG g_hardBrokerTerminationIssued = 0;
static volatile LONG g_emergencyBrokerTerminationIssued = 0;
static volatile LONG g_hardBrokerJobClosed = 0;

static HANDLE load_broker_job()
{
    return owned_handle_load(&g_brokerJob);
}

static HANDLE take_broker_job()
{
    return owned_handle_take(&g_brokerJob);
}

static bool publish_broker_job(HANDLE job)
{
    return owned_handle_publish(&g_brokerJob, job);
}

static bool broker_stop_requested()
{
    return broker_action_gate_stop_requested(&g_brokerActionGate) || lifecycle_stop_requested(g_hStopEvent);
}

void request_broker_action_stop()
{
    broker_request_stop_transaction(&g_brokerActionGate);
}

bool commit_broker_action_stop_until(ULONGLONG deadline)
{
    return broker_commit_stop_transaction_until(&g_brokerActionGate, deadline);
}

void commit_broker_action_stop()
{
    broker_commit_stop_transaction(&g_brokerActionGate);
}

void reset_broker_action_stop()
{
    broker_reset_stop_transaction(&g_brokerActionGate);
    emergency_handle_reset(&g_emergencyBroker);
    InterlockedExchange(&g_hardBrokerTerminationIssued, 0);
    InterlockedExchange(&g_emergencyBrokerTerminationIssued, 0);
    InterlockedExchange(&g_hardBrokerJobClosed, 0);
}

void get_target_hint(char* out, size_t outSize)
{
    out[0] = '\0';
    if(!DbgIsDebugging())
        return;

    duint cip = DbgValFromString("cip");
    char module[MAX_MODULE_SIZE] = {0};
    char path[MAX_PATH] = {0};
    if(DbgGetModuleAt(cip, module) && module[0])
        snprintf(out, outSize, "%s", module);

    const DBGFUNCTIONS* funcs = DbgFunctions();
    if(funcs && funcs->ModPathFromAddr && funcs->ModPathFromAddr(cip, path, MAX_PATH) && path[0])
        snprintf(out, outSize, "%s", path);
}

bool get_plugin_config_dir(char* out, size_t outSize)
{
    char modulePath[MAX_PATH] = {0};
    if(!g_hModule || !GetModuleFileNameA(g_hModule, modulePath, MAX_PATH))
        return false;

    char* slash = strrchr(modulePath, '\\');
    if(!slash)
        return false;
    *slash = '\0';
    snprintf(out, outSize, "%s\\x64dbg-mcp", modulePath);
    return true;
}

bool is_absolute_path(const char* path)
{
    if(!path || !path[0])
        return false;
    if(path[0] == '\\' || path[0] == '/')
        return true;
    return path[1] == ':' &&
        ((path[0] >= 'A' && path[0] <= 'Z') || (path[0] >= 'a' && path[0] <= 'z'));
}

void resolve_relative_path(const char* baseDir, char* path, size_t pathSize)
{
    if(!path[0] || is_absolute_path(path))
        return;
    char resolved[MAX_PATH] = {0};
    snprintf(resolved, sizeof(resolved), "%s\\%s", baseDir, path);
    snprintf(path, pathSize, "%s", resolved);
}

void load_broker_config()
{
    char configDir[MAX_PATH] = {0};
    if(!get_plugin_config_dir(configDir, sizeof(configDir)))
        return;

    snprintf(g_brokerConfig.serverScript, sizeof(g_brokerConfig.serverScript), "%s\\server.py", configDir);
    snprintf(g_brokerConfig.webRoot, sizeof(g_brokerConfig.webRoot), "%s\\web", configDir);

    char configPath[MAX_PATH] = {0};
    snprintf(configPath, sizeof(configPath), "%s\\config.json", configDir);
    json_error_t error;
    json_t* root = json_load_file(configPath, 0, &error);
    if(!root)
    {
        log_msg("[MCP Bridge] Config not found, using defaults: %s", configPath);
        return;
    }

    const char* brokerUrl = json_string_value(json_object_get(root, "broker_url"));
    const char* pythonPath = json_string_value(json_object_get(root, "python_path"));
    const char* serverScript = json_string_value(json_object_get(root, "server_script"));
    const char* webRoot = json_string_value(json_object_get(root, "web_root"));
    json_t* interval = json_object_get(root, "watchdog_interval_ms");
    json_t* failures = json_object_get(root, "watchdog_failures_before_notify");
    json_t* autoRestart = json_object_get(root, "auto_restart_broker");

    if(brokerUrl && brokerUrl[0])
        snprintf(g_brokerConfig.brokerUrl, sizeof(g_brokerConfig.brokerUrl), "%s", brokerUrl);
    if(pythonPath && pythonPath[0])
        snprintf(g_brokerConfig.pythonPath, sizeof(g_brokerConfig.pythonPath), "%s", pythonPath);
    if(serverScript && serverScript[0])
        snprintf(g_brokerConfig.serverScript, sizeof(g_brokerConfig.serverScript), "%s", serverScript);
    if(webRoot && webRoot[0])
        snprintf(g_brokerConfig.webRoot, sizeof(g_brokerConfig.webRoot), "%s", webRoot);
    if(json_is_integer(interval))
    {
        json_int_t value = json_integer_value(interval);
        if(value >= 250 && value <= 60000)
            g_brokerConfig.watchdogIntervalMs = (DWORD)value;
    }
    if(json_is_integer(failures))
    {
        json_int_t value = json_integer_value(failures);
        if(value >= 1 && value <= 100)
            g_brokerConfig.failuresBeforeNotify = (int)value;
    }
    if(json_is_boolean(autoRestart))
        g_brokerConfig.autoRestartBroker = json_is_true(autoRestart);

    json_decref(root);
    resolve_relative_path(configDir, g_brokerConfig.serverScript, sizeof(g_brokerConfig.serverScript));
    resolve_relative_path(configDir, g_brokerConfig.webRoot, sizeof(g_brokerConfig.webRoot));
    log_msg("[MCP Bridge] Broker config loaded: %s", configPath);
}

bool parse_http_url(const char* url, char* host, size_t hostSize, unsigned short* port, char* path, size_t pathSize)
{
    if(!url || strncmp(url, "http://", 7) != 0 || !host || hostSize == 0 || !port || !path || pathSize < 2)
        return false;

    const char* p = url + 7;
    const char* slash = strchr(p, '/');
    const char* hostEnd = slash ? slash : p + strlen(p);
    const char* colon = (const char*)memchr(p, ':', (size_t)(hostEnd - p));

    size_t hostLen = (size_t)((colon ? colon : hostEnd) - p);
    if(hostLen == 0 || hostLen >= hostSize)
        return false;
    memcpy(host, p, hostLen);
    host[hostLen] = '\0';
    if(strcmp(host, "127.0.0.1") != 0 || !colon)
        return false;

    unsigned long parsedPort = 0;
    if(colon)
    {
        if(colon + 1 == hostEnd)
            return false;
        char portText[16] = {0};
        size_t portLen = (size_t)(hostEnd - colon - 1);
        if(portLen >= sizeof(portText))
            return false;
        memcpy(portText, colon + 1, portLen);
        char* end = NULL;
        parsedPort = strtoul(portText, &end, 10);
        if(!end || *end || parsedPort == 0 || parsedPort > 65535)
            return false;
    }
    if(slash && strcmp(slash, "/") != 0)
        return false;

    *port = (unsigned short)parsedPort;
    snprintf(path, pathSize, "/");
    return true;
}

static bool broker_sockaddr(const char* host, unsigned short port, sockaddr_in* addr)
{
    if(!addr || strcmp(host, "127.0.0.1") != 0)
        return false;
    memset(addr, 0, sizeof(*addr));
    addr->sin_family = AF_INET;
    addr->sin_port = htons(port);
    addr->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    return true;
}

static ULONGLONG broker_deadline_after(DWORD timeoutMs)
{
    return GetTickCount64() + timeoutMs;
}

static ULONGLONG broker_bounded_deadline(ULONGLONG overallDeadline, DWORD timeoutMs)
{
    ULONGLONG perRequest = broker_deadline_after(timeoutMs);
    return perRequest < overallDeadline ? perRequest : overallDeadline;
}

static bool wait_for_broker_socket(SOCKET sock, bool readable, ULONGLONG deadline)
{
    ULONGLONG now = GetTickCount64();
    if(now >= deadline)
        return false;
    ULONGLONG remaining = deadline - now;
    timeval timeout = {0};
    timeout.tv_sec = (long)(remaining / 1000);
    timeout.tv_usec = (long)((remaining % 1000) * 1000);
    fd_set sockets;
    FD_ZERO(&sockets);
    FD_SET(sock, &sockets);
    int selected = readable ?
        select(0, &sockets, NULL, NULL, &timeout) :
        select(0, NULL, &sockets, NULL, &timeout);
    return selected == 1 && FD_ISSET(sock, &sockets);
}

static bool broker_send_all(SOCKET sock, const char* data, int length, ULONGLONG deadline)
{
    int sentTotal = 0;
    while(sentTotal < length)
    {
        if(!wait_for_broker_socket(sock, false, deadline))
            return false;
        int sent = send(sock, data + sentTotal, length - sentTotal, 0);
        if(sent > 0)
        {
            sentTotal += sent;
            continue;
        }
        if(sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
            continue;
        return false;
    }
    return true;
}

static bool broker_request_internal(const char* method, const char* pathSuffix, const char* body,
    const char* ownerToken, char* response, size_t responseSize, ULONGLONG deadline, DWORD expectedPid)
{
    char host[128] = {0};
    char basePath[256] = {0};
    unsigned short port = 0;
    if(!parse_http_url(g_brokerConfig.brokerUrl, host, sizeof(host), &port, basePath, sizeof(basePath)))
        return false;

    if(!method || !pathSuffix || pathSuffix[0] != '/')
        return false;
    char path[512] = {0};
    snprintf(path, sizeof(path), "%s", pathSuffix);

    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return false;

    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(sock == INVALID_SOCKET)
    {
        WSACleanup();
        return false;
    }

    u_long nonBlocking = 1;
    if(ioctlsocket(sock, FIONBIO, &nonBlocking) != 0)
    {
        closesocket(sock);
        WSACleanup();
        return false;
    }

    sockaddr_in addr = {0};
    if(!broker_sockaddr(host, port, &addr))
    {
        closesocket(sock);
        WSACleanup();
        return false;
    }
    int connected = connect(sock, (sockaddr*)&addr, sizeof(addr));
    if(connected != 0)
    {
        int error = WSAGetLastError();
        if(error != WSAEWOULDBLOCK && error != WSAEINPROGRESS && error != WSAEALREADY)
        {
            closesocket(sock);
            WSACleanup();
            return false;
        }
        if(!wait_for_broker_socket(sock, false, deadline))
        {
            closesocket(sock);
            WSACleanup();
            return false;
        }
        int socketError = 0;
        int socketErrorSize = sizeof(socketError);
        if(getsockopt(sock, SOL_SOCKET, SO_ERROR, (char*)&socketError, &socketErrorSize) != 0 || socketError != 0)
        {
            closesocket(sock);
            WSACleanup();
            return false;
        }
    }
    const char* payload = body ? body : "";
    char authHeader[160] = {0};
    if(ownerToken && ownerToken[0])
        snprintf(authHeader, sizeof(authHeader), "%s: %s\r\n", BROKER_OWNER_HEADER, ownerToken);
    char header[2048];
    int headerLen = snprintf(header, sizeof(header),
        "%s %s HTTP/1.1\r\n"
        "Host: %s:%u\r\n"
        "Accept: application/json\r\n"
        "Content-Type: application/json\r\n"
        "%s"
        "Content-Length: %u\r\n"
        "Connection: close\r\n"
        "\r\n",
        method, path, host, (unsigned int)port, authHeader, (unsigned int)strlen(payload));
    DWORD prefixBytesSent = 0;
    bool ok = headerLen > 0 && send_owned_socket_prefix(sock, g_hBrokerProcess, expectedPid,
        header, headerLen, deadline, &prefixBytesSent) && prefixBytesSent == (DWORD)headerLen &&
        (!payload[0] || broker_send_all(sock, payload, (int)strlen(payload), deadline));
    char localResponse[2048] = {0};
    char* responseBuffer = response && responseSize > 0 ? response : localResponse;
    size_t responseCapacity = response && responseSize > 0 ? responseSize : sizeof(localResponse);
    int total = 0;
    if(ok)
    {
        while(total < (int)responseCapacity - 1)
        {
            if(!wait_for_broker_socket(sock, true, deadline))
                break;
            int received = recv(sock, responseBuffer + total, (int)responseCapacity - 1 - total, 0);
            if(received > 0)
            {
                total += received;
                continue;
            }
            if(received == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
                continue;
            if(received <= 0)
                break;
        }
        responseBuffer[total] = '\0';
    }

    closesocket(sock);
    WSACleanup();

    if(!ok)
    {
        SecureZeroMemory(authHeader, sizeof(authHeader));
        SecureZeroMemory(header, sizeof(header));
        return false;
    }
    bool succeeded = strstr(responseBuffer, "HTTP/1.1 200 ") == responseBuffer ||
        strstr(responseBuffer, "HTTP/1.0 200 ") == responseBuffer;
    SecureZeroMemory(authHeader, sizeof(authHeader));
    SecureZeroMemory(header, sizeof(header));
    return succeeded;
}

bool broker_request(const char* method, const char* pathSuffix, const char* body, char* response, size_t responseSize)
{
    ULONGLONG deadline = broker_deadline_after(BROKER_IO_TIMEOUT_MS);
    if(!lifecycle_acquire_lock_until(&g_brokerLock, deadline))
        return false;
    bool result = broker_request_internal(method, pathSuffix, body, NULL, response, responseSize,
        deadline, g_brokerPid);
    ReleaseSRWLockExclusive(&g_brokerLock);
    return result;
}

enum endpoint_state
{
    ENDPOINT_FREE,
    ENDPOINT_IN_USE,
    ENDPOINT_PROBE_FAILED,
};

static endpoint_state classify_endpoint(const char* host, unsigned short port)
{
    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return ENDPOINT_PROBE_FAILED;
    SOCKET sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(sock == INVALID_SOCKET)
    {
        WSACleanup();
        return ENDPOINT_PROBE_FAILED;
    }

    BOOL exclusive = TRUE;
    setsockopt(sock, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
    sockaddr_in addr = {0};
    endpoint_state result = ENDPOINT_PROBE_FAILED;
    if(broker_sockaddr(host, port, &addr))
    {
        if(bind(sock, (sockaddr*)&addr, sizeof(addr)) == 0)
            result = ENDPOINT_FREE;
        else
        {
            int error = WSAGetLastError();
            if(error == WSAEADDRINUSE || error == WSAEACCES)
                result = ENDPOINT_IN_USE;
        }
    }
    closesocket(sock);
    WSACleanup();
    return result;
}

static bool random_hex(char* out, size_t byteCount)
{
    unsigned char bytes[32] = {0};
    if(!out || byteCount == 0 || byteCount > sizeof(bytes))
        return false;
    if(BCryptGenRandom(NULL, bytes, (ULONG)byteCount, BCRYPT_USE_SYSTEM_PREFERRED_RNG) != 0)
        return false;
    hex_encode(bytes, byteCount, out);
    SecureZeroMemory(bytes, sizeof(bytes));
    return true;
}

static bool initialize_owner_identity()
{
    if(g_ownerInstanceId[0] && g_ownerToken[0])
        return true;

    FILETIME creation = {0};
    FILETIME exitTime = {0};
    FILETIME kernel = {0};
    FILETIME user = {0};
    if(!GetProcessTimes(GetCurrentProcess(), &creation, &exitTime, &kernel, &user))
        return false;
    ULARGE_INTEGER timestamp = {0};
    timestamp.LowPart = creation.dwLowDateTime;
    timestamp.HighPart = creation.dwHighDateTime;
    snprintf(g_ownerPid, sizeof(g_ownerPid), "%lu", GetCurrentProcessId());
    snprintf(g_ownerCreationTime, sizeof(g_ownerCreationTime), "%016llX", (unsigned long long)timestamp.QuadPart);
    if(!random_hex(g_ownerInstanceId, 16) || !random_hex(g_ownerToken, 32))
    {
        SecureZeroMemory(g_ownerToken, sizeof(g_ownerToken));
        g_ownerInstanceId[0] = '\0';
        return false;
    }
    return true;
}

static bool is_owner_environment_entry(const char* entry)
{
    static const char* names[] = {
        "X64DBG_MCP_OWNER_PID",
        "X64DBG_MCP_OWNER_CREATION_TIME",
        "X64DBG_MCP_OWNER_INSTANCE_ID",
        "X64DBG_MCP_OWNER_TOKEN",
        "X64DBG_MCP_LIFECYCLE_PROTOCOL",
    };
    for(size_t i = 0; i < sizeof(names) / sizeof(names[0]); i++)
    {
        size_t length = strlen(names[i]);
        if(_strnicmp(entry, names[i], length) == 0 && entry[length] == '=')
            return true;
    }
    return false;
}

static int __cdecl compare_environment_entries(const void* left, const void* right)
{
    const char* leftEntry = *(const char* const*)left;
    const char* rightEntry = *(const char* const*)right;
    return _stricmp(leftEntry, rightEntry);
}

static char* build_broker_environment(size_t* outSize)
{
    if(outSize)
        *outSize = 0;
    LPCH inherited = GetEnvironmentStringsA();
    if(!inherited)
        return NULL;

    size_t inheritedCount = 0;
    for(const char* entry = inherited; *entry; entry += strlen(entry) + 1)
    {
        if(!is_owner_environment_entry(entry))
            inheritedCount++;
    }

    char additions[5][160] = {{0}};
    snprintf(additions[0], sizeof(additions[0]), "X64DBG_MCP_OWNER_PID=%s", g_ownerPid);
    snprintf(additions[1], sizeof(additions[1]), "X64DBG_MCP_OWNER_CREATION_TIME=%s", g_ownerCreationTime);
    snprintf(additions[2], sizeof(additions[2]), "X64DBG_MCP_OWNER_INSTANCE_ID=%s", g_ownerInstanceId);
    snprintf(additions[3], sizeof(additions[3]), "X64DBG_MCP_OWNER_TOKEN=%s", g_ownerToken);
    snprintf(additions[4], sizeof(additions[4]), "X64DBG_MCP_LIFECYCLE_PROTOCOL=%s", BROKER_LIFECYCLE_PROTOCOL);

    size_t entryCount = inheritedCount + 5;
    const char** entries = (const char**)HeapAlloc(GetProcessHeap(), 0, entryCount * sizeof(char*));
    if(!entries)
    {
        FreeEnvironmentStringsA(inherited);
        SecureZeroMemory(additions, sizeof(additions));
        return NULL;
    }

    size_t index = 0;
    size_t total = 1;
    for(const char* entry = inherited; *entry; entry += strlen(entry) + 1)
    {
        if(!is_owner_environment_entry(entry))
        {
            entries[index++] = entry;
            total += strlen(entry) + 1;
        }
    }
    for(size_t i = 0; i < 5; i++)
    {
        entries[index++] = additions[i];
        total += strlen(additions[i]) + 1;
    }
    qsort(entries, entryCount, sizeof(char*), compare_environment_entries);

    char* block = (char*)HeapAlloc(GetProcessHeap(), 0, total);
    if(block)
    {
        char* cursor = block;
        for(size_t i = 0; i < entryCount; i++)
        {
            size_t length = strlen(entries[i]) + 1;
            memcpy(cursor, entries[i], length);
            cursor += length;
        }
        *cursor = '\0';
        if(outSize)
            *outSize = total;
    }
    HeapFree(GetProcessHeap(), 0, entries);
    FreeEnvironmentStringsA(inherited);
    SecureZeroMemory(additions, sizeof(additions));
    return block;
}

static bool ensure_broker_job()
{
    if(load_broker_job())
        return true;
    HANDLE job = CreateJobObjectA(NULL, NULL);
    if(!job)
    {
        log_msg("[MCP Bridge] Broker startup failed: CreateJobObject error %lu", GetLastError());
        return false;
    }

    JOBOBJECT_EXTENDED_LIMIT_INFORMATION limits = {0};
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if(!SetInformationJobObject(job, JobObjectExtendedLimitInformation, &limits, sizeof(limits)))
    {
        DWORD error = GetLastError();
        CloseHandle(job);
        log_msg("[MCP Bridge] Broker startup failed: configuring kill-on-close Job Object error %lu", error);
        return false;
    }
    if(!publish_broker_job(job))
    {
        CloseHandle(job);
        return load_broker_job() != NULL;
    }
    return true;
}

static bool is_hex_identifier(const char* value, size_t expectedLength)
{
    if(!value || strlen(value) != expectedLength)
        return false;
    for(size_t i = 0; i < expectedLength; i++)
    {
        char ch = value[i];
        if(!((ch >= '0' && ch <= '9') || (ch >= 'a' && ch <= 'f') || (ch >= 'A' && ch <= 'F')))
            return false;
    }
    return true;
}

enum owner_probe_result
{
    OWNER_PROBE_MATCH,
    OWNER_PROBE_UNREACHABLE,
    OWNER_PROBE_MISMATCH,
};

static owner_probe_result probe_owned_broker_locked(ULONGLONG deadline)
{
    if(!g_hBrokerProcess || !g_ownerToken[0])
        return OWNER_PROBE_UNREACHABLE;
    char response[4096] = {0};
    if(!broker_request_internal("GET", "/api/owner", "", g_ownerToken, response, sizeof(response), deadline, g_brokerPid))
        return OWNER_PROBE_UNREACHABLE;

    const char* body = strstr(response, "\r\n\r\n");
    if(!body)
        return OWNER_PROBE_MISMATCH;
    body += 4;
    json_error_t error = {0};
    json_t* root = json_loads(body, JSON_REJECT_DUPLICATES, &error);
    if(!root)
        return OWNER_PROBE_MISMATCH;

    const char* protocol = json_string_value(json_object_get(root, "protocol"));
    const char* ownerPid = json_string_value(json_object_get(root, "owner_pid"));
    const char* creationTime = json_string_value(json_object_get(root, "owner_creation_time"));
    const char* ownerInstance = json_string_value(json_object_get(root, "owner_instance_id"));
    const char* brokerInstance = json_string_value(json_object_get(root, "broker_instance_id"));
    bool brokerInstanceMatches = is_hex_identifier(brokerInstance, 32) &&
        (!g_brokerInstanceId[0] || strcmp(g_brokerInstanceId, brokerInstance) == 0);
    bool matches = json_is_true(json_object_get(root, "ok")) &&
        json_is_true(json_object_get(root, "managed")) &&
        protocol && strcmp(protocol, BROKER_LIFECYCLE_PROTOCOL) == 0 &&
        ownerPid && strcmp(ownerPid, g_ownerPid) == 0 &&
        creationTime && strcmp(creationTime, g_ownerCreationTime) == 0 &&
        ownerInstance && strcmp(ownerInstance, g_ownerInstanceId) == 0 &&
        brokerInstanceMatches;
    if(matches)
        snprintf(g_brokerInstanceId, sizeof(g_brokerInstanceId), "%s", brokerInstance);
    json_decref(root);
    return matches ? OWNER_PROBE_MATCH : OWNER_PROBE_MISMATCH;
}

bool broker_health_ok()
{
    AcquireSRWLockExclusive(&g_brokerLock);
    bool healthy = g_hBrokerProcess && WaitForSingleObject(g_hBrokerProcess, 0) == WAIT_TIMEOUT &&
        probe_owned_broker_locked(broker_deadline_after(BROKER_IO_TIMEOUT_MS)) == OWNER_PROBE_MATCH;
    ReleaseSRWLockExclusive(&g_brokerLock);
    return healthy;
}

struct retained_process_context
{
    bool authenticatedProbe;
    bool terminateIfRunning;
    DWORD processState;
    owner_probe_result ownerProbe;
    broker_retained_decision decision;
};

static broker_retained_decision retained_process_probe(void* rawContext)
{
    retained_process_context* context = (retained_process_context*)rawContext;
    context->ownerProbe = OWNER_PROBE_UNREACHABLE;
    if(!g_hBrokerProcess)
        return context->decision = BROKER_RETAINED_KEEP;

    context->processState = WaitForSingleObject(g_hBrokerProcess, 0);
    if(context->processState == WAIT_FAILED)
        return context->decision = BROKER_RETAINED_FAIL;
    if(context->processState == WAIT_OBJECT_0)
        return context->decision = BROKER_RETAINED_CLOSE;
    if(context->authenticatedProbe)
    {
        context->ownerProbe = probe_owned_broker_locked(broker_deadline_after(BROKER_IO_TIMEOUT_MS));
        if(context->ownerProbe == OWNER_PROBE_MATCH)
            return context->decision = BROKER_RETAINED_KEEP;
        return context->decision = BROKER_RETAINED_TERMINATE_CLOSE;
    }
    return context->decision = context->terminateIfRunning ?
        BROKER_RETAINED_TERMINATE_CLOSE : BROKER_RETAINED_CLOSE;
}

static bool retained_process_terminate(void* context)
{
    (void)context;
    if(!g_hBrokerProcess || WaitForSingleObject(g_hBrokerProcess, 0) != WAIT_TIMEOUT)
        return true;
    if(!TerminateProcess(g_hBrokerProcess, 1))
        return false;
    WaitForSingleObject(g_hBrokerProcess, 100);
    return true;
}

static bool retained_process_close(void* context)
{
    (void)context;
    return !g_hBrokerProcess || CloseHandle(g_hBrokerProcess) != FALSE;
}

static bool retained_process_replace(void* context)
{
    (void)context;
    g_hBrokerProcess = NULL;
    g_brokerPid = 0;
    g_brokerInstanceId[0] = '\0';
    return true;
}

static bool run_retained_process_transaction(retained_process_context* context)
{
    broker_retained_transaction transaction = {
        context,
        retained_process_probe,
        retained_process_terminate,
        retained_process_close,
        retained_process_replace,
    };
    return broker_run_retained_transaction(&g_brokerActionGate, &transaction);
}

static bool close_owned_process(bool terminateIfRunning)
{
    retained_process_context context = {false, terminateIfRunning, WAIT_FAILED,
        OWNER_PROBE_UNREACHABLE, BROKER_RETAINED_FAIL};
    return run_retained_process_transaction(&context);
}

static void log_broker_conflict()
{
    log_msg("[MCP Bridge] Broker port conflict at %s. The occupying process was not terminated or modified.", g_brokerConfig.brokerUrl);
    log_msg("[MCP Bridge] Choose an unused port and update both x64dbg\\plugins\\x64dbg-mcp\\config.json broker_url and the Agent/Codex MCP URL (%%USERPROFILE%%\\.codex\\config.toml [mcp_servers.x64dbg].url), then restart x64dbg and the MCP client.");
}

static void notify_broker_conflict(bool interactive)
{
    if(InterlockedCompareExchange(&g_conflictLogged, 1, 0) == 0)
        log_broker_conflict();
    if(interactive && InterlockedCompareExchange(&g_conflictDialogShown, 1, 0) == 0)
    {
        char message[1600] = {0};
        snprintf(message, sizeof(message),
            "The configured x64dbg MCP broker endpoint is already in use:\n%s\n\n"
            "MCP Bridge did not terminate or modify the occupying process.\n\n"
            "Choose the same unused port in both:\n"
            "1. x64dbg\\plugins\\x64dbg-mcp\\config.json (broker_url)\n"
            "2. The Agent/Codex MCP URL; for Codex, %%USERPROFILE%%\\.codex\\config.toml ([mcp_servers.x64dbg].url)\n\n"
            "Then restart x64dbg and the MCP client.",
            g_brokerConfig.brokerUrl);
        MessageBoxA(NULL, message, "x64dbg MCP broker port conflict", MB_ICONWARNING | MB_OK);
    }
}

void reset_broker_notifications()
{
    InterlockedExchange(&g_conflictLogged, 0);
    InterlockedExchange(&g_conflictDialogShown, 0);
    InterlockedExchange(&g_downLogged, 0);
}

static void transition_runtime_broker_conflict()
{
    commit_broker_action_stop();
    bool firstNotification = lifecycle_transition_runtime_conflict(&g_mcpRunning, &g_running,
        &g_sessionRegistered, g_hStopEvent, &g_conflictLogged);
    interrupt_http_clients();
    release_http_listener_for_cleanup_until(GetTickCount64() + 1000);
    if(firstNotification)
        log_broker_conflict();
}

struct launch_broker_action_context
{
    char* command;
    char* environment;
    PROCESS_INFORMATION process;
    HANDLE emergencyDuplicate;
    bool emergencyPublished;
    bool cleanupOwnsEmergency;
    bool mainPublished;
    bool jobAssigned;
};

static bool create_broker_process(void* rawContext)
{
    launch_broker_action_context* context = (launch_broker_action_context*)rawContext;
    if(!ensure_broker_job())
        return false;

    STARTUPINFOA startup = {0};
    startup.cb = sizeof(startup);
    startup.dwFlags = STARTF_USESHOWWINDOW;
    startup.wShowWindow = SW_HIDE;
    if(!CreateProcessA(NULL, context->command, NULL, NULL, FALSE,
        CREATE_NO_WINDOW | CREATE_SUSPENDED, context->environment, NULL, &startup, &context->process))
    {
        log_msg("[MCP Bridge] Broker startup failed: CreateProcess error %lu", GetLastError());
        return false;
    }
    return true;
}

static bool assign_broker_job(void* rawContext)
{
    launch_broker_action_context* context = (launch_broker_action_context*)rawContext;
    HANDLE job = load_broker_job();
    HANDLE jobDuplicate = NULL;
    if(!job || !DuplicateHandle(GetCurrentProcess(), job, GetCurrentProcess(), &jobDuplicate,
        0, FALSE, DUPLICATE_SAME_ACCESS))
    {
        log_msg("[MCP Bridge] Broker startup failed: unable to retain the owned Job handle (error %lu)", GetLastError());
        return false;
    }
    bool assigned = AssignProcessToJobObject(jobDuplicate, context->process.hProcess) != FALSE;
    DWORD error = assigned ? ERROR_SUCCESS : GetLastError();
    CloseHandle(jobDuplicate);
    if(!assigned)
    {
        log_msg("[MCP Bridge] Broker startup failed: AssignProcessToJobObject error %lu", error);
        return false;
    }
    context->jobAssigned = true;
    return true;
}

static bool publish_emergency_broker_process(void* rawContext)
{
    launch_broker_action_context* context = (launch_broker_action_context*)rawContext;
    HANDLE duplicate = NULL;
    if(!context->process.hProcess || !DuplicateHandle(GetCurrentProcess(), context->process.hProcess,
        GetCurrentProcess(), &duplicate, PROCESS_TERMINATE | SYNCHRONIZE, FALSE, 0))
    {
        log_msg("[MCP Bridge] Broker startup failed: unable to retain emergency child ownership (error %lu)", GetLastError());
        return false;
    }
    context->emergencyDuplicate = duplicate;
    context->emergencyPublished = emergency_handle_publish(&g_emergencyBroker, duplicate);
    if(!context->emergencyPublished)
    {
        context->emergencyDuplicate = NULL;
        return false;
    }
    return true;
}

static bool resume_broker_process(void* rawContext)
{
    launch_broker_action_context* context = (launch_broker_action_context*)rawContext;
    if(broker_stop_requested())
        return false;
    if(ResumeThread(context->process.hThread) == (DWORD)-1)
    {
        DWORD error = GetLastError();
        log_msg("[MCP Bridge] Broker startup failed: ResumeThread error %lu", error);
        return false;
    }
    return true;
}

static bool publish_broker_process(void* rawContext)
{
    launch_broker_action_context* context = (launch_broker_action_context*)rawContext;
    if(broker_stop_requested() || g_hBrokerProcess)
        return false;
    g_hBrokerProcess = context->process.hProcess;
    g_brokerPid = context->process.dwProcessId;
    context->mainPublished = true;

    emergency_handle_retract_result retracted = emergency_handle_retract(
        &g_emergencyBroker, context->emergencyDuplicate);
    if(retracted != EMERGENCY_HANDLE_RETRACTED)
    {
        if(retracted == EMERGENCY_HANDLE_MISMATCH)
            CloseHandle(context->emergencyDuplicate);
        context->emergencyPublished = false;
        context->emergencyDuplicate = NULL;
        context->cleanupOwnsEmergency = retracted == EMERGENCY_HANDLE_SEALED;
        return false;
    }
    CloseHandle(context->emergencyDuplicate);
    context->emergencyDuplicate = NULL;
    context->emergencyPublished = false;
    if(broker_stop_requested())
        return false;

    CloseHandle(context->process.hThread);
    context->process.hThread = NULL;
    context->process.hProcess = NULL;
    return true;
}

static void rollback_broker_process(void* rawContext)
{
    launch_broker_action_context* context = (launch_broker_action_context*)rawContext;
    if(context->emergencyPublished && context->emergencyDuplicate)
    {
        emergency_handle_retract_result retracted = emergency_handle_retract(
            &g_emergencyBroker, context->emergencyDuplicate);
        if(retracted == EMERGENCY_HANDLE_RETRACTED)
            CloseHandle(context->emergencyDuplicate);
        else if(retracted == EMERGENCY_HANDLE_SEALED)
            context->cleanupOwnsEmergency = true;
        else
            CloseHandle(context->emergencyDuplicate);
        context->emergencyDuplicate = NULL;
        context->emergencyPublished = false;
    }
    if(context->mainPublished && g_hBrokerProcess == context->process.hProcess)
    {
        g_hBrokerProcess = NULL;
        g_brokerPid = 0;
        g_brokerInstanceId[0] = '\0';
        context->mainPublished = false;
    }
    if(context->process.hProcess)
    {
        bool hardTerminationCoversChild =
            (context->cleanupOwnsEmergency &&
                InterlockedCompareExchange(&g_emergencyBrokerTerminationIssued, 0, 0)) ||
            (context->jobAssigned && InterlockedCompareExchange(&g_hardBrokerJobClosed, 0, 0));
        if(!hardTerminationCoversChild && WaitForSingleObject(context->process.hProcess, 0) == WAIT_TIMEOUT)
            TerminateProcess(context->process.hProcess, 1);
        CloseHandle(context->process.hProcess);
        context->process.hProcess = NULL;
    }
    if(context->process.hThread)
    {
        CloseHandle(context->process.hThread);
        context->process.hThread = NULL;
    }
}

static broker_start_result launch_owned_broker_locked(const char* host, unsigned short port, bool interactiveConflict)
{
    if(broker_stop_requested())
        return BROKER_START_FAILED;
    if(g_brokerConfig.serverScript[0] == '\0')
    {
        log_msg("[MCP Bridge] Broker startup failed: server_script is not configured");
        return BROKER_START_FAILED;
    }
    if(!initialize_owner_identity())
    {
        log_msg("[MCP Bridge] Broker startup failed: unable to create owner identity");
        return BROKER_START_FAILED;
    }

    size_t environmentSize = 0;
    char* environment = build_broker_environment(&environmentSize);
    if(!environment)
    {
        log_msg("[MCP Bridge] Broker startup failed: unable to build child environment");
        return BROKER_START_FAILED;
    }

    char cmd[2048] = {0};
    int cmdLength = snprintf(cmd, sizeof(cmd), "\"%s\" \"%s\" --broker --host %s --port %u --web-root \"%s\"",
        g_brokerConfig.pythonPath,
        g_brokerConfig.serverScript,
        host,
        (unsigned int)port,
        g_brokerConfig.webRoot);
    if(cmdLength <= 0 || (size_t)cmdLength >= sizeof(cmd))
    {
        SecureZeroMemory(environment, environmentSize);
        HeapFree(GetProcessHeap(), 0, environment);
        log_msg("[MCP Bridge] Broker startup failed: launch command is too long");
        return BROKER_START_FAILED;
    }

    launch_broker_action_context actionContext = {cmd, environment, {0}, NULL, false, false, false, false};
    broker_launch_transaction transaction = {
        &actionContext,
        create_broker_process,
        publish_emergency_broker_process,
        assign_broker_job,
        resume_broker_process,
        publish_broker_process,
        rollback_broker_process,
    };
    bool launched = broker_run_launch_transaction(&g_brokerActionGate, &transaction);
    SecureZeroMemory(environment, environmentSize);
    HeapFree(GetProcessHeap(), 0, environment);
    SecureZeroMemory(cmd, sizeof(cmd));
    if(!launched)
        return BROKER_START_FAILED;
    log_msg("[MCP Bridge] Launched managed broker child PID %lu for %s", g_brokerPid, g_brokerConfig.brokerUrl);

    owner_probe_result lastProbe = OWNER_PROBE_UNREACHABLE;
    ULONGLONG readinessDeadline = GetTickCount64() + BROKER_START_TIMEOUT_MS;
    for(int i = 0; i < BROKER_START_ATTEMPTS; i++)
    {
        if(WaitForSingleObject(g_hBrokerProcess, 0) == WAIT_OBJECT_0)
            break;
        lastProbe = probe_owned_broker_locked(broker_bounded_deadline(readinessDeadline, BROKER_IO_TIMEOUT_MS));
        if(lastProbe == OWNER_PROBE_MATCH)
            return BROKER_START_OWNED_HEALTHY;
        if(lastProbe == OWNER_PROBE_MISMATCH)
            break;
        ULONGLONG now = GetTickCount64();
        if(now >= readinessDeadline)
            break;
        DWORD wait = (DWORD)((readinessDeadline - now) < BROKER_START_INTERVAL_MS ?
            (readinessDeadline - now) : BROKER_START_INTERVAL_MS);
        if(g_hStopEvent && WaitForSingleObject(g_hStopEvent, wait) == WAIT_OBJECT_0)
            break;
        if(!g_hStopEvent)
            Sleep(wait);
    }

    endpoint_state endpointBeforeCleanup = classify_endpoint(host, port);
    if(!close_owned_process(true))
        return BROKER_START_FAILED;
    endpoint_state endpointAfterCleanup = classify_endpoint(host, port);
    if(endpointAfterCleanup == ENDPOINT_IN_USE)
    {
        notify_broker_conflict(interactiveConflict);
        return BROKER_START_IDENTITY_MISMATCH;
    }
    if(endpointBeforeCleanup == ENDPOINT_IN_USE || lastProbe == OWNER_PROBE_MISMATCH)
        log_msg("[MCP Bridge] Broker startup failed: the reclaimed owned child did not return the expected authenticated identity");
    log_msg("[MCP Bridge] Broker startup failed: owned child did not pass authenticated readiness checks");
    return BROKER_START_FAILED;
}

static broker_start_result ensure_owned_broker_locked(bool interactiveConflict)
{
    if(broker_stop_requested())
        return BROKER_START_FAILED;
    char host[128] = {0};
    char basePath[8] = {0};
    unsigned short port = 0;
    if(!parse_http_url(g_brokerConfig.brokerUrl, host, sizeof(host), &port, basePath, sizeof(basePath)))
    {
        log_msg("[MCP Bridge] Broker startup failed: broker_url must be http://127.0.0.1:<port> with a port from 1 to 65535 and no path");
        return BROKER_START_FAILED;
    }

    if(g_hBrokerProcess)
    {
        retained_process_context retained = {true, true, WAIT_FAILED,
            OWNER_PROBE_UNREACHABLE, BROKER_RETAINED_FAIL};
        if(!run_retained_process_transaction(&retained))
        {
            if(retained.processState == WAIT_FAILED)
                log_msg("[MCP Bridge] Broker startup failed: unable to query retained process handle (error %lu)", GetLastError());
            return BROKER_START_FAILED;
        }
        if(retained.decision == BROKER_RETAINED_KEEP)
            return BROKER_START_OWNED_HEALTHY;

        endpoint_state endpointAfterOwnedExit = classify_endpoint(host, port);
        if(endpointAfterOwnedExit == ENDPOINT_IN_USE)
        {
            notify_broker_conflict(interactiveConflict);
            return retained.processState == WAIT_TIMEOUT ?
                BROKER_START_IDENTITY_MISMATCH : BROKER_START_PORT_IN_USE;
        }
        if(endpointAfterOwnedExit != ENDPOINT_FREE)
        {
            log_msg("[MCP Bridge] Broker restart failed: unable to recheck the endpoint after reclaiming the retained child");
            return BROKER_START_FAILED;
        }
        return launch_owned_broker_locked(host, port, interactiveConflict);
    }

    endpoint_state endpoint = classify_endpoint(host, port);
    if(endpoint == ENDPOINT_IN_USE)
    {
        notify_broker_conflict(interactiveConflict);
        return BROKER_START_PORT_IN_USE;
    }
    if(endpoint != ENDPOINT_FREE)
    {
        log_msg("[MCP Bridge] Broker startup failed: unable to verify exclusive availability of %s", g_brokerConfig.brokerUrl);
        return BROKER_START_FAILED;
    }
    return launch_owned_broker_locked(host, port, interactiveConflict);
}

broker_start_result ensure_owned_broker(bool interactiveConflict)
{
    AcquireSRWLockExclusive(&g_brokerLock);
    broker_start_result result = ensure_owned_broker_locked(interactiveConflict);
    ReleaseSRWLockExclusive(&g_brokerLock);
    return result;
}

static void shutdown_owned_broker_locked(ULONGLONG deadline)
{
    if(g_hBrokerProcess)
    {
        DWORD state = WaitForSingleObject(g_hBrokerProcess, 0);
        if(state == WAIT_TIMEOUT &&
            probe_owned_broker_locked(broker_bounded_deadline(deadline, BROKER_IO_TIMEOUT_MS)) == OWNER_PROBE_MATCH)
        {
            broker_request_internal("POST", "/api/owner/shutdown", "{}", g_ownerToken, NULL, 0, deadline, g_brokerPid);
        }

        ULONGLONG now = GetTickCount64();
        DWORD remaining = now < deadline ? (DWORD)(deadline - now) : 0;
        state = WaitForSingleObject(g_hBrokerProcess, remaining);
        if(state == WAIT_TIMEOUT)
        {
            log_msg("[MCP Bridge] Managed broker did not exit gracefully; terminating owned PID %lu", g_brokerPid);
            if(!TerminateProcess(g_hBrokerProcess, 1))
                log_msg("[MCP Bridge] TerminateProcess failed for owned broker PID %lu (error %lu)", g_brokerPid, GetLastError());
            ULONGLONG now = GetTickCount64();
            WaitForSingleObject(g_hBrokerProcess, now < deadline ? (DWORD)(deadline - now) : 0);
        }
        CloseHandle(g_hBrokerProcess);
        g_hBrokerProcess = NULL;
        g_brokerPid = 0;
        g_brokerInstanceId[0] = '\0';
    }
    HANDLE job = take_broker_job();
    if(job)
        CloseHandle(job);
    SecureZeroMemory(g_ownerToken, sizeof(g_ownerToken));
    g_ownerPid[0] = '\0';
    g_ownerCreationTime[0] = '\0';
    g_ownerInstanceId[0] = '\0';
}

struct shutdown_broker_action_context
{
    ULONGLONG deadline;
};

static bool shutdown_broker_action(void* rawContext)
{
    shutdown_broker_action_context* context = (shutdown_broker_action_context*)rawContext;
    shutdown_owned_broker_locked(context->deadline);
    return true;
}

bool shutdown_owned_broker_until(ULONGLONG deadline)
{
    if(!lifecycle_acquire_lock_until(&g_brokerLock, deadline))
    {
        log_msg("[MCP Bridge] Broker shutdown skipped because the ownership lock missed the teardown deadline");
        return false;
    }
    shutdown_broker_action_context context = {deadline};
    bool stopped = broker_run_shutdown_transaction(&g_brokerActionGate, shutdown_broker_action, &context);
    ReleaseSRWLockExclusive(&g_brokerLock);
    return stopped;
}

static bool force_shutdown_broker_action(void* context)
{
    (void)context;
    if(g_hBrokerProcess)
    {
        if(WaitForSingleObject(g_hBrokerProcess, 0) == WAIT_TIMEOUT &&
            !InterlockedCompareExchange(&g_hardBrokerTerminationIssued, 0, 0))
        {
            TerminateProcess(g_hBrokerProcess, 1);
        }
        CloseHandle(g_hBrokerProcess);
        g_hBrokerProcess = NULL;
        g_brokerPid = 0;
        g_brokerInstanceId[0] = '\0';
    }
    HANDLE job = take_broker_job();
    if(job)
        CloseHandle(job);
    SecureZeroMemory(g_ownerToken, sizeof(g_ownerToken));
    g_ownerPid[0] = '\0';
    g_ownerCreationTime[0] = '\0';
    g_ownerInstanceId[0] = '\0';
    return true;
}

void force_shutdown_owned_broker_after_watchdog()
{
    AcquireSRWLockExclusive(&g_brokerLock);
    broker_run_shutdown_transaction(&g_brokerActionGate, force_shutdown_broker_action, NULL);
    ReleaseSRWLockExclusive(&g_brokerLock);
}

bool release_owned_broker_job_for_cleanup()
{
    HANDLE job = take_broker_job();
    bool closed = !job || CloseHandle(job) != FALSE;
    if(job && closed)
    {
        InterlockedExchange(&g_hardBrokerJobClosed, 1);
        InterlockedExchange(&g_hardBrokerTerminationIssued, 1);
    }
    return closed;
}

bool release_emergency_broker_for_cleanup()
{
    HANDLE emergency = emergency_handle_seal_take(&g_emergencyBroker);
    if(!emergency)
        return true;
    if(WaitForSingleObject(emergency, 0) == WAIT_TIMEOUT)
    {
        if(TerminateProcess(emergency, 1))
        {
            InterlockedExchange(&g_emergencyBrokerTerminationIssued, 1);
            InterlockedExchange(&g_hardBrokerTerminationIssued, 1);
        }
    }
    return CloseHandle(emergency) != FALSE;
}

void notify_broker_down_once()
{
    if(InterlockedCompareExchange(&g_downLogged, 1, 0) == 0)
        log_msg("[MCP Bridge] Managed broker is not responding; MCP routing is unavailable");
}

void register_or_unregister_session()
{
    bool debugging = DbgIsDebugging();
    if(debugging && g_httpPort != 0)
    {
        char targetHint[MAX_PATH] = {0};
        char controlUrl[128] = {0};
        char pluginId[64] = {0};
        get_target_hint(targetHint, sizeof(targetHint));
        snprintf(controlUrl, sizeof(controlUrl), "http://%s:%u", HTTP_HOST, (unsigned int)g_httpPort);
        snprintf(pluginId, sizeof(pluginId), "%lu:%u", GetCurrentProcessId(), (unsigned int)g_httpPort);

        json_t* root = json_object();
        json_object_set_new(root, "plugin_id", json_string(pluginId));
        json_object_set_new(root, "pid", json_integer(GetCurrentProcessId()));
        json_object_set_new(root, "state", json_string(get_debug_state_string()));
        json_object_set_new(root, "control_port", json_integer(g_httpPort));
        json_object_set_new(root, "control_url", json_string(controlUrl));
        json_object_set_new(root, "target_hint", json_string(targetHint));
        char* body = json_dumps(root, JSON_COMPACT);
        json_decref(root);
        if(body)
        {
            if(broker_request("POST", "/api/register_session", body, NULL, 0))
                InterlockedExchange(&g_sessionRegistered, 1);
            free(body);
        }
    }
    else if(InterlockedCompareExchange(&g_sessionRegistered, 0, 0))
    {
        char pluginId[64] = {0};
        snprintf(pluginId, sizeof(pluginId), "%lu:%u", GetCurrentProcessId(), (unsigned int)g_httpPort);
        json_t* root = json_object();
        json_object_set_new(root, "plugin_id", json_string(pluginId));
        char* body = json_dumps(root, JSON_COMPACT);
        json_decref(root);
        if(body)
        {
            if(broker_request("POST", "/api/unregister_session", body, NULL, 0))
                InterlockedExchange(&g_sessionRegistered, 0);
            free(body);
        }
    }
}

DWORD WINAPI watchdog_thread(LPVOID param)
{
    (void)param;
    int failures = 0;

    while(InterlockedCompareExchange(&g_running, 0, 0))
    {
        if(broker_health_ok())
        {
            failures = 0;
            if(!InterlockedCompareExchange(&g_running, 0, 0))
                break;
            register_or_unregister_session();
        }
        else
        {
            failures++;
            if(g_brokerConfig.autoRestartBroker)
            {
                broker_start_result result = ensure_owned_broker(false);
                if(result == BROKER_START_OWNED_HEALTHY)
                {
                    failures = 0;
                    continue;
                }
                if(result == BROKER_START_PORT_IN_USE || result == BROKER_START_IDENTITY_MISMATCH)
                {
                    transition_runtime_broker_conflict();
                    break;
                }
            }
            if(failures >= g_brokerConfig.failuresBeforeNotify)
                notify_broker_down_once();
        }
        if(g_hStopEvent && WaitForSingleObject(g_hStopEvent, g_brokerConfig.watchdogIntervalMs) == WAIT_OBJECT_0)
            break;
        if(!g_hStopEvent)
            Sleep(g_brokerConfig.watchdogIntervalMs);
    }
    return 0;
}
