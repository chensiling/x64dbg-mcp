#include "bridge_plugin.h"

#include <limits.h>

#define HTTP_CLIENT_IO_TIMEOUT_MS 1000
#define HTTP_MAX_CLIENTS 64

struct http_client_context
{
    SOCKET client;
    HANDLE thread;
    HANDLE startEvent;
    http_client_context* next;
};

static SRWLOCK g_httpClientsLock = SRWLOCK_INIT;
static SRWLOCK g_httpReapLock = SRWLOCK_INIT;
static http_client_context* g_httpClients = NULL;
static volatile LONG g_httpWsaActive = 0;
static listener_admission g_httpAdmission = {SRWLOCK_INIT, {(PVOID)(UINT_PTR)INVALID_SOCKET}, 0, 0};
static volatile LONG g_httpAdmissionInitialized = 0;

struct http_listener_metadata
{
    unsigned short port;
};

static void write_http_instance_metadata(void* context)
{
    (void)context;
    write_instance_file();
}

static size_t http_client_count_locked()
{
    size_t count = 0;
    for(http_client_context* current = g_httpClients; current; current = current->next)
        count++;
    return count;
}

static bool remove_http_client_context(http_client_context* target)
{
    bool removed = false;
    AcquireSRWLockExclusive(&g_httpClientsLock);
    http_client_context** link = &g_httpClients;
    while(*link)
    {
        if(*link == target)
        {
            *link = target->next;
            removed = true;
            break;
        }
        link = &(*link)->next;
    }
    ReleaseSRWLockExclusive(&g_httpClientsLock);
    return removed;
}

static bool reap_http_clients(bool waitForAll, DWORD timeoutMs)
{
    bool waitIndefinitely = timeoutMs == INFINITE;
    ULONGLONG deadline = waitIndefinitely ? 0 : GetTickCount64() + timeoutMs;
    for(;;)
    {
        AcquireSRWLockExclusive(&g_httpReapLock);
        http_client_context* target = NULL;
        AcquireSRWLockShared(&g_httpClientsLock);
        for(http_client_context* current = g_httpClients; current; current = current->next)
        {
            if(WaitForSingleObject(current->thread, 0) == WAIT_OBJECT_0)
            {
                target = current;
                break;
            }
            if(waitForAll && !target)
                target = current;
        }
        bool empty = g_httpClients == NULL;
        ReleaseSRWLockShared(&g_httpClientsLock);

        if(empty)
        {
            ReleaseSRWLockExclusive(&g_httpReapLock);
            return true;
        }
        if(!target)
        {
            ReleaseSRWLockExclusive(&g_httpReapLock);
            return false;
        }

        DWORD wait = 0;
        if(waitForAll)
        {
            if(waitIndefinitely)
                wait = INFINITE;
            else
            {
                ULONGLONG now = GetTickCount64();
                if(now >= deadline)
                {
                    ReleaseSRWLockExclusive(&g_httpReapLock);
                    return false;
                }
                wait = (DWORD)(deadline - now);
            }
        }
        if(WaitForSingleObject(target->thread, wait) != WAIT_OBJECT_0)
        {
            ReleaseSRWLockExclusive(&g_httpReapLock);
            return false;
        }
        if(remove_http_client_context(target))
        {
            CloseHandle(target->thread);
            HeapFree(GetProcessHeap(), 0, target);
        }
        ReleaseSRWLockExclusive(&g_httpReapLock);
    }
}

bool prepare_http_clients()
{
    return http_clients_quiescent();
}

void interrupt_http_clients()
{
    AcquireSRWLockShared(&g_httpClientsLock);
    for(http_client_context* current = g_httpClients; current; current = current->next)
    {
        if(current->client != INVALID_SOCKET)
            shutdown(current->client, SD_BOTH);
        CancelSynchronousIo(current->thread);
    }
    ReleaseSRWLockShared(&g_httpClientsLock);
}

bool http_clients_quiescent()
{
    if(g_hHttpThread)
        return false;
    bool quiescent = reap_http_clients(false, 0);
    if(quiescent && !g_hHttpThread && InterlockedExchange(&g_httpWsaActive, 0))
        WSACleanup();
    return quiescent;
}

bool wait_for_http_clients(DWORD timeoutMs)
{
    interrupt_http_clients();
    return reap_http_clients(true, timeoutMs);
}

void cleanup_http_transport()
{
    if(reap_http_clients(false, 0) && InterlockedExchange(&g_httpWsaActive, 0))
        WSACleanup();
}

static void publish_http_listener_metadata(void* rawContext)
{
    http_listener_metadata* metadata = (http_listener_metadata*)rawContext;
    g_httpPort = metadata->port;
    write_http_instance_metadata(NULL);
}

static void clear_http_listener_metadata(void* context)
{
    (void)context;
    g_httpPort = 0;
    delete_instance_file();
}

bool initialize_http_listener_admission()
{
    if(InterlockedCompareExchange(&g_httpAdmissionInitialized, 1, 0) == 0)
        listener_admission_initialize(&g_httpAdmission);
    return true;
}

bool reset_http_listener_for_start()
{
    if(g_hHttpThread)
        return false;
    return listener_admission_reset(&g_httpAdmission);
}

bool release_http_listener_for_cleanup_until(ULONGLONG deadline)
{
    bool listener = seal_http_listener_for_cleanup();
    bool metadata = clear_http_listener_metadata_until(deadline);
    return listener && metadata;
}

bool seal_http_listener_for_cleanup()
{
    return listener_admission_seal(&g_httpAdmission);
}

bool clear_http_listener_metadata_until(ULONGLONG deadline)
{
    return listener_admission_clear_metadata_until(&g_httpAdmission, deadline,
        clear_http_listener_metadata, NULL);
}

bool release_http_listener_for_cleanup()
{
    return release_http_listener_for_cleanup_until(~(ULONGLONG)0);
}

static void signal_http_start(bool succeeded)
{
    InterlockedExchange(&g_httpStartSucceeded, succeeded ? 1 : 0);
    if(g_hHttpReadyEvent)
        SetEvent(g_hHttpReadyEvent);
}

bool send_all(SOCKET sock, const char* data, int len)
{
    int sentTotal = 0;
    while(sentTotal < len)
    {
        int sent = send(sock, data + sentTotal, len - sentTotal, 0);
        if(sent == SOCKET_ERROR || sent == 0)
            return false;
        sentTotal += sent;
    }
    return true;
}

void send_http_response(SOCKET client, int status, const char* reason, const char* contentType, const char* body)
{
    if(!body)
        body = "";
    char header[1024];
    size_t bodyLen = strlen(body);
    int headerLen = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %llu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "Connection: close\r\n"
        "\r\n",
        status, reason, contentType ? contentType : "application/json", (unsigned long long)bodyLen);
    if(headerLen > 0 && (size_t)headerLen < sizeof(header))
        send_all(client, header, headerLen);
    if(bodyLen > 0)
        send_all(client, body, (int)bodyLen);
}

static void send_http_response_ex(SOCKET client, int status, const char* reason,
    const char* contentType, const char* body, size_t bodyLen, const char* origin,
    const char* extraHeaders = NULL)
{
    char cors[512] = {0};
    if(origin && origin[0])
    {
        snprintf(cors, sizeof(cors),
            "Access-Control-Allow-Origin: %s\r\n"
            "Access-Control-Expose-Headers: Mcp-Session-Id\r\n"
            "Vary: Origin\r\n", origin);
    }
    char header[1536] = {0};
    int headerLen = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %llu\r\n"
        "Cache-Control: no-store\r\n"
        "X-Content-Type-Options: nosniff\r\n"
        "%s%s"
        "Connection: close\r\n"
        "\r\n",
        status, reason, contentType ? contentType : "application/json; charset=utf-8",
        (unsigned long long)bodyLen, cors, extraHeaders ? extraHeaders : "");
    if(headerLen <= 0 || (size_t)headerLen >= sizeof(header))
        return;
    if(!send_all(client, header, headerLen))
        return;
    if(body && bodyLen > 0)
        send_all(client, body, (int)bodyLen);
}

static int get_http_header_value(const char* headers, const char* name, char* out, size_t outSize)
{
    if(out && outSize)
        out[0] = '\0';
    if(!headers || !name)
        return 0;
    const char* line = strstr(headers, "\r\n");
    if(!line)
        return 0;
    line += 2;
    size_t nameLength = strlen(name);
    int matches = 0;
    while(line[0] && !(line[0] == '\r' && line[1] == '\n'))
    {
        const char* lineEnd = strstr(line, "\r\n");
        if(!lineEnd)
            break;
        const char* colon = (const char*)memchr(line, ':', (size_t)(lineEnd - line));
        if(colon && (size_t)(colon - line) == nameLength && _strnicmp(line, name, nameLength) == 0)
        {
            matches++;
            if(matches == 1 && out && outSize)
            {
                const char* value = colon + 1;
                while(value < lineEnd && (*value == ' ' || *value == '\t'))
                    value++;
                const char* valueEnd = lineEnd;
                while(valueEnd > value && (valueEnd[-1] == ' ' || valueEnd[-1] == '\t'))
                    valueEnd--;
                size_t length = (size_t)(valueEnd - value);
                if(length >= outSize)
                    length = outSize - 1;
                memcpy(out, value, length);
                out[length] = '\0';
            }
        }
        line = lineEnd + 2;
    }
    return matches;
}

int get_http_content_length(const char* headers)
{
    char value[64] = {0};
    int matches = get_http_header_value(headers, "Content-Length", value, sizeof(value));
    if(matches == 0)
        return 0;
    if(matches != 1 || !value[0])
        return -1;
    unsigned long long length = 0;
    for(const char* current = value; *current; current++)
    {
        if(*current < '0' || *current > '9')
            return -1;
        unsigned int digit = (unsigned int)(*current - '0');
        if(length > ((unsigned long long)INT_MAX - digit) / 10)
            return -1;
        length = length * 10 + digit;
    }
    return (int)length;
}

static bool loopback_origin_allowed(const char* origin)
{
    if(!origin || !origin[0])
        return true;
    const char* authority = NULL;
    if(_strnicmp(origin, "http://", 7) == 0)
        authority = origin + 7;
    else if(_strnicmp(origin, "https://", 8) == 0)
        authority = origin + 8;
    else
        return false;
    if(!authority[0])
        return false;

    const char* port = NULL;
    size_t hostLength = 0;
    if(authority[0] == '[')
    {
        const char* closing = strchr(authority, ']');
        if(!closing)
            return false;
        hostLength = (size_t)(closing - authority + 1);
        if(closing[1] == ':')
            port = closing + 2;
        else if(closing[1] != '\0')
            return false;
    }
    else
    {
        const char* colon = strchr(authority, ':');
        if(colon)
        {
            hostLength = (size_t)(colon - authority);
            port = colon + 1;
        }
        else
            hostLength = strlen(authority);
    }

    bool loopback = (hostLength == 9 && _strnicmp(authority, "localhost", hostLength) == 0) ||
        (hostLength == 9 && strncmp(authority, "127.0.0.1", hostLength) == 0) ||
        (hostLength == 5 && _strnicmp(authority, "[::1]", hostLength) == 0);
    if(!loopback)
        return false;
    if(!port)
        return true;
    if(!port[0])
        return false;
    unsigned long value = 0;
    for(const char* current = port; *current; current++)
    {
        if(*current < '0' || *current > '9')
            return false;
        value = value * 10 + (unsigned long)(*current - '0');
        if(value > 65535)
            return false;
    }
    return value > 0;
}

static bool read_and_validate_origin(const char* headers, char* origin, size_t originSize)
{
    int matches = get_http_header_value(headers, "Origin", origin, originSize);
    if(matches == 0)
        return true;
    if(matches != 1 || strlen(origin) >= originSize - 1)
        return false;
    return loopback_origin_allowed(origin);
}

static bool json_content_type(const char* headers)
{
    char contentType[128] = {0};
    if(get_http_header_value(headers, "Content-Type", contentType, sizeof(contentType)) != 1)
        return false;
    static const char* expected = "application/json";
    size_t expectedLength = strlen(expected);
    return _strnicmp(contentType, expected, expectedLength) == 0 &&
        (contentType[expectedLength] == '\0' || contentType[expectedLength] == ';' ||
            contentType[expectedLength] == ' ' || contentType[expectedLength] == '\t');
}

static json_t* build_jsonrpc_http_error(json_t* request, int code, const char* message)
{
    json_t* response = json_object();
    json_object_set_new(response, "jsonrpc", json_string("2.0"));
    json_t* requestId = json_is_object(request) ? json_object_get(request, "id") : NULL;
    if(json_is_string(requestId) || json_is_integer(requestId) || json_is_null(requestId))
        json_object_set_new(response, "id", json_deep_copy(requestId));
    else
        json_object_set_new(response, "id", json_null());
    json_t* error = json_object();
    json_object_set_new(error, "code", json_integer(code));
    json_object_set_new(error, "message", json_string(message));
    json_object_set_new(response, "error", error);
    return response;
}

static void send_json_value(SOCKET client, int status, const char* reason, json_t* value, const char* origin)
{
    char* body = value ? json_dumps(value, JSON_COMPACT | JSON_ENSURE_ASCII) : NULL;
    if(!body)
    {
        static const char* fallback =
            "{\"jsonrpc\":\"2.0\",\"id\":null,\"error\":{\"code\":-32603,\"message\":\"failed to serialize response\"}}";
        send_http_response_ex(client, 500, "Internal Server Error", "application/json; charset=utf-8",
            fallback, strlen(fallback), origin);
        return;
    }
    size_t bodyLength = strlen(body);
    send_http_response_ex(client, status, reason, "application/json; charset=utf-8", body, bodyLength, origin);
    free(body);
}

static void handle_native_mcp_request(SOCKET client, const char* body, size_t bodyLength, const char* origin)
{
    if(!body || bodyLength == 0)
    {
        json_t* error = build_jsonrpc_http_error(NULL, -32700, "Parse error");
        send_json_value(client, 400, "Bad Request", error, origin);
        json_decref(error);
        return;
    }

    json_error_t parseError = {0};
    json_t* request = json_loadb(body, bodyLength, JSON_REJECT_DUPLICATES, &parseError);
    if(!request)
    {
        json_t* error = build_jsonrpc_http_error(NULL, -32700, "Parse error");
        send_json_value(client, 400, "Bad Request", error, origin);
        json_decref(error);
        return;
    }

    bool notification = false;
    json_t* response = native_mcp_process_message(request, &notification);
    if(!response)
    {
        send_http_response_ex(client, 202, "Accepted", "application/json; charset=utf-8", "", 0, origin);
        json_decref(request);
        return;
    }

    char* rendered = json_dumps(response, JSON_COMPACT | JSON_ENSURE_ASCII);
    size_t renderedLength = rendered ? strlen(rendered) : 0;
    if(!rendered || renderedLength > HTTP_MAX_RESPONSE_SIZE)
    {
        if(rendered)
            free(rendered);
        json_decref(response);
        response = build_jsonrpc_http_error(request, -32603, "response exceeds native HTTP limit");
        send_json_value(client, 500, "Internal Server Error", response, origin);
    }
    else
    {
        send_http_response_ex(client, 200, "OK", "application/json; charset=utf-8",
            rendered, renderedLength, origin);
        free(rendered);
    }
    json_decref(response);
    json_decref(request);
}

static void send_instance_info_ex(SOCKET client, const char* origin)
{
    listener_admission_run_metadata(&g_httpAdmission, write_http_instance_metadata, NULL);
    json_t* info = build_instance_info_json();
    char* body = json_dumps(info, JSON_COMPACT);
    json_decref(info);
    if(body)
    {
        send_http_response_ex(client, 200, "OK", "application/json; charset=utf-8",
            body, strlen(body), origin);
        free(body);
    }
    else
    {
        static const char* error = "{\"error\":\"failed to build info\"}";
        send_http_response_ex(client, 500, "Internal Server Error", "application/json; charset=utf-8",
            error, strlen(error), origin);
    }
}

void send_instance_info(SOCKET client)
{
    send_instance_info_ex(client, NULL);
}

void handle_http_client(SOCKET client)
{
    char* buf = (char*)BridgeAlloc(HTTP_BUFFER_SIZE);
    if(!buf)
    {
        send_http_response(client, 500, "Internal Server Error", "application/json", "{\"error\":\"allocation failed\"}");
        return;
    }
    buf[0] = '\0';

    int total = 0;
    int headerLen = 0;
    int contentLength = 0;
    while(total < HTTP_BUFFER_SIZE - 1)
    {
        int received = recv(client, buf + total, HTTP_BUFFER_SIZE - 1 - total, 0);
        if(received <= 0)
            break;
        total += received;
        buf[total] = '\0';

        char* headerEnd = strstr(buf, "\r\n\r\n");
        if(headerEnd)
        {
            headerLen = (int)(headerEnd - buf) + 4;
            contentLength = get_http_content_length(buf);
            if(contentLength < 0)
            {
                send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"invalid Content-Length\"}");
                BridgeFree(buf);
                return;
            }
            if(contentLength > HTTP_BUFFER_SIZE - headerLen - 1)
            {
                send_http_response(client, 413, "Payload Too Large", "application/json", "{\"error\":\"request body too large\"}");
                BridgeFree(buf);
                return;
            }
            if(contentLength == 0 || total >= headerLen + contentLength)
                break;
        }
    }

    if(headerLen == 0 || total < headerLen + contentLength)
    {
        send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"incomplete HTTP request\"}");
        BridgeFree(buf);
        return;
    }

    char transferEncoding[64] = {0};
    if(get_http_header_value(buf, "Transfer-Encoding", transferEncoding, sizeof(transferEncoding)) != 0)
    {
        send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"Transfer-Encoding is not supported\"}");
        BridgeFree(buf);
        return;
    }

    char origin[256] = {0};
    if(!read_and_validate_origin(buf, origin, sizeof(origin)))
    {
        send_http_response(client, 403, "Forbidden", "application/json", "{\"error\":\"Origin must be loopback\"}");
        BridgeFree(buf);
        return;
    }

    char method[16] = {0};
    char path[256] = {0};
    if(sscanf(buf, "%15s %255s", method, path) != 2)
    {
        send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"bad request\"}");
        BridgeFree(buf);
        return;
    }
    char* query = strchr(path, '?');
    if(query)
        *query = '\0';

    bool mcpPath = strcmp(path, "/") == 0 || strcmp(path, "/mcp") == 0;
    bool rpcPath = strcmp(path, "/rpc") == 0;
    bool infoPath = strcmp(path, "/health") == 0 || strcmp(path, "/info") == 0;
    if(_stricmp(method, "OPTIONS") == 0 && (mcpPath || rpcPath || infoPath))
    {
        static const char* preflightHeaders =
            "Allow: POST, OPTIONS\r\n"
            "Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n"
            "Access-Control-Allow-Headers: Content-Type, Accept, Mcp-Protocol-Version, Mcp-Session-Id\r\n"
            "Access-Control-Max-Age: 600\r\n";
        send_http_response_ex(client, 204, "No Content", "text/plain; charset=utf-8", "", 0,
            origin[0] ? origin : NULL, preflightHeaders);
    }
    else if(_stricmp(method, "GET") == 0 && infoPath)
    {
        send_instance_info_ex(client, origin[0] ? origin : NULL);
    }
    else if(_stricmp(method, "POST") == 0 && mcpPath)
    {
        if(!json_content_type(buf))
        {
            static const char* error = "{\"error\":\"Content-Type must be application/json\"}";
            send_http_response_ex(client, 415, "Unsupported Media Type", "application/json; charset=utf-8",
                error, strlen(error), origin[0] ? origin : NULL);
        }
        else
        {
            const char* body = contentLength > 0 ? buf + headerLen : NULL;
            handle_native_mcp_request(client, body, (size_t)contentLength, origin[0] ? origin : NULL);
        }
    }
    else if(_stricmp(method, "POST") == 0 && rpcPath)
    {
        const char* body = contentLength > 0 ? buf + headerLen : NULL;
        if(!body)
        {
            static const char* error = "{\"error\":\"missing json body\"}";
            send_http_response_ex(client, 400, "Bad Request", "application/json; charset=utf-8",
                error, strlen(error), origin[0] ? origin : NULL);
        }
        else
        {
            json_error_t error = {0};
            json_t* req = json_loadb(body, (size_t)contentLength, JSON_REJECT_DUPLICATES, &error);
            if(req)
            {
                char* outBuf = (char*)BridgeAlloc(HTTP_BUFFER_SIZE);
                if(outBuf)
                {
                    outBuf[0] = '\0';
                    process_request(req, outBuf, HTTP_BUFFER_SIZE);
                    const char* response = outBuf[0] ? outBuf : "{}";
                    send_http_response_ex(client, 200, "OK", "application/json; charset=utf-8",
                        response, strlen(response), origin[0] ? origin : NULL);
                    BridgeFree(outBuf);
                }
                else
                {
                    static const char* allocationError = "{\"error\":\"allocation failed\"}";
                    send_http_response_ex(client, 500, "Internal Server Error", "application/json; charset=utf-8",
                        allocationError, strlen(allocationError), origin[0] ? origin : NULL);
                }
                json_decref(req);
            }
            else
            {
                static const char* parseError = "{\"error\":\"invalid json\"}";
                send_http_response_ex(client, 400, "Bad Request", "application/json; charset=utf-8",
                    parseError, strlen(parseError), origin[0] ? origin : NULL);
            }
        }
    }
    else if(_stricmp(method, "GET") == 0 && mcpPath)
    {
        static const char* error = "{\"error\":\"SSE streams are not available in stateless mode\"}";
        send_http_response_ex(client, 405, "Method Not Allowed", "application/json; charset=utf-8",
            error, strlen(error), origin[0] ? origin : NULL, "Allow: POST, OPTIONS\r\n");
    }
    else
    {
        static const char* error = "{\"error\":\"not found\"}";
        send_http_response_ex(client, 404, "Not Found", "application/json; charset=utf-8",
            error, strlen(error), origin[0] ? origin : NULL);
    }

    BridgeFree(buf);
}

DWORD WINAPI http_client_thread(LPVOID param)
{
    http_client_context* context = (http_client_context*)param;
    DWORD startResult = WaitForSingleObject(context->startEvent, INFINITE);
    CloseHandle(context->startEvent);
    context->startEvent = NULL;
    SOCKET client = context->client;
    if(startResult == WAIT_OBJECT_0)
        handle_http_client(client);
    AcquireSRWLockExclusive(&g_httpClientsLock);
    if(context->client != INVALID_SOCKET)
    {
        shutdown(context->client, SD_BOTH);
        closesocket(context->client);
        context->client = INVALID_SOCKET;
    }
    ReleaseSRWLockExclusive(&g_httpClientsLock);
    return 0;
}

static bool start_http_client(SOCKET client)
{
    int timeout = HTTP_CLIENT_IO_TIMEOUT_MS;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    setsockopt(client, SOL_SOCKET, SO_SNDTIMEO, (const char*)&timeout, sizeof(timeout));

    AcquireSRWLockShared(&g_httpClientsLock);
    bool atCapacity = http_client_count_locked() >= HTTP_MAX_CLIENTS;
    ReleaseSRWLockShared(&g_httpClientsLock);
    if(atCapacity)
        return false;

    http_client_context* context = (http_client_context*)HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(http_client_context));
    if(!context)
        return false;
    context->client = client;
    context->startEvent = CreateEventA(NULL, TRUE, FALSE, NULL);
    if(!context->startEvent)
    {
        HeapFree(GetProcessHeap(), 0, context);
        return false;
    }
    context->thread = CreateThread(NULL, 0, http_client_thread, context, 0, NULL);
    if(!context->thread)
    {
        CloseHandle(context->startEvent);
        HeapFree(GetProcessHeap(), 0, context);
        return false;
    }

    AcquireSRWLockExclusive(&g_httpClientsLock);
    context->next = g_httpClients;
    g_httpClients = context;
    ReleaseSRWLockExclusive(&g_httpClientsLock);
    SetEvent(context->startEvent);
    return true;
}

bool bind_http_socket(SOCKET listenSocket, unsigned short* outPort)
{
    sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);

    for(unsigned short port = HTTP_PORT_START; port <= HTTP_PORT_END; port++)
    {
        addr.sin_port = htons(port);
        if(bind(listenSocket, (sockaddr*)&addr, sizeof(addr)) == 0)
        {
            *outPort = port;
            return true;
        }
    }
    return false;
}

DWORD WINAPI http_thread(LPVOID param)
{
    (void)param;

    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
    {
        log_msg("[MCP Bridge] WSAStartup failed");
        signal_http_start(false);
        return 0;
    }
    InterlockedExchange(&g_httpWsaActive, 1);

    if(!listener_admission_begin_publish(&g_httpAdmission))
    {
        WSACleanup();
        InterlockedExchange(&g_httpWsaActive, 0);
        signal_http_start(false);
        return 0;
    }

    SOCKET listenSocket = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(listenSocket == INVALID_SOCKET)
    {
        log_msg("[MCP Bridge] Failed to create HTTP socket");
        listener_admission_cancel_publish(&g_httpAdmission);
        WSACleanup();
        InterlockedExchange(&g_httpWsaActive, 0);
        signal_http_start(false);
        return 0;
    }

    unsigned short port = 0;
    if(!bind_http_socket(listenSocket, &port) || listen(listenSocket, SOMAXCONN) != 0)
    {
        log_msg("[MCP Bridge] Failed to bind HTTP server on %s:%u-%u", HTTP_HOST, HTTP_PORT_START, HTTP_PORT_END);
        closesocket(listenSocket);
        listener_admission_cancel_publish(&g_httpAdmission);
        WSACleanup();
        InterlockedExchange(&g_httpWsaActive, 0);
        signal_http_start(false);
        return 0;
    }

    if(!InterlockedCompareExchange(&g_running, 0, 0))
    {
        closesocket(listenSocket);
        listener_admission_cancel_publish(&g_httpAdmission);
        WSACleanup();
        InterlockedExchange(&g_httpWsaActive, 0);
        signal_http_start(false);
        return 0;
    }

    http_listener_metadata metadata = {port};
    if(!listener_admission_finish_publish(&g_httpAdmission, listenSocket,
        InterlockedCompareExchange(&g_running, 0, 0) != 0,
        publish_http_listener_metadata, &metadata))
    {
        WSACleanup();
        InterlockedExchange(&g_httpWsaActive, 0);
        signal_http_start(false);
        return 0;
    }
    log_msg("[MCP Bridge] HTTP server listening on http://%s:%u", HTTP_HOST, (unsigned int)g_httpPort);
    signal_http_start(true);

    while(InterlockedCompareExchange(&g_running, 0, 0))
    {
        fd_set readSet;
        FD_ZERO(&readSet);
        FD_SET(listenSocket, &readSet);
        timeval timeout = {0};
        timeout.tv_usec = 200000;
        int selected = select(0, &readSet, NULL, NULL, &timeout);
        reap_http_clients(false, 0);
        if(selected == SOCKET_ERROR)
        {
            if(InterlockedCompareExchange(&g_running, 0, 0))
                Sleep(50);
            continue;
        }
        if(selected == 0 || !FD_ISSET(listenSocket, &readSet))
            continue;

        SOCKET client = accept(listenSocket, NULL, NULL);
        if(client == INVALID_SOCKET)
            continue;
        if(!InterlockedCompareExchange(&g_running, 0, 0) || !start_http_client(client))
        {
            if(InterlockedCompareExchange(&g_running, 0, 0))
                send_http_response(client, 503, "Service Unavailable", "application/json", "{\"error\":\"HTTP worker capacity reached\"}");
            shutdown(client, SD_BOTH);
            closesocket(client);
        }
    }

    listener_admission_close_if(&g_httpAdmission, listenSocket);
    interrupt_http_clients();
    bool workersStopped = reap_http_clients(false, 0);
    if(!workersStopped)
        log_msg("[MCP Bridge] Active HTTP workers are draining under the plugin module lifetime guard");

    delete_instance_file();
    if(workersStopped)
    {
        WSACleanup();
        InterlockedExchange(&g_httpWsaActive, 0);
    }
    return 0;
}
