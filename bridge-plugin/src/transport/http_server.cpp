#include "bridge_plugin.h"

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
            return true;
        if(!target)
            return false;

        DWORD wait = 0;
        if(waitForAll)
        {
            if(waitIndefinitely)
                wait = INFINITE;
            else
            {
                ULONGLONG now = GetTickCount64();
                if(now >= deadline)
                    return false;
                wait = (DWORD)(deadline - now);
            }
        }
        if(WaitForSingleObject(target->thread, wait) != WAIT_OBJECT_0)
            return false;
        if(remove_http_client_context(target))
        {
            CloseHandle(target->thread);
            HeapFree(GetProcessHeap(), 0, target);
        }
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
    char header[512];
    int bodyLen = (int)strlen(body);
    int headerLen = snprintf(header, sizeof(header),
        "HTTP/1.1 %d %s\r\n"
        "Content-Type: %s\r\n"
        "Content-Length: %d\r\n"
        "Connection: close\r\n"
        "\r\n",
        status, reason, contentType ? contentType : "application/json", bodyLen);
    if(headerLen > 0)
        send_all(client, header, headerLen);
    if(bodyLen > 0)
        send_all(client, body, bodyLen);
}

int get_http_content_length(const char* headers)
{
    const char* p = headers;
    while(p && *p)
    {
        const char* lineEnd = strstr(p, "\r\n");
        size_t lineLen = lineEnd ? (size_t)(lineEnd - p) : strlen(p);
        if(lineLen >= 15 && _strnicmp(p, "Content-Length:", 15) == 0)
            return atoi(p + 15);
        if(!lineEnd)
            break;
        p = lineEnd + 2;
    }
    return 0;
}

void send_instance_info(SOCKET client)
{
    listener_admission_run_metadata(&g_httpAdmission, write_http_instance_metadata, NULL);
    json_t* info = build_instance_info_json();
    char* body = json_dumps(info, JSON_COMPACT);
    json_decref(info);
    if(body)
    {
        send_http_response(client, 200, "OK", "application/json", body);
        free(body);
    }
    else
    {
        send_http_response(client, 500, "Internal Server Error", "application/json", "{\"error\":\"failed to build info\"}");
    }
}

void handle_http_client(SOCKET client)
{
    char* buf = (char*)BridgeAlloc(HTTP_BUFFER_SIZE);
    char* out_buf = (char*)BridgeAlloc(HTTP_BUFFER_SIZE);
    if(!buf || !out_buf)
    {
        if(buf) BridgeFree(buf);
        if(out_buf) BridgeFree(out_buf);
        send_http_response(client, 500, "Internal Server Error", "application/json", "{\"error\":\"allocation failed\"}");
        return;
    }
    buf[0] = '\0';
    out_buf[0] = '\0';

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
            if(contentLength < 0 || contentLength > HTTP_BUFFER_SIZE - headerLen - 1)
            {
                send_http_response(client, 413, "Payload Too Large", "application/json", "{\"error\":\"request body too large\"}");
                BridgeFree(buf);
                BridgeFree(out_buf);
                return;
            }
            if(contentLength == 0 || total >= headerLen + contentLength)
                break;
        }
    }

    char method[16] = {0};
    char path[256] = {0};
    if(sscanf(buf, "%15s %255s", method, path) != 2)
    {
        send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"bad request\"}");
        BridgeFree(buf);
        BridgeFree(out_buf);
        return;
    }

    if(_stricmp(method, "GET") == 0 && (strcmp(path, "/health") == 0 || strcmp(path, "/info") == 0))
    {
        send_instance_info(client);
    }
    else if(_stricmp(method, "POST") == 0 && strcmp(path, "/rpc") == 0)
    {
        char* body = headerLen > 0 ? buf + headerLen : NULL;
        if(!body || contentLength <= 0)
        {
            send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"missing json body\"}");
        }
        else
        {
            body[contentLength] = '\0';
            json_error_t error;
            json_t* req = json_loads(body, 0, &error);
            if(req)
            {
                process_request(req, out_buf, HTTP_BUFFER_SIZE);
                json_decref(req);
                send_http_response(client, 200, "OK", "application/json", out_buf[0] ? out_buf : "{}");
            }
            else
            {
                send_http_response(client, 400, "Bad Request", "application/json", "{\"error\":\"invalid json\"}");
            }
        }
    }
    else
    {
        send_http_response(client, 404, "Not Found", "application/json", "{\"error\":\"not found\"}");
    }

    BridgeFree(buf);
    BridgeFree(out_buf);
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
