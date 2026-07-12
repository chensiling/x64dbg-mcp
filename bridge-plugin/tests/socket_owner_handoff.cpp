#include "owned_socket_io.h"
#include <stdio.h>
#include <stdlib.h>

static SOCKET create_listener(unsigned short requestedPort, unsigned short* outPort)
{
    SOCKET listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if(listener == INVALID_SOCKET)
        return INVALID_SOCKET;
    BOOL exclusive = TRUE;
    setsockopt(listener, SOL_SOCKET, SO_EXCLUSIVEADDRUSE, (const char*)&exclusive, sizeof(exclusive));
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(requestedPort);
    if(bind(listener, (sockaddr*)&address, sizeof(address)) != 0 || listen(listener, 1) != 0)
    {
        closesocket(listener);
        return INVALID_SOCKET;
    }
    int addressSize = sizeof(address);
    if(getsockname(listener, (sockaddr*)&address, &addressSize) != 0)
    {
        closesocket(listener);
        return INVALID_SOCKET;
    }
    *outPort = ntohs(address.sin_port);
    return listener;
}

static int foreign_listener(unsigned short port, const char* readyEventName)
{
    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 20;
    unsigned short actualPort = 0;
    SOCKET listener = create_listener(port, &actualPort);
    HANDLE ready = OpenEventA(EVENT_MODIFY_STATE, FALSE, readyEventName);
    if(listener == INVALID_SOCKET || !ready)
        return 21;
    SetEvent(ready);
    CloseHandle(ready);

    SOCKET client = accept(listener, NULL, NULL);
    if(client == INVALID_SOCKET)
        return 22;
    int timeout = 3000;
    setsockopt(client, SOL_SOCKET, SO_RCVTIMEO, (const char*)&timeout, sizeof(timeout));
    char byte = 0;
    int received = recv(client, &byte, 1, 0);
    closesocket(client);
    closesocket(listener);
    WSACleanup();
    return received == 0 ? 0 : 23;
}

int main(int argc, char** argv)
{
    if(argc == 4 && strcmp(argv[1], "--foreign") == 0)
        return foreign_listener((unsigned short)strtoul(argv[2], NULL, 10), argv[3]);

    WSADATA wsa = {0};
    if(WSAStartup(MAKEWORD(2, 2), &wsa) != 0)
        return 1;
    unsigned short port = 0;
    SOCKET originalListener = create_listener(0, &port);
    if(originalListener == INVALID_SOCKET)
        return 2;

    char eventName[128] = {0};
    snprintf(eventName, sizeof(eventName), "Local\\x64dbg-mcp-handoff-%lu-%llu",
        GetCurrentProcessId(), (unsigned long long)GetTickCount64());
    HANDLE ready = CreateEventA(NULL, TRUE, FALSE, eventName);
    if(!ready)
        return 3;

    // This is the deterministic handoff point: the previously owned listener
    // releases the configured endpoint before a foreign process claims it.
    closesocket(originalListener);

    char executable[MAX_PATH] = {0};
    GetModuleFileNameA(NULL, executable, MAX_PATH);
    char command[2048] = {0};
    snprintf(command, sizeof(command), "\"%s\" --foreign %u \"%s\"", executable, (unsigned int)port, eventName);
    STARTUPINFOA startup = {0};
    PROCESS_INFORMATION process = {0};
    startup.cb = sizeof(startup);
    if(!CreateProcessA(NULL, command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &startup, &process))
        return 4;
    CloseHandle(process.hThread);
    if(WaitForSingleObject(ready, 3000) != WAIT_OBJECT_0)
        return 5;
    CloseHandle(ready);

    SOCKET client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in address = {0};
    address.sin_family = AF_INET;
    address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    address.sin_port = htons(port);
    if(client == INVALID_SOCKET || connect(client, (sockaddr*)&address, sizeof(address)) != 0)
        return 6;

    connected_socket_owner_result ownerResult = CONNECTED_SOCKET_OWNER_NOT_FOUND;
    DWORD connectedPid = 0;
    ULONGLONG deadline = GetTickCount64() + 2000;
    do
    {
        ownerResult = get_connected_server_pid(client, &connectedPid);
        if(ownerResult == CONNECTED_SOCKET_OWNER_MATCHED)
            break;
        Sleep(5);
    } while(GetTickCount64() < deadline);

    if(ownerResult != CONNECTED_SOCKET_OWNER_MATCHED || connectedPid != process.dwProcessId ||
        connectedPid == GetCurrentProcessId() || WaitForSingleObject(process.hProcess, 0) != WAIT_TIMEOUT)
    {
        return 7;
    }

    DWORD bytesSent = 99;
    bool sent = send_owned_socket_prefix(client, GetCurrentProcess(), GetCurrentProcessId(),
        "OWNER SECRET", 12, GetTickCount64() + 1000, &bytesSent);
    if(sent || bytesSent != 0)
        return 10;

    // The production send gate rejected the handoff. The foreign child exits
    // zero only when recv sees EOF before observing a single request byte.
    closesocket(client);
    if(WaitForSingleObject(process.hProcess, 3000) != WAIT_OBJECT_0)
        return 8;
    DWORD exitCode = 0;
    GetExitCodeProcess(process.hProcess, &exitCode);
    CloseHandle(process.hProcess);
    WSACleanup();
    if(exitCode != 0)
        return 9;
    puts("socket owner handoff: foreign listener received zero bytes");
    return 0;
}
