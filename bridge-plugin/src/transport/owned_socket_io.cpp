#include "owned_socket_io.h"

static bool retained_process_matches(HANDLE process, DWORD expectedPid)
{
    return process && expectedPid && GetProcessId(process) == expectedPid &&
        WaitForSingleObject(process, 0) == WAIT_TIMEOUT;
}

static bool wait_writable(SOCKET socket, ULONGLONG deadline)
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
    FD_SET(socket, &sockets);
    return select(0, NULL, &sockets, NULL, &timeout) == 1 && FD_ISSET(socket, &sockets);
}

bool send_owned_socket_prefix(SOCKET socket, HANDLE retainedProcess, DWORD expectedPid,
    const char* data, int length, ULONGLONG deadline, DWORD* outBytesSent)
{
    if(outBytesSent)
        *outBytesSent = 0;
    if(socket == INVALID_SOCKET || !data || length < 0 || !outBytesSent ||
        !retained_process_matches(retainedProcess, expectedPid))
    {
        return false;
    }

    DWORD connectedPid = 0;
    for(;;)
    {
        connected_socket_owner_result result = get_connected_server_pid(socket, &connectedPid);
        if(result == CONNECTED_SOCKET_OWNER_MATCHED)
            break;
        if(result == CONNECTED_SOCKET_OWNER_QUERY_FAILED || GetTickCount64() >= deadline)
            return false;
        Sleep(5);
    }
    if(connectedPid != expectedPid || !retained_process_matches(retainedProcess, expectedPid))
        return false;

    while(*outBytesSent < (DWORD)length)
    {
        if(!wait_writable(socket, deadline) || !retained_process_matches(retainedProcess, expectedPid))
            return false;
        int sent = send(socket, data + *outBytesSent, length - (int)*outBytesSent, 0);
        if(sent > 0)
        {
            *outBytesSent += (DWORD)sent;
            continue;
        }
        if(sent == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
            continue;
        return false;
    }
    return true;
}
