#include "socket_owner.h"
#include <iphlpapi.h>

connected_socket_owner_result get_connected_server_pid(SOCKET socket, DWORD* outPid)
{
    if(socket == INVALID_SOCKET || !outPid)
        return CONNECTED_SOCKET_OWNER_QUERY_FAILED;
    *outPid = 0;

    sockaddr_in local = {0};
    sockaddr_in peer = {0};
    int localSize = sizeof(local);
    int peerSize = sizeof(peer);
    if(getsockname(socket, (sockaddr*)&local, &localSize) != 0 ||
        getpeername(socket, (sockaddr*)&peer, &peerSize) != 0 ||
        local.sin_family != AF_INET || peer.sin_family != AF_INET)
    {
        return CONNECTED_SOCKET_OWNER_QUERY_FAILED;
    }

    ULONG size = 0;
    DWORD status = GetExtendedTcpTable(NULL, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if(status != ERROR_INSUFFICIENT_BUFFER || size == 0)
        return CONNECTED_SOCKET_OWNER_QUERY_FAILED;
    MIB_TCPTABLE_OWNER_PID* table = (MIB_TCPTABLE_OWNER_PID*)HeapAlloc(GetProcessHeap(), 0, size);
    if(!table)
        return CONNECTED_SOCKET_OWNER_QUERY_FAILED;
    status = GetExtendedTcpTable(table, &size, FALSE, AF_INET, TCP_TABLE_OWNER_PID_ALL, 0);
    if(status != NO_ERROR)
    {
        HeapFree(GetProcessHeap(), 0, table);
        return CONNECTED_SOCKET_OWNER_QUERY_FAILED;
    }

    connected_socket_owner_result result = CONNECTED_SOCKET_OWNER_NOT_FOUND;
    for(DWORD i = 0; i < table->dwNumEntries; i++)
    {
        const MIB_TCPROW_OWNER_PID* row = &table->table[i];
        if(row->dwState == MIB_TCP_STATE_ESTAB &&
            row->dwLocalAddr == peer.sin_addr.s_addr &&
            (u_short)row->dwLocalPort == peer.sin_port &&
            row->dwRemoteAddr == local.sin_addr.s_addr &&
            (u_short)row->dwRemotePort == local.sin_port)
        {
            *outPid = row->dwOwningPid;
            result = CONNECTED_SOCKET_OWNER_MATCHED;
            break;
        }
    }
    HeapFree(GetProcessHeap(), 0, table);
    return result;
}
