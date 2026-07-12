#ifndef MCP_BRIDGE_SOCKET_OWNER_H
#define MCP_BRIDGE_SOCKET_OWNER_H

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#include <winsock2.h>
#include <Windows.h>

enum connected_socket_owner_result
{
    CONNECTED_SOCKET_OWNER_MATCHED,
    CONNECTED_SOCKET_OWNER_NOT_FOUND,
    CONNECTED_SOCKET_OWNER_QUERY_FAILED,
};

connected_socket_owner_result get_connected_server_pid(SOCKET socket, DWORD* outPid);

#endif
