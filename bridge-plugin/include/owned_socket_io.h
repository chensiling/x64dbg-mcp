#ifndef MCP_BRIDGE_OWNED_SOCKET_IO_H
#define MCP_BRIDGE_OWNED_SOCKET_IO_H

#include "socket_owner.h"

bool send_owned_socket_prefix(SOCKET socket, HANDLE retainedProcess, DWORD expectedPid,
    const char* data, int length, ULONGLONG deadline, DWORD* outBytesSent);

#endif
