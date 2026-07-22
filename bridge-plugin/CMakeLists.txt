cmake_minimum_required(VERSION 3.21)

project(x64dbg_mcp_bridge VERSION 1.0.0 LANGUAGES CXX)

if(NOT WIN32)
    message(FATAL_ERROR "mcp_bridge is a Windows-only x64dbg plugin")
endif()

if(NOT MSVC)
    message(FATAL_ERROR "mcp_bridge must be built with the Visual Studio C++ toolchain")
endif()

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
    message(FATAL_ERROR "mcp_bridge must be configured for x64 (use -A x64)")
endif()

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

get_filename_component(REPO_ROOT "${CMAKE_CURRENT_SOURCE_DIR}/.." ABSOLUTE)
set(PLUGINSDK_DIR "${REPO_ROOT}/pluginsdk")
set(DIST_DIR "${REPO_ROOT}/build")
set(INTERMEDIATE_DIR "${CMAKE_BINARY_DIR}/intermediate")

set(X64DBG_LIBRARY "${PLUGINSDK_DIR}/x64dbg.lib")
set(X64BRIDGE_LIBRARY "${PLUGINSDK_DIR}/x64bridge.lib")
set(JANSSON_LIBRARY "${PLUGINSDK_DIR}/jansson/jansson_x64.lib")

foreach(REQUIRED_FILE IN ITEMS
    "${X64DBG_LIBRARY}"
    "${X64BRIDGE_LIBRARY}"
    "${JANSSON_LIBRARY}"
)
    if(NOT EXISTS "${REQUIRED_FILE}")
        message(FATAL_ERROR "Required vendored SDK file is missing: ${REQUIRED_FILE}")
    endif()
endforeach()

set(MCP_BRIDGE_SOURCES
    src/plugin.cpp
    src/dispatch.cpp

    src/common/util.cpp
    src/common/deadline_cleanup.cpp
    src/common/deferred_cleanup.cpp
    src/common/lifecycle_gate.cpp
    src/common/listener_admission.cpp
    src/common/module_lifetime.cpp
    src/common/owned_listener.cpp

    src/transport/http_server.cpp
    src/transport/instance_file.cpp

    src/mcp/mcp_server.cpp
    src/mcp/tool_definitions.cpp

    src/agent/agent_runtime.cpp
    src/agent/state_tools.cpp
    src/agent/query_tools.cpp
    src/agent/examine_tools.cpp
    src/agent/movement_tools.cpp
    src/agent/modify_tools.cpp
    src/agent/analysis_tools.cpp
    src/agent/discover_tools.cpp

    src/commands/memory.cpp
    src/commands/registers.cpp
    src/commands/debug.cpp
    src/commands/disasm.cpp
    src/commands/breakpoints.cpp
    src/commands/modules.cpp
    src/commands/symbols.cpp
    src/commands/metadata.cpp
    src/commands/threads.cpp
    src/commands/raw.cpp
)

function(configure_native_target TARGET_NAME)
    target_include_directories(${TARGET_NAME} PRIVATE
        "${CMAKE_CURRENT_SOURCE_DIR}/include"
        "${PLUGINSDK_DIR}"
        "${PLUGINSDK_DIR}/jansson"
        "${PLUGINSDK_DIR}/lz4"
        "${PLUGINSDK_DIR}/XEDParse"
    )
    target_compile_definitions(${TARGET_NAME} PRIVATE _CRT_SECURE_NO_WARNINGS)
    target_compile_options(${TARGET_NAME} PRIVATE /utf-8)
    set_target_properties(${TARGET_NAME} PROPERTIES
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL"
    )
endfunction()

function(set_runtime_output_directory TARGET_NAME OUTPUT_DIRECTORY)
    set_target_properties(${TARGET_NAME} PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${OUTPUT_DIRECTORY}"
    )
    foreach(CONFIG IN ITEMS Debug Release RelWithDebInfo MinSizeRel)
        string(TOUPPER "${CONFIG}" CONFIG_UPPER)
        set_target_properties(${TARGET_NAME} PROPERTIES
            "RUNTIME_OUTPUT_DIRECTORY_${CONFIG_UPPER}" "${OUTPUT_DIRECTORY}"
        )
    endforeach()
endfunction()

add_library(mcp_bridge SHARED ${MCP_BRIDGE_SOURCES})
source_group(TREE "${CMAKE_CURRENT_SOURCE_DIR}" FILES ${MCP_BRIDGE_SOURCES})
configure_native_target(mcp_bridge)
target_compile_definitions(mcp_bridge PRIVATE BUILD_BRIDGE)
target_link_libraries(mcp_bridge PRIVATE
    "${X64DBG_LIBRARY}"
    "${X64BRIDGE_LIBRARY}"
    "${JANSSON_LIBRARY}"
    Ws2_32.lib
    User32.lib
)
set_runtime_output_directory(mcp_bridge "${DIST_DIR}")
set_target_properties(mcp_bridge PROPERTIES
    PREFIX ""
    OUTPUT_NAME "mcp_bridge"
    SUFFIX ".dp64"
    ARCHIVE_OUTPUT_DIRECTORY "${INTERMEDIATE_DIR}"
    PDB_OUTPUT_DIRECTORY "${INTERMEDIATE_DIR}"
)
foreach(CONFIG IN ITEMS Debug Release RelWithDebInfo MinSizeRel)
    string(TOUPPER "${CONFIG}" CONFIG_UPPER)
    set_target_properties(mcp_bridge PROPERTIES
        "ARCHIVE_OUTPUT_DIRECTORY_${CONFIG_UPPER}" "${INTERMEDIATE_DIR}"
        "PDB_OUTPUT_DIRECTORY_${CONFIG_UPPER}" "${INTERMEDIATE_DIR}"
    )
endforeach()

option(MCP_BUILD_CONTRACT_TESTS "Build the native MCP protocol contract test" OFF)

if(MCP_BUILD_CONTRACT_TESTS)
    enable_testing()

    set(NATIVE_MCP_CONTRACT_SOURCES
        tests/native_mcp_contract.cpp
        src/mcp/mcp_server.cpp
        src/mcp/tool_definitions.cpp
        src/agent/agent_runtime.cpp
    )

    add_executable(native_mcp_contract ${NATIVE_MCP_CONTRACT_SOURCES})
    source_group(TREE "${CMAKE_CURRENT_SOURCE_DIR}" FILES ${NATIVE_MCP_CONTRACT_SOURCES})
    configure_native_target(native_mcp_contract)
    target_link_libraries(native_mcp_contract PRIVATE "${JANSSON_LIBRARY}")
    set_runtime_output_directory(native_mcp_contract "${DIST_DIR}/tests")

    add_test(NAME native_mcp_contract COMMAND native_mcp_contract)
endif()
