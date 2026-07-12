@echo off
REM Build script for the x64dbg MCP Bridge Plugin
REM Run from: "Developer Command Prompt for VS" or "vcvarsall.bat x64"

setlocal

set "SCRIPT_DIR=%~dp0"
set "ROOT_DIR=%SCRIPT_DIR%.."
for %%I in ("%ROOT_DIR%") do set "ROOT_DIR=%%~fI"

set "PLUGIN_NAME=mcp_bridge"
set "PLUGINSDK=%ROOT_DIR%\pluginsdk"
set "OUT_DIR=%ROOT_DIR%\build"
set "INTERMEDIATE_DIR=%OUT_DIR%\intermediate"
set "PACKAGE_DIR=%OUT_DIR%\x64dbg-mcp"
set "MCP_SERVER_DIR=%ROOT_DIR%\mcp-server"

if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"
if exist "%INTERMEDIATE_DIR%" rmdir /S /Q "%INTERMEDIATE_DIR%" 2>nul
if not exist "%INTERMEDIATE_DIR%" mkdir "%INTERMEDIATE_DIR%"

echo Building x64 plugin...

cl.exe /nologo /O2 /MD /LD /EHsc ^
    /I"%SCRIPT_DIR%include" /I"%PLUGINSDK%" /I"%PLUGINSDK%\jansson" /I"%PLUGINSDK%\lz4" /I"%PLUGINSDK%\XEDParse" ^
    /utf-8 /DBUILD_BRIDGE /D_CRT_SECURE_NO_WARNINGS /D_WIN64 ^
    /Fo"%INTERMEDIATE_DIR%\\" ^
    /Fe:"%OUT_DIR%\%PLUGIN_NAME%.dp64" ^
    "%SCRIPT_DIR%src\plugin.cpp" ^
    "%SCRIPT_DIR%src\dispatch.cpp" ^
    "%SCRIPT_DIR%src\common\util.cpp" ^
    "%SCRIPT_DIR%src\common\broker_action_gate.cpp" ^
    "%SCRIPT_DIR%src\common\broker_action_transactions.cpp" ^
    "%SCRIPT_DIR%src\common\deadline_cleanup.cpp" ^
    "%SCRIPT_DIR%src\common\deferred_cleanup.cpp" ^
    "%SCRIPT_DIR%src\common\emergency_handle.cpp" ^
    "%SCRIPT_DIR%src\common\lifecycle_gate.cpp" ^
    "%SCRIPT_DIR%src\common\listener_admission.cpp" ^
    "%SCRIPT_DIR%src\common\module_lifetime.cpp" ^
    "%SCRIPT_DIR%src\common\owned_handle.cpp" ^
    "%SCRIPT_DIR%src\common\owned_listener.cpp" ^
    "%SCRIPT_DIR%src\transport\http_server.cpp" ^
    "%SCRIPT_DIR%src\transport\broker.cpp" ^
    "%SCRIPT_DIR%src\transport\socket_owner.cpp" ^
    "%SCRIPT_DIR%src\transport\owned_socket_io.cpp" ^
    "%SCRIPT_DIR%src\transport\instance_file.cpp" ^
    "%SCRIPT_DIR%src\commands\memory.cpp" ^
    "%SCRIPT_DIR%src\commands\registers.cpp" ^
    "%SCRIPT_DIR%src\commands\debug.cpp" ^
    "%SCRIPT_DIR%src\commands\disasm.cpp" ^
    "%SCRIPT_DIR%src\commands\breakpoints.cpp" ^
    "%SCRIPT_DIR%src\commands\modules.cpp" ^
    "%SCRIPT_DIR%src\commands\symbols.cpp" ^
    "%SCRIPT_DIR%src\commands\metadata.cpp" ^
    "%SCRIPT_DIR%src\commands\threads.cpp" ^
    "%SCRIPT_DIR%src\commands\raw.cpp" ^
    "%PLUGINSDK%\x64dbg.lib" ^
    "%PLUGINSDK%\x64bridge.lib" ^
    "%PLUGINSDK%\jansson\jansson_x64.lib" ^
    Ws2_32.lib ^
    User32.lib ^
    Bcrypt.lib ^
    Iphlpapi.lib ^
    /link /NODEFAULTLIB:libcmt /IMPLIB:"%INTERMEDIATE_DIR%\%PLUGIN_NAME%.lib" /PDB:"%INTERMEDIATE_DIR%\%PLUGIN_NAME%.pdb"

if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Build failed. Error code: %ERRORLEVEL%
    exit /b %ERRORLEVEL%
)

echo Cleaning build intermediates...
del /Q "%OUT_DIR%\%PLUGIN_NAME%.exp" 2>nul
del /Q "%OUT_DIR%\%PLUGIN_NAME%.lib" 2>nul
del /Q "%OUT_DIR%\%PLUGIN_NAME%.pdb" 2>nul
del /Q "%OUT_DIR%\%PLUGIN_NAME%.ilk" 2>nul
del /Q "%OUT_DIR%\*.obj" 2>nul
rmdir /S /Q "%INTERMEDIATE_DIR%" 2>nul

echo Assembling x64dbg-mcp package...

if not exist "%PACKAGE_DIR%" mkdir "%PACKAGE_DIR%"
rmdir /S /Q "%PACKAGE_DIR%\__pycache__" 2>nul
rmdir /S /Q "%PACKAGE_DIR%\agent_tools" 2>nul
if not exist "%PACKAGE_DIR%\web" mkdir "%PACKAGE_DIR%\web"
if not exist "%PACKAGE_DIR%\agent_tools" mkdir "%PACKAGE_DIR%\agent_tools"

del /Q "%PACKAGE_DIR%\tool_registry.py" 2>nul
del /Q "%PACKAGE_DIR%\agent_tools.py" 2>nul

copy /Y "%MCP_SERVER_DIR%\server.py" "%PACKAGE_DIR%\server.py" >nul
copy /Y "%MCP_SERVER_DIR%\bridge_client.py" "%PACKAGE_DIR%\bridge_client.py" >nul
copy /Y "%MCP_SERVER_DIR%\bridge_commands.py" "%PACKAGE_DIR%\bridge_commands.py" >nul
copy /Y "%MCP_SERVER_DIR%\agent_tools\*.py" "%PACKAGE_DIR%\agent_tools\" >nul
copy /Y "%MCP_SERVER_DIR%\requirements.txt" "%PACKAGE_DIR%\requirements.txt" >nul
copy /Y "%MCP_SERVER_DIR%\config.json" "%PACKAGE_DIR%\config.json" >nul
copy /Y "%MCP_SERVER_DIR%\web\health.html" "%PACKAGE_DIR%\web\health.html" >nul
rmdir /S /Q "%PACKAGE_DIR%\__pycache__" 2>nul
rmdir /S /Q "%PACKAGE_DIR%\agent_tools\__pycache__" 2>nul

if %ERRORLEVEL% NEQ 0 (
    echo [FAIL] Package assembly failed. Error code: %ERRORLEVEL%
    exit /b %ERRORLEVEL%
)

echo [OK] Plugin built: %OUT_DIR%\%PLUGIN_NAME%.dp64
echo [OK] Package assembled: %PACKAGE_DIR%

endlocal
