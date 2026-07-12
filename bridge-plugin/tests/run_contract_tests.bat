@echo off
setlocal
set "SCRIPT_DIR=%~dp0"
set "PLUGIN_DIR=%SCRIPT_DIR%.."
set "ROOT_DIR=%PLUGIN_DIR%\.."
for %%I in ("%ROOT_DIR%") do set "ROOT_DIR=%%~fI"
set "OUT_DIR=%ROOT_DIR%\build\tests"
if not exist "%OUT_DIR%" mkdir "%OUT_DIR%"

cl.exe /nologo /EHsc /O2 /utf-8 ^
    /I"%PLUGIN_DIR%\include" ^
    "%SCRIPT_DIR%socket_owner_handoff.cpp" ^
    "%PLUGIN_DIR%\src\transport\socket_owner.cpp" ^
    "%PLUGIN_DIR%\src\transport\owned_socket_io.cpp" ^
    Ws2_32.lib Iphlpapi.lib ^
    /Fe:"%OUT_DIR%\socket_owner_handoff.exe"
if errorlevel 1 exit /b %errorlevel%

"%OUT_DIR%\socket_owner_handoff.exe"
if errorlevel 1 exit /b %errorlevel%

cl.exe /nologo /EHsc /O2 /utf-8 ^
    /I"%PLUGIN_DIR%\include" ^
    "%SCRIPT_DIR%lifecycle_timing.cpp" ^
    "%PLUGIN_DIR%\src\common\broker_action_gate.cpp" ^
    "%PLUGIN_DIR%\src\common\broker_action_transactions.cpp" ^
    "%PLUGIN_DIR%\src\common\deadline_cleanup.cpp" ^
    "%PLUGIN_DIR%\src\common\emergency_handle.cpp" ^
    "%PLUGIN_DIR%\src\common\lifecycle_gate.cpp" ^
    "%PLUGIN_DIR%\src\common\listener_admission.cpp" ^
    "%PLUGIN_DIR%\src\common\owned_handle.cpp" ^
    "%PLUGIN_DIR%\src\common\owned_listener.cpp" ^
    Ws2_32.lib ^
    /Fe:"%OUT_DIR%\lifecycle_timing.exe"
if errorlevel 1 exit /b %errorlevel%
"%OUT_DIR%\lifecycle_timing.exe"
if errorlevel 1 exit /b %errorlevel%

cl.exe /nologo /EHsc /O2 /LD /utf-8 ^
    /I"%PLUGIN_DIR%\include" ^
    "%SCRIPT_DIR%deferred_unload_fixture.cpp" ^
    "%PLUGIN_DIR%\src\common\deferred_cleanup.cpp" ^
    "%PLUGIN_DIR%\src\common\module_lifetime.cpp" ^
    Ws2_32.lib ^
    /Fe:"%OUT_DIR%\deferred_unload_fixture.dll"
if errorlevel 1 exit /b %errorlevel%
cl.exe /nologo /EHsc /O2 /utf-8 ^
    "%SCRIPT_DIR%deferred_unload_host.cpp" ^
    Ws2_32.lib ^
    /Fe:"%OUT_DIR%\deferred_unload_host.exe"
if errorlevel 1 exit /b %errorlevel%
"%OUT_DIR%\deferred_unload_host.exe" "%OUT_DIR%\deferred_unload_fixture.dll"
if errorlevel 1 exit /b %errorlevel%
echo [OK] C++ lifecycle contract harnesses passed
endlocal
