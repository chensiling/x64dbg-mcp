@echo off
setlocal EnableExtensions

for %%I in ("%~dp0.") do set "SOURCE_DIR=%%~fI"
for %%I in ("%SOURCE_DIR%\..") do set "REPO_ROOT=%%~fI"

set "BUILD_DIR=%REPO_ROOT%\build\native-cmake"
set "GENERATOR=Visual Studio 17 2022"

where cmake.exe >nul 2>&1
if errorlevel 1 (
    echo [FAIL] cmake.exe was not found. Install Visual Studio 2022 with Desktop development with C++.
    exit /b 1
)

echo [1/2] Configuring mcp_bridge for Release x64...
cmake.exe ^
    -S "%SOURCE_DIR%" ^
    -B "%BUILD_DIR%" ^
    -G "%GENERATOR%" ^
    -A x64 ^
    -DMCP_BUILD_CONTRACT_TESTS=OFF
if errorlevel 1 goto :configure_failed

echo [2/2] Building mcp_bridge...
cmake.exe --build "%BUILD_DIR%" --config Release --target mcp_bridge --parallel
if errorlevel 1 goto :build_failed

echo [OK] Plugin built: %REPO_ROOT%\build\mcp_bridge.dp64
exit /b 0

:configure_failed
set "EXIT_CODE=%ERRORLEVEL%"
echo [FAIL] CMake configuration failed with exit code %EXIT_CODE%.
exit /b %EXIT_CODE%

:build_failed
set "EXIT_CODE=%ERRORLEVEL%"
echo [FAIL] Plugin build failed with exit code %EXIT_CODE%.
exit /b %EXIT_CODE%
