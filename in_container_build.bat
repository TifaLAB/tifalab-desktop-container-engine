@echo off
setlocal EnableDelayedExpansion
cd /d "%~dp0"

REM ===========================================================================
REM in_container_build.bat - Standalone Clean Isolated Build (Zero Leakage)
REM Zero dependency on any private/shared base-project library or hardcoded path.
REM
REM Usage:
REM   in_container_build.bat                  Isolated local venv build (default)
REM   in_container_build.bat --venv           Same as default
REM   in_container_build.bat --docker         Build inside a clean Docker container
REM   in_container_build.bat --check-only     Print resolved configuration and exit
REM
REM Optional environment variables:
REM   PYTHON               Python interpreter (default: python)
REM   TIFALAB_BUILD_VENV   Clean venv directory (default: <repo>\.build_container_venv)
REM   TIFALAB_OUT_BASE     Output root passed through to build_portable.bat / build.sh
REM ===========================================================================

set "APP_DIR=%~dp0"
if "%APP_DIR:~-1%"=="\" set "APP_DIR=%APP_DIR:~0,-1%"
set "ISO_MODE=venv"
set "CHECK_ONLY=0"

:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="--docker" (
  set "ISO_MODE=docker"
) else if /i "%~1"=="--venv" (
  set "ISO_MODE=venv"
) else if /i "%~1"=="--check-only" (
  set "CHECK_ONLY=1"
)
shift
goto :parse_args

:args_done
if not defined PYTHON set "PYTHON=python"
if not defined TIFALAB_BUILD_VENV set "TIFALAB_BUILD_VENV=%APP_DIR%\.build_container_venv"
set "VENV_ROOT=%TIFALAB_BUILD_VENV%"

echo [Container-Build] App: %APP_DIR%
echo [Container-Build] Isolation Mode: %ISO_MODE%
echo [Container-Build] Venv Root: %VENV_ROOT%

if "%CHECK_ONLY%"=="1" (
  echo [Container-Build] CHECK_ONLY=1 - exiting without running build.
  exit /b 0
)

if /i "%ISO_MODE%"=="docker" goto :docker_build

:venv_build
echo [Container-Build] Creating clean isolated venv: %VENV_ROOT%
if exist "%VENV_ROOT%" rmdir /s /q "%VENV_ROOT%"
"%PYTHON%" -m venv "%VENV_ROOT%"
if errorlevel 1 exit /b 1
set "VPY=%VENV_ROOT%\Scripts\python.exe"
"%VPY%" -m pip install --upgrade pip pyinstaller
if errorlevel 1 exit /b 1
"%VPY%" -m pip install -r "%APP_DIR%\requirements.txt"
if errorlevel 1 exit /b 1
"%VPY%" -c "import importlib.metadata as m; bad=[d.metadata['Name'] for d in m.distributions() if d.metadata['Name'].lower() in ('yt-dlp','curl-cffi','ultralytics','onnxruntime','opencv-python','sympy','mcp','fastmcp')]; print('Unexpected global/MCP packages found:', bad); raise SystemExit(1 if bad else 0)"
if errorlevel 1 exit /b 1
set "PYTHON=%VPY%"
set "TIFALAB_NO_PAUSE=1"
call "%APP_DIR%\build_portable.bat"
exit /b %ERRORLEVEL%

:docker_build
where docker >nul 2>nul
if errorlevel 1 (
  echo [Container-Build] ERROR: Docker CLI not found. Re-run with --venv.
  exit /b 1
)
set "DOCKER_OS="
for /f "delims=" %%i in ('docker info --format "{{.OSType}}" 2^>nul') do set "DOCKER_OS=%%i"
if "%DOCKER_OS%"=="" (
  echo [Container-Build] ERROR: Docker daemon is not running.
  exit /b 1
)
if /i "%DOCKER_OS%"=="windows" (
  docker run --rm -v "%APP_DIR%:/src" -w /src -e TIFALAB_NO_PAUSE=1 python:3.12-windowsservercore cmd /c "pip install pyinstaller && pip install -r requirements.txt && call build_portable.bat"
  exit /b %ERRORLEVEL%
)
docker run --rm -v "%APP_DIR%:/src" -w /src python:3.12-slim bash -c "apt-get update -qq && apt-get install -y -qq binutils >/dev/null && pip install -q pyinstaller && pip install -q -r requirements.txt && ./build.sh --platform linux --portable"
exit /b %ERRORLEVEL%
