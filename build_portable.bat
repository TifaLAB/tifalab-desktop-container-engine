@echo off
setlocal enabledelayedexpansion
cd /d "%~dp0"

REM ===========================================================================
REM build_portable.bat - Standalone Windows Portable Builder
REM Zero dependency on any private/shared base-project library or hardcoded path.
REM
REM Usage:
REM   build_portable.bat                  Build portable EXE + ZIP into dist_packages\
REM   build_portable.bat --container      Build inside a clean isolated venv (calls in_container_build.bat)
REM   build_portable.bat --check-only     Validate paths/prerequisites without running PyInstaller
REM
REM Optional environment variables:
REM   PYTHON              Python executable (default: python)
REM   TIFALAB_OUT_BASE    Output root folder (default: <repo>\dist_packages)
REM   CSC                 Path to .NET Framework csc.exe (auto-detected via %SystemRoot%)
REM   TIFALAB_SIGN_SCRIPT Optional PowerShell script to Authenticode-sign output EXEs
REM   TIFALAB_NO_PAUSE    Set to 1 for non-interactive CI/automation
REM ===========================================================================

if /i "%~1"=="--container" goto :run_container
if /i "%~1"=="--in-container" goto :run_container

set "ROOT=%~dp0"
set "APP_NAME=TifaLAB_Container_Engine"
set "VER=v_1.0_000"
if exist "%ROOT%version.txt" set /p VER=<"%ROOT%version.txt"
set "VER=%VER: =%"

if not defined PYTHON set "PYTHON=python"
if not defined TIFALAB_OUT_BASE set "TIFALAB_OUT_BASE=%ROOT%dist_packages"
set "OUT_BASE=%TIFALAB_OUT_BASE%\%APP_NAME%_Portable\%VER%"
set "PORTABLE_DIR=%OUT_BASE%\%APP_NAME%_Portable"
set "BIN_DIR=%PORTABLE_DIR%\app\bin"
set "WORK_DIR=%ROOT%dist_portable_build"

if not defined CSC (
  if defined SystemRoot (
    if exist "%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe" (
      set "CSC=%SystemRoot%\Microsoft.NET\Framework64\v4.0.30319\csc.exe"
    ) else if exist "%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe" (
      set "CSC=%SystemRoot%\Microsoft.NET\Framework\v4.0.30319\csc.exe"
    )
  )
)

if /i "%~1"=="--check-only" (
  echo [Portable-Build] CHECK_ONLY=1
  echo [Portable-Build] App: %APP_NAME% ^(%VER%^)
  echo [Portable-Build] Root: %ROOT%
  echo [Portable-Build] Out:  %PORTABLE_DIR%
  echo [Portable-Build] Icon: %ROOT%icons\app.ico
  echo [Portable-Build] Py:   %PYTHON%
  echo [Portable-Build] CSC:  %CSC%
  if not exist "%ROOT%icons\app.ico" (
    echo [Portable-Build] ERROR: Missing icons\app.ico
    exit /b 1
  )
  if not exist "%ROOT%portable_entry.py" (
    echo [Portable-Build] ERROR: Missing portable_entry.py
    exit /b 1
  )
  if not exist "%ROOT%portable_stub.cs" (
    echo [Portable-Build] ERROR: Missing portable_stub.cs
    exit /b 1
  )
  exit /b 0
)

if not exist "%ROOT%icons\app.ico" (
  echo [Portable-Build] ERROR: Missing required icon at icons\app.ico
  exit /b 1
)

echo [1/5] Generating standalone PyInstaller --onedir runtime...
if exist "%WORK_DIR%" rmdir /s /q "%WORK_DIR%"
if exist "%PORTABLE_DIR%" rmdir /s /q "%PORTABLE_DIR%"

"%PYTHON%" -m PyInstaller --noconfirm --clean --onedir --console ^
  --name "%APP_NAME%_Core" ^
  --icon "%ROOT%icons\app.ico" ^
  --distpath "%WORK_DIR%\dist" ^
  --workpath "%WORK_DIR%\build" ^
  --specpath "%WORK_DIR%" ^
  --add-data "%ROOT%tifalab_container_engine\desktop\templates;tifalab_container_engine\desktop\templates" ^
  --add-data "%ROOT%tifalab_container_engine\desktop\static;tifalab_container_engine\desktop\static" ^
  --add-data "%ROOT%contracts;contracts" ^
  --add-data "%ROOT%icons;icons" ^
  --add-data "%ROOT%version.txt;." ^
  --add-data "%ROOT%app-contract.json;." ^
  --hidden-import "webview" ^
  --hidden-import "webview.platforms.edgechromium" ^
  --hidden-import "clr" ^
  --hidden-import "pythonnet" ^
  --hidden-import "win32security" ^
  --hidden-import "win32process" ^
  --hidden-import "win32api" ^
  --hidden-import "win32con" ^
  --hidden-import "pefile" ^
  --hidden-import "psutil" ^
  --hidden-import "cryptography" ^
  --hidden-import "sqlite3" ^
  --hidden-import "tkinter" ^
  --hidden-import "tkinter.filedialog" ^
  --exclude-module "mcp" ^
  --exclude-module "fastmcp" ^
  --exclude-module "webview.platforms.android" ^
  --exclude-module "webview.platforms.cocoa" ^
  --exclude-module "webview.platforms.gtk" ^
  --exclude-module "webview.platforms.qt" ^
  --collect-submodules "tifalab_container_engine" ^
  --collect-all "webview" ^
  --collect-all "cryptography" ^
  "%ROOT%portable_entry.py"
if errorlevel 1 exit /b 1

echo [2/5] Assembling portable directory layout...
mkdir "%BIN_DIR%"
mkdir "%PORTABLE_DIR%\app\config"
mkdir "%PORTABLE_DIR%\app\data\engine_state"
mkdir "%PORTABLE_DIR%\app\logs"
mkdir "%PORTABLE_DIR%\app\icons"
xcopy /E /I /Q "%WORK_DIR%\dist\%APP_NAME%_Core\*" "%BIN_DIR%\" >nul
copy /Y "%ROOT%icons\app.ico" "%PORTABLE_DIR%\app\icons\app.ico" >nul
copy /Y "%ROOT%icons\icon.png" "%PORTABLE_DIR%\app\icons\icon.png" >nul
echo portable=true> "%PORTABLE_DIR%\app\.portable"

echo [3/5] Compiling native C# launcher stub (%APP_NAME%.exe)...
if not defined CSC (
  echo [Portable-Build] ERROR: csc.exe not found. Set CSC env var to your .NET Framework compiler path.
  exit /b 1
)
if not exist "%CSC%" (
  echo [Portable-Build] ERROR: csc.exe not found at "%CSC%".
  exit /b 1
)
"%CSC%" /nologo /optimize+ /target:winexe /win32icon:"%ROOT%icons\app.ico" /out:"%PORTABLE_DIR%\%APP_NAME%.exe" "%ROOT%portable_stub.cs"
if errorlevel 1 exit /b 1

echo [4/5] Optional Authenticode signing...
if defined TIFALAB_SIGN_SCRIPT (
  if exist "%TIFALAB_SIGN_SCRIPT%" (
    powershell -NoProfile -ExecutionPolicy Bypass -File "%TIFALAB_SIGN_SCRIPT%" "%BIN_DIR%\%APP_NAME%_Core.exe" Sign
    if errorlevel 1 exit /b 1
    powershell -NoProfile -ExecutionPolicy Bypass -File "%TIFALAB_SIGN_SCRIPT%" "%PORTABLE_DIR%\%APP_NAME%.exe" Sign
    if errorlevel 1 exit /b 1
  ) else (
    echo [Skip] TIFALAB_SIGN_SCRIPT path does not exist.
  )
) else (
  echo [Skip] Set TIFALAB_SIGN_SCRIPT to sign EXEs with your organization certificate.
)

echo [5/5] Creating portable ZIP archive...
set "ZIP_PATH=%OUT_BASE%\%APP_NAME%_Windows_Portable.zip"
powershell -NoProfile -Command "Compress-Archive -Path '%PORTABLE_DIR%' -DestinationPath '%ZIP_PATH%' -Force"
if errorlevel 1 exit /b 1

echo [DONE] Portable EXE ready: %PORTABLE_DIR%\%APP_NAME%.exe
echo [DONE] Portable ZIP ready: %ZIP_PATH%
if not "%TIFALAB_NONINTERACTIVE%"=="1" if not "%TIFALAB_NO_PAUSE%"=="1" (
  echo Press any key to close...
  pause >nul
)
exit /b 0

:run_container
shift
call "%~dp0in_container_build.bat" %1 %2 %3 %4 %5 %6 %7 %8 %9
exit /b %ERRORLEVEL%
