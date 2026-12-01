@echo off
setlocal

set "ROOT=%~dp0.."
set "VSWHERE=%ProgramFiles(x86)%\Microsoft Visual Studio\Installer\vswhere.exe"

if not exist "%VSWHERE%" (
    echo [ERROR] vswhere.exe was not found.
    exit /b 1
)

for /f "usebackq delims=" %%I in (`"%VSWHERE%" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath`) do set "VSINSTALL=%%I"

if not defined VSINSTALL (
    echo [ERROR] Visual C++ build tools were not found.
    exit /b 1
)

call "%VSINSTALL%\Common7\Tools\VsDevCmd.bat" -arch=x64 -host_arch=x64 >nul
if errorlevel 1 (
    echo [ERROR] Failed to initialize the Visual C++ environment.
    exit /b 1
)

pushd "%ROOT%"
call compile.bat
if errorlevel 1 (
    popd
    exit /b 1
)
popd

powershell.exe -NoProfile -ExecutionPolicy Bypass -File "%~dp0run_wp2_a2_mpnotify_advapi32.ps1" %*
exit /b %ERRORLEVEL%
