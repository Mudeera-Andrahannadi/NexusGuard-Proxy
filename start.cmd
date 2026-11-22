@echo off
setlocal

rem Build and start NexusGuard using the existing PowerShell launcher.
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0scripts\run.ps1" %*
set "exitCode=%ERRORLEVEL%"

if not "%exitCode%"=="0" (
    echo.
    echo NexusGuard exited with code %exitCode%.
    pause
)

exit /b %exitCode%
