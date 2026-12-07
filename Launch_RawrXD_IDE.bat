@echo off
setlocal
rem Historical GUI entrypoint, delegating to the single restored launcher.
rem Do not guess a stale build tree or fall through to an unrelated CLI binary.
if not exist "%~dp0STARTUP.ps1" (
    echo Missing RawrXD startup script: "%~dp0STARTUP.ps1" 1>&2
    exit /b 2
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0STARTUP.ps1" -Mode ide %*
exit /b %ERRORLEVEL%
