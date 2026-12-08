@echo off
setlocal
if not exist "%~dp0STARTUP.ps1" (
  echo Missing RawrXD startup script: "%~dp0STARTUP.ps1" 1>&2
  exit /b 2
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0STARTUP.ps1" %*
exit /b %ERRORLEVEL%
