@echo off
setlocal
rem Canonical IDE launch: native build first; historical build trees remain fallbacks.
if not exist "%~dp0STARTUP.ps1" (
  echo Missing RawrXD startup script 1>&2
  exit /b 2
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0STARTUP.ps1" -Mode ide %*
exit /b %ERRORLEVEL%
