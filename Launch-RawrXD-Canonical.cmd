@echo off
setlocal
rem Historical canonical GUI entrypoint. The shared resolver prioritizes
rem available native Release binaries without requiring crashfix_verify.
if not exist "%~dp0STARTUP.ps1" (
  echo Missing RawrXD startup script 1>&2
  exit /b 2
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0STARTUP.ps1" -Mode ide %*
exit /b %ERRORLEVEL%
