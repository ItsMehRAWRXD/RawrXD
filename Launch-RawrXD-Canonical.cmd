@echo off
setlocal
rem Launch the canonical verified IDE tree, never a stale build_ide fallback.
if not exist "%~dp0STARTUP.ps1" (
  echo Missing RawrXD startup script 1>&2
  exit /b 2
)
powershell.exe -NoLogo -NoProfile -ExecutionPolicy Bypass -File "%~dp0STARTUP.ps1" -Mode ide -BuildDir "%~dp0build_crashfix_verify" %*
exit /b %ERRORLEVEL%
