@echo off
setlocal
rem Historical Win32IDE entrypoint delegates to the canonical native launcher.
rem This prevents older copies of binary discovery rules from drifting.
if not exist "%~dp0Launch-RawrXD-Canonical.cmd" (
  echo Missing canonical RawrXD launcher 1>&2
  exit /b 2
)
call "%~dp0Launch-RawrXD-Canonical.cmd" %*
exit /b %ERRORLEVEL%
