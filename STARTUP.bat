@echo off
setlocal
powershell.exe -NoProfile -File "%~dp0STARTUP.ps1" %*
exit /b %ERRORLEVEL%
