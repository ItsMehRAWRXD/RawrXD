@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 10

cd /d F:\rawrxd

where ml64
if errorlevel 1 exit /b 11

where cl
if errorlevel 1 exit /b 12

where link
if errorlevel 1 exit /b 13

powershell.exe -NoProfile -ExecutionPolicy Bypass -File build_ramf.ps1
if errorlevel 1 exit /b 14

cl /nologo /W4 /Od /Zi /Fe:ramf_test_native.exe ramf_test.c kernel32.lib user32.lib advapi32.lib /link /DEBUG /MAP:ramf_test_native.map
if errorlevel 1 exit /b 15

exit /b 0
