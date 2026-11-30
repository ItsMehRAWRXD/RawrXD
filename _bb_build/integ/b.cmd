@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "F:\rawrxd\_bb_build\integ"
cl /nologo /std:c++17 /EHsc sysmon.cpp /Fe:sysmon.exe /link /SUBSYSTEM:WINDOWS user32.lib gdi32.lib
exit /b %errorlevel%
