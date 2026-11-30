@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0.."
if not exist _bb_build mkdir _bb_build
cl /nologo /std:c++17 /EHsc /O2 /I src\deep2 tools\proto_probe.cpp /Fe:_bb_build\proto_probe.exe /link winhttp.lib
exit /b %errorlevel%