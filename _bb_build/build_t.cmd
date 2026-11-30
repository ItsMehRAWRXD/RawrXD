@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0.."
cl /nologo /std:c++17 /EHsc /I src\deep2 _bb_build\t.cpp /Fe:_bb_build\t.exe /link winhttp.lib
exit /b %errorlevel%