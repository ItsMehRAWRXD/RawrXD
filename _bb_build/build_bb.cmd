@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0.."
cl /nologo /std:c++17 /EHsc /O2 /I src\deep2 contracts\blackboard_real_execution_test.cpp /Fe:_bb_build\bb_real.exe /link winhttp.lib
exit /b %errorlevel%