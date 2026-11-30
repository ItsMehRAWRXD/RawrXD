@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d "%~dp0.."
cl /nologo /std:c++17 /EHsc /O2 /I src\deep2 contracts\adaptive_blackboard_v5_test.cpp /Fe:_bb_build\v5_unit.exe
exit /b %errorlevel%