@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cl /nologo /std:c++17 /EHsc /I src contracts\s036h_bind_test.cpp /Fe:_bb_build\s036h_test.exe
exit /b %errorlevel%
