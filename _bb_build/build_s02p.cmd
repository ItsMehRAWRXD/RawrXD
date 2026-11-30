@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cl /nologo /std:c++17 /EHsc /I src contracts\s02p_pipeline_test.cpp /Fe:_bb_build\s02p_test.exe
exit /b %errorlevel%
