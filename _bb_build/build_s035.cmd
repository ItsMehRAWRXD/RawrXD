@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cl /nologo /std:c++17 /EHsc /I src contracts\s035_checkpoint_test.cpp /Fe:_bb_build\s035_test.exe
exit /b %errorlevel%
