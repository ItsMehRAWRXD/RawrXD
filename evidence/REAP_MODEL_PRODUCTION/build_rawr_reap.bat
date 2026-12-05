@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
cmake --build build-n02 --target rawr-reap 2>&1
echo BUILD_EXIT=%ERRORLEVEL%