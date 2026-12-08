@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
ninja -C F:\rawrxd\build\cmake-preset-ninja-release -k 0 -j 32 2>&1 | findstr /R /C:"FAILED" /C:"error LNK" /C:"error C" /C:"ninja: build stopped" /C:"ninja: no work to do"
echo NINJA_EXIT=%ERRORLEVEL%
