@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd
cmake -S . -B build\cmake-preset-ninja-release
cmake --build build\cmake-preset-ninja-release --target deep2_blackboard_native
exit /b %errorlevel%
