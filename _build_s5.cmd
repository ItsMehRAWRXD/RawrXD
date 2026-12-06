@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cmake --build build\cmake-preset-ninja-release --target rawrxd_dast dast_import dast_test
exit /b %errorlevel%