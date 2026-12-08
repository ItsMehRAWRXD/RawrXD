@echo off
cd /d F:\rawrxd
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
if errorlevel 1 (echo VCVARS_FAILED & exit /b 1)
echo BUILD_START %DATE% %TIME%
cmake --build build\release-cert --target RawrXD-CLI-V2 deep2_openai_server RawrXD-Win32IDE-Native --config Release
echo BUILD_EXIT %errorlevel%
exit /b %errorlevel%