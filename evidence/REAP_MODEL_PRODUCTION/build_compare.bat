@echo off
REM Build the activation comparator (batch 078). Usage: build_compare.bat
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
if not exist build-r08 mkdir build-r08
cl /nologo /std:c++17 /O2 /EHsc /MD evidence\REAP_MODEL_PRODUCTION\activation_compare.cpp /Fo:build-r08\ /Fe:build-r08\activation_compare.exe
echo BUILD_EXIT=%ERRORLEVEL%
endlocal