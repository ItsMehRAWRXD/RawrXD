@echo off
REM Release build of the independent CPU transformer reference (batch 073).
REM Preserves the ASAN diagnostic build. Usage: build_ref_release.bat [LIBDIR]
setlocal
set LIBDIR=%~1
if "%LIBDIR%"=="" set LIBDIR=F:\rawrxd\.kilo\worktrees\build-test\build\3rdparty\ggml\src\Release
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
if not exist build-r08 mkdir build-r08
set COMMON=/nologo /std:c++17 /O2 /EHsc /MD /I include /I src /I 3rdparty\ggml\include
set LIBS="%LIBDIR%\ggml.lib" "%LIBDIR%\ggml-base.lib" "%LIBDIR%\ggml-cpu.lib"
set SRC=evidence\REAP_MODEL_PRODUCTION
cl %COMMON% %SRC%\bf16_transformer_reference.cpp /Fo:build-r08\ /Fe:build-r08\bf16_transformer_reference.exe /link %LIBS%
echo BUILD_EXIT=%ERRORLEVEL%
endlocal