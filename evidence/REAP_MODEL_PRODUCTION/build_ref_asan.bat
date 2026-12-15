@echo off
REM Diagnostic ASAN build of the independent CPU transformer reference (batch 068).
REM MSVC AddressSanitizer + debug symbols + no optimization. Preserves the Release build.
REM Usage: build_ref_asan.bat [LIBDIR]
setlocal
set LIBDIR=%~1
if "%LIBDIR%"=="" set LIBDIR=F:\rawrxd\.kilo\worktrees\build-test\build\3rdparty\ggml\src\Release
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
if not exist build-r08\asan mkdir build-r08\asan
set COMMON=/nologo /std:c++17 /Zi /Od /EHsc /MD /I include /I src /I 3rdparty\ggml\include
set ASAN=/fsanitize=address
set LIBS="%LIBDIR%\ggml.lib" "%LIBDIR%\ggml-base.lib" "%LIBDIR%\ggml-cpu.lib"
set SRC=evidence\REAP_MODEL_PRODUCTION

cl %COMMON% %ASAN% %SRC%\bf16_transformer_reference.cpp /Fo:build-r08\asan\ /Fe:build-r08\asan\bf16_transformer_reference_asan.exe /link %LIBS%
echo BUILD_EXIT=%ERRORLEVEL%
endlocal