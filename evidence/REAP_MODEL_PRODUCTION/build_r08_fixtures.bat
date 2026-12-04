@echo off
REM Reproducible build for REAP R08 measurement + numerical oracle + regression fixtures.
REM Requires MSVC (vcvars64) and the vendored ggml static libs. Adjust LIBDIR to your ggml build.
REM Usage: build_r08_fixtures.bat [LIBDIR]
setlocal
set LIBDIR=%~1
if "%LIBDIR%"=="" set LIBDIR=F:\rawrxd\.kilo\worktrees\build-test\build\3rdparty\ggml\src\Release
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
if not exist build-r08 mkdir build-r08
set COMMON=/nologo /std:c++17 /O2 /EHsc /MD /I include /I src /I 3rdparty\ggml\include
set LIBS="%LIBDIR%\ggml.lib" "%LIBDIR%\ggml-base.lib" "%LIBDIR%\ggml-cpu.lib"
set SRC=evidence\REAP_MODEL_PRODUCTION

cl %COMMON% %SRC%\r08_measure.cpp        /Fo:build-r08\ /Fe:build-r08\r08_measure.exe        /link %LIBS%
cl %COMMON% %SRC%\r08_metric_oracle.cpp  /Fo:build-r08\ /Fe:build-r08\r08_metric_oracle.exe  /link %LIBS%
cl %COMMON% %SRC%\encoder_fixture.cpp    /Fo:build-r08\ /Fe:build-r08\encoder_fixture.exe    /link %LIBS%
cl %COMMON% %SRC%\writer_fixture.cpp     /Fo:build-r08\ /Fe:build-r08\writer_fixture.exe     /link %LIBS%
cl %COMMON% %SRC%\writer_override_fixture.cpp /Fo:build-r08\ /Fe:build-r08\writer_override_fixture.exe /link %LIBS%
cl %COMMON% %SRC%\size_parity_fixture.cpp /Fo:build-r08\ /Fe:build-r08\size_parity_fixture.exe /link %LIBS%
cl %COMMON% %SRC%\r08_produce.cpp /Fo:build-r08\ /Fe:build-r08\r08_produce.exe /link %LIBS%
cl %COMMON% %SRC%\optimizer_fixture.cpp /Fo:build-r08\ /Fe:build-r08\optimizer_fixture.exe /link %LIBS%
cl %COMMON% %SRC%\bf16_oracle_fixture.cpp /Fo:build-r08\ /Fe:build-r08\bf16_oracle_fixture.exe /link %LIBS%
echo BUILD_EXIT=%ERRORLEVEL%
endlocal