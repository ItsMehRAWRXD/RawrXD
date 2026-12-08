@echo off
REM Build + run the reference fixtures (batch 074). Malformed metadata cases are
REM expected to exit 7; the driver asserts that. Usage: build_run_fixtures.bat
setlocal
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul
cd /d F:\rawrxd
if not exist build-r08 mkdir build-r08
set COMMON=/nologo /std:c++17 /O2 /EHsc /MD /I include /I src /I 3rdparty\ggml\include
set SRC=evidence\REAP_MODEL_PRODUCTION
cl %COMMON% %SRC%\ref_fixtures.cpp /Fo:build-r08\ /Fe:build-r08\ref_fixtures.exe
echo BUILD_EXIT=%ERRORLEVEL%
echo === valid + geometry fixtures ===
build-r08\ref_fixtures.exe
echo VALID_EXIT=%ERRORLEVEL%
echo === malformed metadata cases (expect exit 7 each) ===
setlocal enabledelayedexpansion
for %%C in (trailing fractional missing overflow bool array object nan inf) do (
  build-r08\ref_fixtures.exe meta_case %%C >nul 2>&1
  if !ERRORLEVEL!==7 (echo MALFORMED_%%C=PASS) else (echo MALFORMED_%%C=FAIL)
)
endlocal
endlocal