@echo off
setlocal enabledelayedexpansion

set "ML64=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe"
set "OUTDIR=F:\rawrxd\bin\genesis\objs"
set "SRCDIR=F:\rawrxd"

if not exist "%OUTDIR%" mkdir "%OUTDIR%"

:: Canonical nine-module Genesis source manifest (exact, no wildcard discovery)
set "MODS=genesis_main.asm genesis_persist.asm genesis_query_certify.asm genesis_runtime.asm genesis_core.asm genesis_learn.asm genesis_exec_graph.asm genesis_curriculum.asm genesis_csr_ramf.asm"

set OK=0
set FAIL=0
set TOTAL=0

echo ========================================
echo  Assembling MASM sources with ml64.exe
echo ========================================
echo  Source dir: %SRCDIR%
echo  Object dir: %OUTDIR%
echo  Strict flags: /c /nologo /W3 /WX
echo.

for %%m in (%MODS%) do (
    set /a TOTAL+=1
    "%ML64%" /c /nologo /W3 /WX /Fo"%OUTDIR%\%%~nf.obj" "%SRCDIR%\%%m" >nul 2>nul
    if !errorlevel! equ 0 (
        set /a OK+=1
        echo   OK: %%m
    ) else (
        set /a FAIL+=1
        echo   FAIL: %%m
    )
)

echo.
echo ========================================
echo  Total: %TOTAL%  OK: %OK%  Failed: %FAIL%
echo ========================================

dir /b "%OUTDIR%\*.obj" 2>nul | find /c /v ""
echo objects in %OUTDIR%

if %FAIL% neq 0 (
    echo BUILD FAILED: %FAIL% module(s) did not assemble.
    exit /b 1
)

echo BUILD SUCCEEDED: all %TOTAL% modules assembled with /W3 /WX.
