@echo off
setlocal enabledelayedexpansion

cd /d "%~dp0"

set "VCVARS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
if exist "%VCVARS%" (
    call "%VCVARS%" >nul 2>&1
) else (
    set "PATH=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64;%PATH%"
)

set "ML64=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe"
set "LINK=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe"
set "LIB=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\lib.exe"
set "DUMPBIN=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\dumpbin.exe"

if not exist "obj" mkdir "obj"
if not exist "bin" mkdir "bin"
if not exist "logs" mkdir "logs"
if not exist "evidence" mkdir "evidence"

echo === [RGIE] Assembling 35 MASM Modules ===

set /a PASS=0
set /a FAIL=0

set "MODULES=rgie_core rgie_utf8 rgie_tokenizer rgie_morphology rgie_syntax rgie_semantics rgie_intent rgie_entities rgie_relations rgie_context rgie_graph rgie_retrieval rgie_association rgie_vector rgie_logic rgie_inference rgie_deduction rgie_induction rgie_abduction rgie_math rgie_constraints rgie_planner rgie_search rgie_probability rgie_candidates rgie_rank rgie_contradiction rgie_evidence rgie_verify rgie_correct rgie_grammar rgie_generate rgie_stream rgie_confidence rgie_abi rgie_demo"

for %%M in (%MODULES%) do (
    if exist "%%M.asm" (
        echo [RGIE] Assembling %%M.asm...
        "%ML64%" /nologo /c /W3 /Zi /I . /Fo"obj\%%M.obj" "%%M.asm" >"logs\%%M.log" 2>&1
        if !errorlevel! equ 0 (
            echo [PASS] %%M.asm
            set /a PASS+=1
            "%DUMPBIN%" /symbols "obj\%%~nF.obj" | findstr /R "UNDEF" >"logs\%%~nF.undef.log" 2>&1
        ) else (
            echo [FAIL] %%M.asm
            set /a FAIL+=1
            type "logs\%%M.log"
        )
    ) else (
        echo [WARN] Missing: %%M.asm
    )
)

echo.
echo Assembly Summary: !PASS! passed, !FAIL! failed out of 35 modules

if %FAIL% gtr 0 (
    echo [ERROR] Assembly failed on some modules. Check logs\*.log
    exit /b 1
)

echo [RGIE] Linking Standalone Zero-CRT Win64 Console Executable...
%LINK% /nologo /SUBSYSTEM:CONSOLE /ENTRY:mainCRTStartup /NODEFAULTLIB /OUT:bin\rgie.exe !OBJS! kernel32.lib

if errorlevel 1 (
    echo [ERROR] Link failed.
    exit /b 1
)

echo.
echo [SUCCESS] Built rgie.exe (Zero CRT, Zero External Dependencies)
echo Running live verification...
echo.
rgie.exe

endlocal