@echo off
setlocal enabledelayedexpansion
cd /d F:\rawrxd\src\asm\rgie

if not exist obj mkdir obj
if not exist bin mkdir bin
if not exist logs mkdir logs

call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

echo === [RG-00..RG-05] Reconciling Exports, Splitting Headers & Generating Layout Probe ===
python phase3_closure.py
if errorlevel 1 exit /b 1

echo === [RG-06..RG-07] Assembling 35 RGIE Modules + Layout Probe Incrementally ===
set COUNT=0
set LIB_OBJS=
for %%F in (rgie_core.asm *.asm) do (
    set "MOD=%%~nF"
    set "SKIP=0"
    if /i "!MOD!"=="rgie_core" if !COUNT! gtr 0 set "SKIP=1"
    if "!SKIP!"=="0" (
        set /a COUNT+=1
        echo   [!COUNT!] ml64 %%F
        ml64.exe /nologo /c /W3 /Zi /I. /Fo"obj\!MOD!.obj" "%%F" >"logs\!MOD!.log" 2>&1
        if errorlevel 1 (
            echo [FAIL] Assembly error in %%F:
            type "logs\!MOD!.log"
            exit /b 1
        )
        set "LIB_OBJS=!LIB_OBJS! obj\!MOD!.obj"
    )
)

echo === [RG-09..RG-10] Building rgie_engine.lib and Linking Unified rgie.exe ===
set COUNT=0
set LIB_OBJS=
for %%F in (rgie_core.asm *.asm) do (
    set "MOD=%%~nF"
    set "SKIP=0"
    if /i "!MOD!"=="rgie_core" if !COUNT! gtr 0 set "SKIP=1"
    if "!SKIP!"=="0" (
        set /a COUNT+=1
        echo   [!COUNT!] ml64 %%F
        ml64.exe /nologo /c /W3 /Zi /I. /Fo"obj\!MOD!.obj" "%%F"
        if errorlevel 1 (
            echo [FAIL] Assembly error in %%F:
            type "logs\!MOD!.log"
            exit /b 1
        )
        set "LIB_OBJS=!LIB_OBJS! obj\!MOD!.obj"
    )
)

echo === [RG-09..RG-10] Building rgie_engine.lib and Linking Unified rgie.exe ===
lib.exe /nologo /OUT:"bin\rgie_engine.lib" !LIB_OBJS! >"logs\lib_rgie.log" 2>&1
if errorlevel 1 (
    type "logs\lib_rgie.log"
    exit /b 1
)

set GEN_DIR=F:\rawrxd\ramf_build
link.exe /nologo /SUBSYSTEM:CONSOLE /OUT:"bin\rgie.exe" ^
    obj\rgie_core.obj ^
    bin\rgie_engine.lib ^
    "%GEN_DIR%\genesis_core.obj" ^
    "%GEN_DIR%\genesis_exec_graph.obj" ^
    "%GEN_DIR%\genesis_curriculum.obj" ^
    kernel32.lib >"logs\link_rgie.log" 2>&1
if errorlevel 1 (
    echo [FAIL] Linker error:
    type "logs\link_rgie.log"
    exit /b 1
)

echo === [RG-11..RG-14] Compiling & Running Phase 3 Certification Harness ===
cl.exe /nologo /EHsc /O2 /std:c++20 test_phase3_cert.cpp bin\rgie_engine.lib ^
    "%GEN_DIR%\genesis_core.obj" "%GEN_DIR%\genesis_exec_graph.obj" "%GEN_DIR%\genesis_curriculum.obj" ^
    /Fe:"bin\test_phase3_cert.exe" >"logs\build_cert.log" 2>&1
if errorlevel 1 (
    type "logs\build_cert.log"
    exit /b 1
)

bin\test_phase3_cert.exe
if errorlevel 1 (
    echo [FAIL] Certification harness reported failures.
    exit /b 1
)

echo === [RG-15] Generating SHA-256 Certification Manifest ===
powershell -NoProfile -Command ^
  "Get-FileHash 'bin\rgie.exe','bin\rgie_engine.lib','bin\test_phase3_cert.exe','F:\rawrxd\ramf_build\ramf_proto.dll' -Algorithm SHA256 | ConvertTo-Json | Out-File -Encoding utf8 'logs\sha256_manifest.json'"

echo [PASS] Phase 3 Closure Complete. Manifest written to logs\sha256_manifest.json