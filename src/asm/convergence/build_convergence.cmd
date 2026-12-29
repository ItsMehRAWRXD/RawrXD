@echo off
setlocal

cd /d "%~dp0"

if not defined VCToolsInstallDir (
    echo VCToolsInstallDir not set - run from x64 developer command prompt
    exit /b 100
)

set "ML=%VCToolsInstallDir%bin\Hostx64\x64\ml64.exe"
set "LK=%VCToolsInstallDir%bin\Hostx64\x64\link.exe"
set "LB=%VCToolsInstallDir%bin\Hostx64\x64\lib.exe"

echo === Assembling convergence modules ===

for %%F in (
    greed_native
    greed_win64
    greed_adaptive
    nu_convergence
    nu_registry
    nu_stream_bridge
    nu_final
    nu_induction
    nu_compose_native
    nu_induction_test
    nu_convergence_test
) do (
    echo Assembling %%F.asm...
    "%ML%" /nologo /c /W3 /WX %%F.asm
    if errorlevel 1 (
        echo ASSEMBLY_FAILED for %%F
        exit /b 101
    )
)

echo === Building induction library ===

"%LB%" /nologo ^
 /OUT:genesis_nuun.lib ^
 greed_native.obj ^
 greed_win64.obj ^
 greed_adaptive.obj ^
 nu_convergence.obj ^
 nu_registry.obj ^
 nu_stream_bridge.obj ^
 nu_final.obj ^
 nu_induction.obj ^
 nu_compose_native.obj

if errorlevel 1 (
    echo LIB_FAILED
    exit /b 102
)

echo === Building induction acceptance ===

"%LK%" /nologo ^
 /MACHINE:X64 ^
 /SUBSYSTEM:CONSOLE ^
 /ENTRY:mainCRTStartup ^
 /NODEFAULTLIB ^
 /OUT:nu_induction_test.exe ^
 nu_induction_test.obj ^
 genesis_nuun.lib ^
 kernel32.lib

if errorlevel 1 (
    echo LINK_FAILED induction
    exit /b 103
)

echo === Running induction acceptance ===

nu_induction_test.exe

set "RESULT=%ERRORLEVEL%"

echo INDUCTION_TEST_EXIT=%RESULT%

if not "%RESULT%"=="0" (
    echo INDUCTION_TEST_FAILED
    exit /b %RESULT%
)

echo INDUCTION_ACCEPTANCE=PASS

echo === Building convergence acceptance ===

"%LK%" /nologo ^
 /MACHINE:X64 ^
 /SUBSYSTEM:CONSOLE ^
 /ENTRY:mainCRTStartup ^
 /NODEFAULTLIB ^
 /OUT:nu_convergence_test.exe ^
 nu_convergence_test.obj ^
 genesis_nuun.lib ^
 kernel32.lib

if errorlevel 1 (
    echo LINK_FAILED convergence
    exit /b 104
)

echo === Running convergence acceptance ===

nu_convergence_test.exe

set "RESULT=%ERRORLEVEL%"

echo CONVERGENCE_TEST_EXIT=%RESULT%

if not "%RESULT%"=="0" (
    echo CONVERGENCE_TEST_FAILED
    exit /b %RESULT%
)

echo CONVERGENCE_ACCEPTANCE=PASS

echo === All acceptance tests passed ===

exit /b 0
