@echo off
setlocal

cd /d "%~dp0"

if not defined VCToolsInstallDir exit /b 100

set "ML=%VCToolsInstallDir%bin\Hostx64\x64\ml64.exe"
set "LK=%VCToolsInstallDir%bin\Hostx64\x64\link.exe"
set "LB=%VCToolsInstallDir%bin\Hostx64\x64\lib.exe"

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
) do (
    "%ML%" /nologo /c /W3 /WX %%F.asm
    if errorlevel 1 exit /b 101
)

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

if errorlevel 1 exit /b 102

"%LK%" /nologo ^
 /MACHINE:X64 ^
 /SUBSYSTEM:CONSOLE ^
 /ENTRY:mainCRTStartup ^
 /NODEFAULTLIB ^
 /OUT:nu_induction_test.exe ^
 nu_induction_test.obj ^
 genesis_nuun.lib ^
 kernel32.lib

if errorlevel 1 exit /b 103

nu_induction_test.exe

set "RESULT=%ERRORLEVEL%"

echo TEST_EXIT=%RESULT%

if not "%RESULT%"=="0" exit /b %RESULT%

echo NU_INDUCTION_ACCEPTANCE=PASS

exit /b 0
