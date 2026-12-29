@echo off
setlocal EnableExtensions EnableDelayedExpansion

cd /d "%~dp0"

set "MSVC_ROOT=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207"
set "ML=%MSVC_ROOT%\bin\Hostx64\x64\ml64.exe"
set "LK=%MSVC_ROOT%\bin\Hostx64\x64\link.exe"
set "LB=%MSVC_ROOT%\bin\Hostx64\x64\lib.exe"

set "OUT=%CD%\build_native"

if not exist "%ML%" (
    echo ERROR: ml64.exe not found at %ML%
    exit /b 2
)
if not exist "%LK%" (
    echo ERROR: link.exe not found at %LK%
    exit /b 3
)
if not exist "%LB%" (
    echo ERROR: lib.exe not found at %LB%
    exit /b 4
)

if not exist "%OUT%" mkdir "%OUT%"
if not exist "%OUT%" (
    echo ERROR: cannot create output directory %OUT%
    exit /b 5
)

echo ML64=%ML%
echo LINK=%LK%
echo LIB=%LB%
echo OUTPUT=%OUT%

set "MODULES=greed_native greed_win64 greed_adaptive nu_convergence nu_registry nu_stream_bridge nu_final nu_induction nu_compose_native"

set "OBJECTS="

for %%M in (%MODULES%) do (
    echo ASSEMBLING %%M

    if exist "%OUT%\%%M.obj" del /q "%OUT%\%%M.obj"

    "%ML%" /nologo /c /W3 /WX ^
        /I"%CD%" ^
        /Fo"%OUT%\%%M.obj" ^
        "%CD%\%%M.asm"

    if errorlevel 1 (
        echo ASSEMBLY_FAILED for %%M
        exit /b 10
    )
    if not exist "%OUT%\%%M.obj" (
        echo OBJECT_MISSING for %%M
        exit /b 11
    )

    set OBJECTS=!OBJECTS! "%OUT%\%%M.obj"
)

echo NATIVE_CORE_ASSEMBLY=PASS

if exist "%OUT%\genesis_nuun.lib" (
    del /q "%OUT%\genesis_nuun.lib"
)

"%LB%" /nologo /MACHINE:X64 ^
    /OUT:"%OUT%\genesis_nuun.lib" ^
    !OBJECTS!

if errorlevel 1 exit /b 20
if not exist "%OUT%\genesis_nuun.lib" exit /b 21

echo LIBRARY_BUILD=PASS

for %%T in (nu_induction_test nu_convergence_test) do (

    echo BUILDING %%T

    if exist "%OUT%\%%T.obj" del /q "%OUT%\%%T.obj"
    if exist "%OUT%\%%T.exe" del /q "%OUT%\%%T.exe"

    "%ML%" /nologo /c /W3 /WX ^
        /I"%CD%" ^
        /Fo"%OUT%\%%T.obj" ^
        "%CD%\%%T.asm"

    if errorlevel 1 (
        echo TEST_ASSEMBLY_FAILED for %%T
        exit /b 30
    )
    if not exist "%OUT%\%%T.obj" exit /b 31

    "%LK%" /nologo ^
        /MACHINE:X64 ^
        /SUBSYSTEM:CONSOLE ^
        /ENTRY:mainCRTStartup ^
        /NODEFAULTLIB ^
        /INCREMENTAL:NO ^
        /OUT:"%OUT%\%%T.exe" ^
        "%OUT%\%%T.obj" ^
        "%OUT%\genesis_nuun.lib" ^
        kernel32.lib

    set "LINK_EXIT=!ERRORLEVEL!"

    echo %%T_LINK_EXIT=!LINK_EXIT!

    if not "!LINK_EXIT!"=="0" exit /b 40

    if not exist "%OUT%\%%T.exe" (
        echo ERROR: Linker returned success without executable
        exit /b 41
    )

    echo %%T_LINK=PASS

    "%OUT%\%%T.exe"

    set "TEST_EXIT=!ERRORLEVEL!"

    echo %%T_TEST_EXIT=!TEST_EXIT!

    if not "!TEST_EXIT!"=="0" exit /b 50

    echo %%T_ACCEPTANCE=PASS
)

echo =========================================
echo NATIVE_CORE_ASSEMBLY=PASS
echo LIBRARY_BUILD=PASS
echo INDUCTION_ACCEPTANCE=PASS
echo CONVERGENCE_ACCEPTANCE=PASS
echo WINDOWS_NATIVE_ACCEPTANCE=PASS
echo =========================================

exit /b 0
