@echo off
setlocal EnableExtensions

set "ROOT=F:\rawrxd\src\asm\hexmag"
set "VS=C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"

call "%VS%\VC\Auxiliary\Build\vcvars64.bat"
if errorlevel 1 exit /b 1

set "ML64=%VS%\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe"
set "CL=%VS%\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\cl.exe"
set "LINK=%VS%\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe"

if not exist "%ML64%" exit /b 2
if not exist "%CL%" exit /b 3
if not exist "%LINK%" exit /b 4

call :verify v1
if errorlevel 1 exit /b 11

call :verify v2
if errorlevel 1 exit /b 12

echo HEXMAG_WINDOWS_ACCEPTANCE=PASS
exit /b 0

:verify
set "VERSION=%~1"

pushd "%ROOT%\%VERSION%"
if errorlevel 1 exit /b 20

echo ========================================
echo VERIFYING %VERSION%
echo ========================================

if exist test_msvc.exe del /q test_msvc.exe
if exist test_msvc.obj del /q test_msvc.obj
if exist hexmag_moe.obj del /q hexmag_moe.obj

powershell -NoProfile -Command ^
 "$s=[IO.File]::ReadAllText('test.c'); $s=$s -replace '__attribute__\s*\(\(\s*ms_abi\s*\)\)',''; [IO.File]::WriteAllText('test_msvc.c',$s)"

if errorlevel 1 goto :failed

"%ML64%" /nologo /c /W3 /WX ^
 /Fohexmag_moe.obj hexmag_moe.asm

if errorlevel 1 goto :failed
echo ML64=PASS

"%CL%" /nologo /O2 /W3 /WX /c ^
 /Fotest_msvc.obj test_msvc.c

if errorlevel 1 goto :failed
echo CL_COMPILE=PASS

"%LINK%" /nologo /machine:x64 ^
 /out:test_msvc.exe ^
 test_msvc.obj hexmag_moe.obj

if errorlevel 1 goto :failed
echo LINK=PASS

test_msvc.exe > windows_receipt.txt 2>&1
set "TEST_EXIT=%ERRORLEVEL%"

type windows_receipt.txt
echo TEST_EXIT=%TEST_EXIT%>>windows_receipt.txt

if not "%TEST_EXIT%"=="0" goto :failed

for %%G in (
    "SPARSE_FORWARD=PASS"
    "ROUTING_TRIALS=10000 PASS"
    "INVALID_INPUT=PASS"
    "DENSE=PASS"
    "MIX=PASS"
) do (
    findstr /L /C:%%G windows_receipt.txt >nul
    if errorlevel 1 goto :failed
)

if /I "%VERSION%"=="v2" (
    findstr /L /C:"SWIGLU=PASS 201" windows_receipt.txt >nul
    if errorlevel 1 goto :failed

    findstr /L /C:"ROUTER_PROJECTION=PASS" windows_receipt.txt >nul
    if errorlevel 1 goto :failed
)

echo WINDOWS_ACCEPTANCE=PASS>>windows_receipt.txt
echo %VERSION%_WINDOWS_ACCEPTANCE=PASS

popd
exit /b 0

:failed
echo %VERSION%_WINDOWS_ACCEPTANCE=FAIL
popd
exit /b 1
