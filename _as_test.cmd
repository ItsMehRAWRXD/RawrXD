@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d F:\rawrxd\dist\native-toolchain-test
if "%RAWRXD_CANONICAL_OBJ%"=="" (
    echo RAWRXD_CANONICAL_OBJ is required
    exit /b 2
)
if not exist "%RAWRXD_CANONICAL_OBJ%" (
    echo Canonical object not found: %RAWRXD_CANONICAL_OBJ%
    exit /b 2
)

echo "=== Compiling assembler test ==="
cl /nologo /EHsc /O2 /c /Fo native_assembler_test.obj "F:\rawrxd\tests\native_assembler_test.cpp"
if %ERRORLEVEL% neq 0 (
    echo "COMPILE FAILED %ERRORLEVEL%"
    goto end
)
echo "COMPILE SUCCESS"

echo "=== Linking against RawrXD integrated native toolchain ==="
link /nologo /out:native_assembler_test.exe native_assembler_test.obj "%RAWRXD_CANONICAL_OBJ%" kernel32.lib
if %ERRORLEVEL% neq 0 (
    echo "LINK FAILED %ERRORLEVEL%"
    goto end
)
echo "LINK SUCCESS"

echo "=== Running assembler test ==="
native_assembler_test.exe
echo "TEST EXIT_CODE=%ERRORLEVEL%"

:end
