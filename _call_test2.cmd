@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d F:\rawrxd\dist\native-toolchain-test

copy "F:\rawrxd\build\cmake-product-msvc-tests\isolated_masm\toolchain\rawr_native_toolchain_unified.obj" native_toolchain.obj

echo "=== Compiling call test ==="
cl /nologo /EHsc /O2 /c /Fo native_call_test.obj "F:\rawrxd\tests\native_call_test.cpp"
if %ERRORLEVEL% neq 0 (
    echo "COMPILE FAILED %ERRORLEVEL%"
    goto end
)
echo "COMPILE SUCCESS"

echo "=== Linking ==="
link /nologo /out:native_call_test.exe native_call_test.obj native_toolchain.obj kernel32.lib
if %ERRORLEVEL% neq 0 (
    echo "LINK FAILED %ERRORLEVEL%"
    goto end
)
echo "LINK SUCCESS"

echo "=== Running ==="
native_call_test.exe
echo "TEST_EXIT_CODE=%ERRORLEVEL%"

:end
