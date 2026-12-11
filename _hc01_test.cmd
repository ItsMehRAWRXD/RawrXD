@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d F:\rawrxd\dist\native-toolchain-test

copy "F:\rawrxd\build\cmake-product-msvc-tests\isolated_masm\toolchain\rawr_native_toolchain_unified.obj" native_toolchain.obj

echo "=== Compiling native toolchain test harness (compile only) ==="
cl /nologo /EHsc /O2 /c /Fo native_toolchain_test.obj "F:\rawrxd\tests\native_toolchain_test.cpp"
if %ERRORLEVEL% neq 0 (
    echo "COMPILE FAILED %ERRORLEVEL%"
    goto end
)
echo "COMPILE SUCCESS"

echo "=== Linking against RawrXD integrated native toolchain ==="
link /nologo /out:native_toolchain_test.exe native_toolchain_test.obj native_toolchain.obj kernel32.lib
if %ERRORLEVEL% neq 0 (
    echo "LINK FAILED %ERRORLEVEL%"
    goto end
)
echo "LINK SUCCESS"

echo "=== Running native toolchain test ==="
native_toolchain_test.exe
echo "TEST EXIT_CODE=%ERRORLEVEL%"

:end
