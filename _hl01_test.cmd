@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
cd /d F:\rawrxd\dist\native-toolchain-test

echo "=== Reassembling fixed native toolchain ==="
ml64 /nologo /c /W3 /WX /Fo native_toolchain.obj "F:\rawrxd\src\asm\toolchain\rawr_native_toolchain_unified.asm"
if %ERRORLEVEL% neq 0 (
    echo "ASSEMBLY FAILED %ERRORLEVEL%"
    goto end
)
echo "ASSEMBLY SUCCESS"

echo "=== Recompiling test harness ==="
cl /nologo /EHsc /O2 /c /Fo native_multi_object_link_test.obj "F:\rawrxd\tests\native_multi_object_link_test.cpp"
if %ERRORLEVEL% neq 0 (
    echo "COMPILE FAILED %ERRORLEVEL%"
    goto end
)
echo "COMPILE SUCCESS"

echo "=== Relinking test ==="
link /nologo /out:native_multi_object_link_test.exe native_multi_object_link_test.obj native_toolchain.obj kernel32.lib
if %ERRORLEVEL% neq 0 (
    echo "LINK FAILED %ERRORLEVEL%"
    goto end
)
echo "LINK SUCCESS"

echo "=== Running HL01-HL15 tests ==="
native_multi_object_link_test.exe
echo "TEST EXIT_CODE=%ERRORLEVEL%"

:end
