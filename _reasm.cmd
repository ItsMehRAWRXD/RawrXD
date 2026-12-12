@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"

echo "=== Reassembling fixed native toolchain ==="
ml64 /nologo /c /W3 /WX /Fo "F:\rawrxd\build\cmake-product-msvc-tests\isolated_masm\toolchain\rawr_native_toolchain_unified.obj" "F:\rawrxd\src\asm\toolchain\rawr_native_toolchain_unified.asm"
if %ERRORLEVEL% neq 0 (
    echo "ASSEMBLY FAILED %ERRORLEVEL%"
    goto end
)
echo "ASSEMBLY SUCCESS"

end
