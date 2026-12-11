@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
dumpbin /symbols "F:\rawrxd\build\cmake-product-msvc-tests\isolated_masm\toolchain\rawr_native_toolchain_unified.obj" | findstr /i "B288\|RawrNative\|RawrCoff\|RawrPe"
