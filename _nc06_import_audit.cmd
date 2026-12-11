@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
echo "=== RawrXD-Win32IDE-Native.exe ==="
dumpbin /dependents "F:\rawrxd\build\cmake-product-msvc-tests\bin\RawrXD-Win32IDE-Native.exe"
echo "=== rawr.exe ==="
dumpbin /dependents "F:\rawrxd\build\cmake-product-msvc-tests\bin-msvc\rawr.exe"
