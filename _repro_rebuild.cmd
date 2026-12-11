@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
REM Clean build directory for reproducibility test
rmdir /s /q "build\cmake-product-msvc-tests"
REM Reconfigure
cmake --preset product-msvc-tests
REM Rebuild
cmake --build build/cmake-product-msvc-tests --config Release --parallel 4
