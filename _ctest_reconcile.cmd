@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
ctest --test-dir build/cmake-product-msvc-tests -C Release --output-junit ctest_results.xml -j 1 -E "reap_entropy_parity|deep2_vulkan|rawr_reap_vulkan"
