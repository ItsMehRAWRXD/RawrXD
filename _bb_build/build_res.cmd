@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1
cd /d F:\rawrxd\.worktrees\residency
cmake -S . -B build-residency -G Ninja -DCMAKE_BUILD_TYPE=Release -DGGML_USE_VULKAN=ON -DVulkan_INCLUDE_DIR=C:\VulkanSDK\1.4.357.0\include >build-residency_cfg.log 2>&1
cmake --build build-residency --target deep2_strata_chat >>build-residency_cfg.log 2>&1
exit /b %errorlevel%
