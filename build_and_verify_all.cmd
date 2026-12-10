@echo off
setlocal enabledelayedexpansion

if not exist build mkdir build

echo [1/4] Assembling all 10 x64 MASM64 modules...
for %%F in (
    rgie_gpu_dual_cert
    rgie_universal_deep2_host
    rgie_beacon_bridge
    rgie_model_quant
    rgie_vulkan_streamer
    rgie_layer_slice_slicer
    rgie_monitor_driven_scheduler
    rgie_hid_zero_storage_seed
    rgie_instruction_synth
    rgie_abi_trampoline
) do (
    ml64 /nologo /c /Fo build\%%F.obj src\asm\rgie\%%F.asm
    if errorlevel 1 (
        echo [FAIL] ml64 failed on %%F.asm
        exit /b 1
    )
)

echo [2/4] Compiling C++20 ResidencyManager...
cl /nologo /std:c++20 /O2 /EHsc /W4 /DUNICODE /D_UNICODE /I src /I src\core /c src\core\ResidencyManager.cpp /Fo:build\ResidencyManager.obj
if errorlevel 1 (
    echo [FAIL] cl failed on ResidencyManager.cpp
    exit /b 1
)

echo [3/4] Archiving static library build\rgie_engine.lib...
lib /nologo /OUT:build\rgie_engine.lib ^
    build\ResidencyManager.obj ^
    build\rgie_gpu_dual_cert.obj ^
    build\rgie_universal_deep2_host.obj ^
    build\rgie_beacon_bridge.obj ^
    build\rgie_model_quant.obj ^
    build\rgie_vulkan_streamer.obj ^
    build\rgie_layer_slice_slicer.obj ^
    build\rgie_monitor_driven_scheduler.obj ^
    build\rgie_hid_zero_storage_seed.obj ^
    build\rgie_instruction_synth.obj ^
    build\rgie_abi_trampoline.obj
if errorlevel 1 (
    echo [FAIL] lib failed creating build\rgie_engine.lib
    exit /b 1
)

echo [4/4] Building and executing 8-stage hardware verification suite...
cl /nologo /std:c++20 /O2 /EHsc /DUNICODE /D_UNICODE /I src /I src\core tests\rgie_full_stack_cert.cpp build\rgie_engine.lib kernel32.lib /Fe:build\rgie_full_stack_cert.exe
if errorlevel 1 (
    echo [FAIL] cl/link failed on tests\rgie_full_stack_cert.cpp
    exit /b 1
)

build\rgie_full_stack_cert.exe
exit /b %errorlevel%