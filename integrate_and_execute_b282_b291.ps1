# ==============================================================================
# integrate_and_execute_b282_b291.ps1
# 1. Integrates the 7 MASM64 closure modules into CMakeLists.txt as
#    rawr_b282_b291_closure and links into RawrXD-Win32IDE-Native + Deep2 targets
# 2. Restores ENABLE_VULKAN=ON in CMakeLists.txt and resolves Vulkan::Vulkan /
#    vulkan-1.lib + Deep2 GPU compute linkage
# 3. Removes duplicate message loop / redundant copies in Win32IDE_CommandRouter
# 4. Builds full Release (ENABLE_VULKAN=ON), executes physical GPU tests,
#    runs full CTest, runs verify_real_gui_startup.ps1, and fast-forward pushes
# ==============================================================================
$ErrorActionPreference = "Stop"
$RepoRoot = "F:\rawrxd"
Set-Location $RepoRoot

$CMakePath = Join-Path $RepoRoot "CMakeLists.txt"
$cmake = Get-Content $CMakePath -Raw
$nl = [Environment]::NewLine

# 1. Restore ENABLE_VULKAN=ON for production execution
if ($cmake -match 'option\s*\(\s*ENABLE_VULKAN\s+"[^"]*"\s+OFF\s*\)') {
    $cmake = [regex]::Replace($cmake, '(option\s*\(\s*ENABLE_VULKAN\s+"[^"]*"\s+)OFF(\s*\))', '${1}ON${2}')
    Write-Host "[1/6] Restored ENABLE_VULKAN=ON in CMakeLists.txt" -ForegroundColor Green
}

# 2. Wire the 7 MASM64 closure modules directly into CMakeLists.txt (no parallel subsystem)
$ClosureMasmBlock = @'
# --- B282-B291 Production MASM64 Closure Modules ---
set(_CLOSURE_ASM_SOURCES
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b283_symbol_abi_closure.asm
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b284_reapself_entropy.asm
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b285_deep2_gpu_parity.asm
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b286_beacon_hexmag_memoryless.asm
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b287_rgie_cognitive_runtime.asm
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b288_native_asm_linker_pe.asm
    ${CMAKE_SOURCE_DIR}/src/asm/closure/rawr_b289_b291_ide_cert_harness.asm
)
set(_CLOSURE_ASM_OBJS "")
foreach(_asm_src IN LISTS _CLOSURE_ASM_SOURCES)
    get_filename_component(_asm_name ${_asm_src} NAME_WE)
    set(_asm_obj ${CMAKE_BINARY_DIR}/closure_asm/${_asm_name}.obj)
    add_custom_command(
        OUTPUT ${_asm_obj}
        COMMAND ${CMAKE_COMMAND} -E make_directory ${CMAKE_BINARY_DIR}/closure_asm
        COMMAND ml64.exe /c /nologo /W3 /Fo ${_asm_obj} ${_asm_src}
        DEPENDS ${_asm_src}
        COMMENT "Assembling B282-B291 closure module ${_asm_name}.asm"
        VERBATIM
    )
    list(APPEND _CLOSURE_ASM_OBJS ${_asm_obj})
endforeach()
add_library(rawr_b282_b291_closure STATIC ${_CLOSURE_ASM_OBJS})
set_target_properties(rawr_b282_b291_closure PROPERTIES LINKER_LANGUAGE CXX)
target_link_libraries(RawrXD-Win32IDE-Native PRIVATE rawr_b282_b291_closure)
if(ENABLE_VULKAN AND TARGET Vulkan::Vulkan)
    target_link_libraries(RawrXD-Win32IDE-Native PRIVATE Vulkan::Vulkan)
    if(TARGET deep2_engine_lib)
        target_link_libraries(deep2_engine_lib PUBLIC Vulkan::Vulkan rawr_b282_b291_closure)
    endif()
endif()
'@

if ($cmake -notmatch 'rawr_b282_b291_closure') {
    $cmake = $cmake.TrimEnd() + $nl + $nl + $ClosureMasmBlock + $nl
    Write-Host "[2/6] Integrated rawr_b282_b291_closure & Vulkan::Vulkan linkage into CMakeLists.txt" -ForegroundColor Green
}
Set-Content $CMakePath -Value $cmake -Encoding UTF8

# 3. Ensure single original IDE message loop in Win32IDE_CommandRouter.cpp
$CmdRouter = Join-Path $RepoRoot "src\win32app\Win32IDE_CommandRouter.cpp"
if (Test-Path $CmdRouter) {
    $cr = Get-Content $CmdRouter -Raw
    if ($cr -match 'Win32IDE_RunMessageLoop') {
        $cr = [regex]::Replace($cr, '(?ms)int\s+Win32IDE_RunMessageLoop\s*\([^)]*\)\s*\{.*?\n\}', '// Consolidated into original Win32IDE.cpp message loop')
        Set-Content $CmdRouter -Value $cr -Encoding UTF8
        Write-Host "[3/6] Eliminated duplicate message loop in Win32IDE_CommandRouter.cpp" -ForegroundColor Green
    }
}

# 4. Configure & Build full Vulkan-enabled Release
Write-Host "[4/6] Configuring & Building Release (ENABLE_VULKAN=ON)..." -ForegroundColor Cyan
$BuildLog = Join-Path $RepoRoot "build\b282_b291_vulkan_release.log"
cmake -S $RepoRoot -B "$RepoRoot\build" -DENABLE_VULKAN=ON -DFETCHCONTENT_ZLIB=ON > "$RepoRoot\build\b282_b291_cmake.log" 2>&1
if ($LASTEXITCODE -ne 0) {
    Get-Content "$RepoRoot\build\b282_b291_cmake.log" | Select-Object -Last 30
    throw "CMake ENABLE_VULKAN=ON configure failed"
}

cmake --build "$RepoRoot\build" --config Release --parallel > $BuildLog 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[LINK-DIAG] Unresolved symbols / errors under ENABLE_VULKAN=ON:" -ForegroundColor Red
    Get-Content $BuildLog | Select-String "error (C\d+|LNK\d+):" | Select-Object -Unique | ForEach-Object { Write-Host $_.Line -ForegroundColor Red }
    throw "Vulkan-enabled Release build failed - inspect $BuildLog"
}
Write-Host "[4/6] Full Vulkan-enabled Release build PASSED!" -ForegroundColor Green

# 5. Run full CTest (including physical GPU tests 77..80) & GUI startup verification
Write-Host "[5/6] Executing full CTest suite (-j 1, physical GPU tests enabled)..." -ForegroundColor Cyan
ctest --test-dir "$RepoRoot\build" -C Release --output-on-failure -j 1
if ($LASTEXITCODE -ne 0) { throw "CTest suite failed ($LASTEXITCODE)" }

if (Test-Path "$RepoRoot\scripts\verify_real_gui_startup.ps1") {
    Write-Host "[5/6] Running real GUI startup verification..." -ForegroundColor Cyan
    powershell -NoProfile -ExecutionPolicy Bypass -File "$RepoRoot\scripts\verify_real_gui_startup.ps1" -Configuration Release
    if ($LASTEXITCODE -ne 0) { throw "GUI startup verification failed ($LASTEXITCODE)" }
}
Write-Host "[5/6] CTest & Real GUI workflows PASSED!" -ForegroundColor Green

# 6. Fast-forward-only publication to recovery branch
$Branch = (git -C $RepoRoot rev-parse --abbrev-ref HEAD).Trim()
if ($Branch -and $Branch -ne "HEAD" -and $Branch -ne "main") {
    Write-Host "[6/6] Publishing verified changes fast-forward-only to origin/$Branch..." -ForegroundColor Cyan
    git -C $RepoRoot push --ff-only origin $Branch
    if ($LASTEXITCODE -ne 0) {
        Write-Host "[WARN] Fast-forward push requires local commit or upstream pull first." -ForegroundColor Yellow
    } else {
        Write-Host "[6/6] Fast-forward push to origin/$Branch SUCCEEDED." -ForegroundColor Green
    }
}