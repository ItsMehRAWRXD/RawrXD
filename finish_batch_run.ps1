# finish_batch_run.ps1 — Inspects ResidencyManager failure, runs remaining 7 tests, patches vulkan_compute, finds llama-simple
$ErrorActionPreference = "Stop"
$Root = "F:\rawrxd"
Set-Location $Root

# 1. Print exact context around line 53 of tests/test_residency_manager.cpp & acquire()/evict in ResidencyManager.cpp
Write-Host "=== [DIAG 1] tests/test_residency_manager.cpp (lines 1..75) ===" -ForegroundColor Cyan
Get-Content "$Root\tests\test_residency_manager.cpp" | Select-Object -First 75 | ForEach-Object -Begin { $ln = 1 } -Process {
    Write-Host ("{0,3}: {1}" -f $ln, $_); $ln++
}

Write-Host "`n=== [DIAG 2] src/core/ResidencyManager.cpp (acquire / evict / pin / budget / MapViewOfFile / SliceLease) ===" -ForegroundColor Cyan
Select-String -Path "$Root\src\core\ResidencyManager.cpp" -Pattern "acquire|evict|pin|budget|MapViewOfFile|SliceLease" -Context 2,6 | ForEach-Object {
    Write-Host ("--- Line {0} ---" -f $_.LineNumber) -ForegroundColor Yellow
    $_.Context.PreContext  | ForEach-Object { Write-Host "  $_" }
    Write-Host "  $($_.Line)" -ForegroundColor Green
    $_.Context.PostContext | ForEach-Object { Write-Host "  $_" }
}

# 2. Run the remaining 7 already-linked test executables right now
Write-Host "`n=== [TESTS 2-8] Running Remaining 7 Compiled Verification Suites ===" -ForegroundColor Cyan
$RemainingTests = @(
    "test_rgie_gpu_dual_cert.exe",
    "test_rgie_beacon_quant.exe",
    "test_rgie_slicer_ntcopy.exe",
    "test_rgie_scheduler_hid.exe",
    "test_rgie_synth_abi.exe",
    "test_vulkan_fence_guard.exe",
    "rgie_full_stack_cert.exe"
)

foreach ($exeName in $RemainingTests) {
    $exeFile = Get-ChildItem -Path "$Root\build" -Recurse -Filter $exeName -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($exeFile) {
        Write-Host "`n--- Running $exeName ---" -ForegroundColor Cyan
        & $exeFile.FullName
        $code = $LASTEXITCODE
        $color = if ($code -eq 0) { "Green" } else { "Red" }
        Write-Host "[$exeName] Exit Code: $code" -ForegroundColor $color
    } else {
        Write-Warning "[MISSING] $exeName not found under $Root\build"
    }
}

# 3. Apply bounded fence guard patch to vulkan_compute.h & vulkan_compute.cpp
Write-Host "`n=== [VULKAN PATCH] Applying WaitForFenceBounded to vulkan_compute.h/.cpp ===" -ForegroundColor Cyan
$vkHdr = Get-ChildItem -Path $Root -Recurse -Filter "vulkan_compute.h" | Select-Object -First 1
$vkCpp = Get-ChildItem -Path $Root -Recurse -Filter "vulkan_compute.cpp" | Select-Object -First 1
if ($vkHdr -and $vkCpp) {
    Copy-Item $vkHdr.FullName "$($vkHdr.FullName).bak" -Force
    Copy-Item $vkCpp.FullName "$($vkCpp.FullName).bak" -Force

    $h = Get-Content $vkHdr.FullName -Raw
    if ($h -notmatch "vulkan_fence_guard\.hpp") { $h = "#include `"gpu/vulkan_fence_guard.hpp`"`r`n" + $h }
    $h = $h -replace 'timeoutNs\s*=\s*UINT64_MAX', 'timeoutNs = rawrxd::gpu::kDefaultBoundedFenceTimeoutNs'
    Set-Content -Path $vkHdr.FullName -Value $h -Encoding UTF8

    $c = Get-Content $vkCpp.FullName -Raw
    $c = $c -replace 'vkWaitForFences\s*\(\s*([^,]+),\s*1\s*,\s*&?([^,]+),\s*VK_TRUE\s*,\s*([^)]+)\)', 'rawrxd::gpu::WaitForFenceBounded($1, $2, $3)'
    Set-Content -Path $vkCpp.FullName -Value $c -Encoding UTF8
    Write-Host "[PATCHED] $($vkHdr.FullName) & $($vkCpp.FullName)" -ForegroundColor Green
}

# 4. Locate llama-simple.exe
Write-Host "`n=== [LOCATE] Searching for llama-simple.exe ===" -ForegroundColor Cyan
Get-ChildItem -Path @("F:\rawrxd", "E:\", "G:\~dev") -Filter "llama-simple.exe" -Recurse -ErrorAction SilentlyContinue |
    Select-Object -First 3 | ForEach-Object { Write-Host "[FOUND] $($_.FullName)" -ForegroundColor Green }
