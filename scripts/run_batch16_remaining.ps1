# F:\rawrxd\scripts\run_batch16_remaining.ps1
# Executes remaining Batch 16 closure gates B16.06 - B16.15 from commit be448a1938b39cd7f6d5950430ae3198e710ffbd
# Zero dependency on unbounded GPU waits, strict timeouts, exit-code 77 = skip not pass
$ErrorActionPreference = "Stop"
Set-Location "F:\rawrxd"

# 0. Verify exact synchronized baseline
$ExpectedHead = "be448a1938b39cd7f6d5950430ae3198e710ffbd"
$CurrentHead = (git rev-parse HEAD).Trim()
if ($CurrentHead -ne $ExpectedHead) {
    throw "HEAD mismatch! Expected $ExpectedHead, got $CurrentHead. Aborting."
}
if ((git status --porcelain)) {
    throw "Working tree is not clean. Commit or stash changes before running certification."
}

$ReceiptDir = "F:\rawrxd\evidence\BATCH16_CLOSURE_$($CurrentHead.Substring(0,10))"
New-Item -ItemType Directory -Force -Path $ReceiptDir | Out-Null

Write-Host "=== Batch 16 Closure Starting at HEAD $CurrentHead ===" -ForegroundColor Cyan

function Invoke-BoundedCTest {
    param(
        [string]$TaskId,
        [string]$Regex,
        [int]$TimeoutSec = 90,
        [hashtable]$ExtraEnv = @{}
    )
    Write-Host "`n=== [$TaskId] Running CTest: $Regex (Timeout: ${TimeoutSec}s) ===" -ForegroundColor Cyan
    $XmlOut = Join-Path $ReceiptDir "$TaskId.xml"
    $LogOut = Join-Path $ReceiptDir "$TaskId.log"

    foreach ($k in $ExtraEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $ExtraEnv[$k], "Process") }

    $proc = Start-Process -FilePath "ctest" `
        -ArgumentList "--test-dir", "F:\rawrxd\build", "-C", "Release", "-R", "`"$Regex`"", "--timeout", "$TimeoutSec", "--output-on-failure", "--output-junit", "`"$XmlOut`"" `
        -RedirectStandardOutput $LogOut -RedirectStandardError "$LogOut.err" -Wait -PassThru

    foreach ($k in $ExtraEnv.Keys) { [Environment]::SetEnvironmentVariable($k, $null, "Process") }

    # Parse JUnit XML to strictly separate executed passes from skips (exit code 77)
    if (Test-Path $XmlOut) {
        [xml]$junit = Get-Content $XmlOut
        foreach ($tc in $junit.testsuite.testcase) {
            $status = if ($tc.skipped) { "SKIPPED (exit 77)" } elseif ($tc.failure) { "FAILED" } else { "EXECUTED PASS" }
            Write-Host "  -> $($tc.name): $status ($($tc.time)s)"
        }
    }

    if ($proc.ExitCode -ne 0) {
        Write-Warning "[$TaskId] exited with code $($proc.ExitCode). Inspect $LogOut."
        return $false
    }
    return $true
}

# B16.07: Build remaining Deep2 targets
Write-Host "`n=== [B16.07] Building all Deep2 Release targets ===" -ForegroundColor Cyan
cmake --build F:\rawrxd\build --config Release --target deep2_h11_prefill_parity deep2_persistent_kv_smoke deep2_argmax_fixtures | Tee-Object -FilePath "$ReceiptDir\B16.07_build.log"
if ($LASTEXITCODE -ne 0) { throw "B16.07 Build failed." }

# B16.08 & B16.09: H11 & Persistent KV (may return 77 if no real model fixture)
$h11Ok = Invoke-BoundedCTest -TaskId "B16.08_B16.09_Deep2" -Regex "deep2_h11_prefill_parity|deep2_persistent_kv_smoke" -TimeoutSec 120

# B16.10: Bounded Vulkan fence regression
$fenceOk = Invoke-BoundedCTest -TaskId "B16.10_VulkanFence" -Regex "vulkan_fence|fence_guard" -TimeoutSec 45
if (-not $fenceOk) { throw "B16.10 Bounded Vulkan fence check failed. Halting before GPU stress." }

# B16.11: R9700 Isolated GPU Certification
$r9700Ok = Invoke-BoundedCTest -TaskId "B16.11_R9700" -Regex "r9700" -TimeoutSec 120 -ExtraEnv @{ "RAWRXD_GPU_SELECT" = "R9700"; "RAWRXD_DISABLE_CPU_FALLBACK" = "1" }
if (-not $r9700Ok) { throw "B16.11 R9700 isolated certification failed or hit TDR. Halting." }

# B16.12: RX 7800 XT Isolated GPU Certification
$rx7800Ok = Invoke-BoundedCTest -TaskId "B16.12_RX7800XT" -Regex "rx7800" -TimeoutSec 120 -ExtraEnv @{ "RAWRXD_GPU_SELECT" = "RX7800XT"; "RAWRXD_DISABLE_CPU_FALLBACK" = "1" }
if (-not $rx7800Ok) { throw "B16.12 RX 7800 XT isolated certification failed or hit TDR. Halting." }

# B16.13: Dual-GPU Entropy & Residency Parity
$dualOk = Invoke-BoundedCTest -TaskId "B16.13_DualGPU_Parity" -Regex "vulkan_dual_gpu_entropy_parity" -TimeoutSec 150 -ExtraEnv @{ "RAWRXD_DISABLE_CPU_FALLBACK" = "1" }
if (-not $dualOk) { throw "B16.13 Dual-GPU parity check failed. Halting." }

# B16.14: Real Win32IDE GUI Startup
Write-Host "`n=== [B16.14] Verifying Real Win32IDE GUI Startup ===" -ForegroundColor Cyan
powershell -NoProfile -ExecutionPolicy Bypass -File F:\rawrxd\scripts\verify_real_gui_startup.ps1 -Mode ide | Tee-Object -FilePath "$ReceiptDir\B16.14_gui.log"

# B16.06 & B16.15: SHA-256 Manifest
Write-Host "`n=== [B16.06 & B16.15] Generating SHA-256 Certification Receipts ===" -ForegroundColor Cyan
$Binaries = Get-ChildItem "F:\rawrxd\build\bin\Release\*.exe", "F:\rawrxd\build\bin\Release\*.dll" -ErrorAction SilentlyContinue
$Receipts = Get-ChildItem "$ReceiptDir\*" -File

$ManifestPath = "$ReceiptDir\SHA256_CERTIFICATION_MANIFEST.txt"
"COMMIT: $CurrentHead" | Out-File $ManifestPath -Encoding UTF8
"TIMESTAMP_UTC: $((Get-Date).ToUniversalTime().ToString('o'))" | Out-File $ManifestPath -Append -Encoding UTF8
"--- ARTIFACTS ---" | Out-File $ManifestPath -Append -Encoding UTF8

foreach ($item in ($Binaries + $Receipts)) {
    $hash = (Get-FileHash $item.FullName -Algorithm SHA256).Hash
    "$hash  $($item.Name)  ($($item.Length) bytes)" | Out-File $ManifestPath -Append -Encoding UTF8
}

Write-Host "`nBatch 16 execution complete. Inspect $ManifestPath and XML reports before committing." -ForegroundColor Green