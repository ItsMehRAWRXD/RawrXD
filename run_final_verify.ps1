$ErrorActionPreference = "Continue"
$exe = "F:\rawrxd\build\bin-msvc\Release\reap_vulkan_dual_gpu_entropy_parity.exe"
$pkg = "E:/reap_build/cd01_gemma3/gemma3.reapsc"
$evDir = "F:\rawrxd\evidence\final_verify_bf9c36395c"
New-Item -ItemType Directory -Force -Path $evDir | Out-Null

$allPass = $true

Write-Host "=== FINAL 638-BLOCK BATCHED VERIFICATION (commit bf9c36395c) ==="

Write-Host "`n--- R9700 (--ordinal 0) ---"
$out = & $exe --package $pkg --ordinal 0 --batched --expect-blocks 638 2>&1
$code = $LASTEXITCODE
$out | Out-File "$evDir\r9700_638.log" -Encoding utf8
$out | Select-String -Pattern "ENTROPY_PARITY|TELEMETRY|DEVICE ordinal" | Select-Object -Last 5
Write-Host "EXIT=$code"
if ($code -ne 0 -or ($out | Select-String -Pattern "PASS") -eq $null) { $allPass = $false }

Write-Host "`n--- RX 7800 XT (--ordinal 2) ---"
$out = & $exe --package $pkg --ordinal 2 --batched --expect-blocks 638 2>&1
$code = $LASTEXITCODE
$out | Out-File "$evDir\rx7800xt_638.log" -Encoding utf8
$out | Select-String -Pattern "ENTROPY_PARITY|TELEMETRY|DEVICE ordinal" | Select-Object -Last 5
Write-Host "EXIT=$code"
if ($code -ne 0 -or ($out | Select-String -Pattern "PASS") -eq $null) { $allPass = $false }

Write-Host "`n--- Dual-GPU Concurrent ---"
$out = & $exe --package $pkg --ordinal 0 --ordinal 2 --concurrent --batched --expect-blocks 638 2>&1
$code = $LASTEXITCODE
$out | Out-File "$evDir\dualgpu_638.log" -Encoding utf8
$out | Select-String -Pattern "ENTROPY_PARITY|TELEMETRY|DEVICE ordinal|CONCURRENT_OVERLAP" | Select-Object -Last 8
Write-Host "EXIT=$code"
if ($code -ne 0 -or ($out | Select-String -Pattern "PASS") -eq $null) { $allPass = $false }

Write-Host "`n=========================================="
if ($allPass) {
    Write-Host "ALL THREE FINAL VERIFICATION TESTS PASSED"
    exit 0
} else {
    Write-Host "SOME TESTS FAILED"
    exit 1
}
