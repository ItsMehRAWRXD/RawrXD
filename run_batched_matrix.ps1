$ErrorActionPreference = "Continue"
$exe = "F:\rawrxd\build\bin-msvc\Release\reap_vulkan_dual_gpu_entropy_parity.exe"
$pkg = "E:\reap_build\cd01_gemma3\gemma3.reapsc"
$evDir = "F:\rawrxd\evidence\batched_matrix_945a037121"
New-Item -ItemType Directory -Force -Path $evDir | Out-Null

$tiers = @(1, 2, 4, 8, 32, 128, 638)
$passed = 0
$total = 0

function Run-Config {
    param(
        [string]$modeName,
        [array]$modeArgs,
        [int]$tier
    )
    $script:total++
    $log = "$evDir\$($modeName)_batched_${tier}.log"
    Write-Host "[$modeName blocks=$tier] Running..."
    $out = & $exe --package $pkg @($modeArgs) --batched --expect-blocks $tier 2>&1
    $code = $LASTEXITCODE
    $out | Out-File $log -Encoding utf8
    Add-Content -Path $log -Value ("`nEXITCODE=" + $code)
    
    $passed = ($out | Select-String -Pattern "ENTROPY_PARITY mode=.*PASS") -ne $null
    if ($passed) {
        Write-Host "  PASS (exit=$code)"
        $script:passed++
    } else {
        Write-Host "  FAIL (exit=$code)"
        $out | Select-String -Pattern "TELEMETRY_FAIL|COUNT_MISMATCH|MISMATCH|GPU_FAIL" | Select-Object -First 5 | ForEach-Object { Write-Host "    $_" }
    }
}

Write-Host "=== R9700 (--ordinal 0) ==="
foreach ($t in $tiers) { Run-Config -modeName "r9700" -modeArgs @("--ordinal","0") -tier $t }

Write-Host "`n=== RX 7800 XT (--ordinal 2) ==="
foreach ($t in $tiers) { Run-Config -modeName "rx7800xt" -modeArgs @("--ordinal","2") -tier $t }

$script:total++
$log = "$evDir\dualgpu_batched_638.log"
Write-Host "[dualgpu blocks=638] Running..."
$out = & $exe --package $pkg --ordinal 0 --ordinal 2 --concurrent --batched --expect-blocks 638 2>&1
$code = $LASTEXITCODE
$out | Out-File $log -Encoding utf8
Add-Content -Path $log -Value ("`nEXITCODE=" + $code)

$passed = ($out | Select-String -Pattern "ENTROPY_PARITY mode=concurrent+batched devices=2 PASS") -ne $null
if ($passed) {
    Write-Host "  PASS (exit=$code)"
    $script:passed++
} else {
    Write-Host "  FAIL (exit=$code)"
    $out | Select-String -Pattern "TELEMETRY_FAIL|COUNT_MISMATCH|MISMATCH|GPU_FAIL" | Select-Object -First 5 | ForEach-Object { Write-Host "    $_" }
}

Write-Host "`n=========================================="
Write-Host "RESULTS: $($script:passed)/$($script:total) passed"
if ($script:passed -eq $script:total) {
    Write-Host "ALL BATCHED MATRIX TESTS PASSED"
    exit 0
} else {
    Write-Host "SOME TESTS FAILED"
    exit 1
}
