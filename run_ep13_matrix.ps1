# run_ep13_matrix.ps1 — Complete Remaining EP13 GPU Entropy Matrix Points
# Uses correct device indices: 0 = R9700, 2 = RX 7800 XT
$ErrorActionPreference = "Stop"

$repoRoot = "F:\rawrxd"
$exePath = Join-Path $repoRoot "build\bin-msvc\Release\reap_vulkan_dual_gpu_entropy_parity.exe"
$pkgPath = "E:\reap_build\cd01_gemma3\gemma3.reapsc"
$evidenceDir = Join-Path $repoRoot "build\entropy_evidence"

New-Item -ItemType Directory -Force -Path $evidenceDir | Out-Null

if (-not (Test-Path $exePath)) {
    Write-Error "[FAIL] Executable not found: $exePath"
    exit 1
}
if (-not (Test-Path $pkgPath)) {
    Write-Error "[FAIL] Package not found: $pkgPath"
    exit 1
}

$Devices = @(0, 2)
$Modes = @("sequential", "batched")
$BlockTiers = @(4, 64, 512, 0)

$passed = 0
$failed = 0

foreach ($dev in $Devices) {
    foreach ($mode in $Modes) {
        foreach ($tier in $BlockTiers) {
            $label = if ($tier -eq 0) { "full" } else { "b$tier" }
            $logFile = Join-Path $evidenceDir "ep13_dev${dev}_${mode}_${label}.log"

            $cliArgs = @("--package", $pkgPath, "--ordinal", "$dev")
            if ($mode -eq "batched") { $cliArgs += "--batched" }
            if ($tier -gt 0) { $cliArgs += @("--max-blocks", "$tier", "--expect-blocks", "$tier") }

            Write-Host "[RUN EP13] dev=$dev | mode=$mode | tier=$label ..."
            $outFile = Join-Path $evidenceDir "ep13_dev${dev}_${mode}_${label}.out"
            $errFile = Join-Path $evidenceDir "ep13_dev${dev}_${mode}_${label}.err"
            $proc = Start-Process -FilePath $exePath -ArgumentList $cliArgs -Wait -PassThru -NoNewWindow -RedirectStandardOutput $outFile -RedirectStandardError $errFile
            $rc = $proc.ExitCode
            # Merge output and error into single log file
            Get-Content $outFile | Add-Content $logFile
            Get-Content $errFile | Add-Content $logFile

            if ($rc -ne 0) {
                Write-Host "[FAIL EP13] dev=$dev | mode=$mode | tier=$label exit=$rc (see $logFile)" -ForegroundColor Red
                $failed++
            } else {
                Write-Host "[PASS EP13] dev=$dev | mode=$mode | tier=$label" -ForegroundColor Green
                $passed++
            }
        }
    }
}

# Concurrent dual-GPU stress point (R9700 + RX 7800 XT simultaneously)
Write-Host "`n[RUN EP13] Concurrent dual-GPU batched stress..."
$j0 = Start-Job -ScriptBlock {
    param($exe, $pkg, $out)
    & $exe --package $pkg --ordinal 0 --max-blocks 512 --expect-blocks 512 --batched *> $out
    exit $LASTEXITCODE
} -ArgumentList $exePath, $pkgPath, (Join-Path $evidenceDir "ep13_concurrent_dev0.log")

$j1 = Start-Job -ScriptBlock {
    param($exe, $pkg, $out)
    & $exe --package $pkg --ordinal 2 --max-blocks 512 --expect-blocks 512 --batched *> $out
    exit $LASTEXITCODE
} -ArgumentList $exePath, $pkgPath, (Join-Path $evidenceDir "ep13_concurrent_dev2.log")

Wait-Job $j0, $j1 | Out-Null
if ($j0.State -ne "Completed" -or $j1.State -ne "Completed") {
    Write-Host "[FAIL EP13] Concurrent dual-GPU job did not complete." -ForegroundColor Red
    Receive-Job $j0; Receive-Job $j1
    Remove-Job $j0, $j1
    $failed++
} else {
    $r0 = Receive-Job $j0
    $r1 = Receive-Job $j1
    Write-Host "[PASS EP13] Concurrent dual-GPU batched stress (dev0 exit=$r0, dev2 exit=$r1)" -ForegroundColor Green
    $passed++
}
Remove-Job $j0, $j1

# Refresh SHA-256 manifest with EP13 logs
$manifestPath = Join-Path $evidenceDir "sha256_manifest.txt"
"=== EP13 Entropy Matrix Evidence ===" | Add-Content $manifestPath
"Generated: $(Get-Date -Format 'o')" | Add-Content $manifestPath
"" | Add-Content $manifestPath
Get-ChildItem -Path $evidenceDir -Filter "ep13_*.log" | ForEach-Object {
    $h = (Get-FileHash -LiteralPath $_.FullName -Algorithm SHA256).Hash
    "$h  $($_.Name)" | Add-Content $manifestPath
}
"" | Add-Content $manifestPath

Write-Host "`n[EP13 SUMMARY] passed=$passed failed=$failed" -ForegroundColor Green
if ($failed -gt 0) {
    Write-Host "[FAIL] $failed EP13 matrix point(s) failed." -ForegroundColor Red
    exit 1
}
Write-Host "[SEALED EP13] All GPU entropy matrix points verified." -ForegroundColor Green
exit 0
