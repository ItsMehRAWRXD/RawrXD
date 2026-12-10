# fix_gintern_phase3.ps1 — Fixes gIntern return clobber (id=97 / 'a') & closes P3-13 / P3-14
$ErrorActionPreference = "Stop"
$RgieDir    = "F:\rawrxd\src\asm\rgie"
$LiveCore   = Join-Path $RgieDir "rgie_core.asm"
$StagedCore = Join-Path $RgieDir "_staged_rgie\rgie_core.asm"

if (-not (Test-Path $LiveCore)) { throw "Missing $LiveCore" }
Copy-Item $LiveCore "$LiveCore.pre_gintern.bak" -Force

$liveSrc = Get-Content $LiveCore -Raw

# Extract verified gIntern PROC..ENDP from _staged_rgie\rgie_core.asm if available
$stagedGin = $null
if (Test-Path $StagedCore) {
    $stagedSrc = Get-Content $StagedCore -Raw
    if ($stagedSrc -match '(?ms)(gIntern\s+PROC\b.*?gIntern\s+ENDP)') {
        $stagedGin = $matches[1]
        Write-Host "[FOUND] Verified gIntern block in _staged_rgie\rgie_core.asm" -ForegroundColor Green
    }
}

if ($stagedGin -and ($liveSrc -match '(?ms)(gIntern\s+PROC\b.*?gIntern\s+ENDP)')) {
    $liveSrc = [regex]::Replace($liveSrc, '(?ms)(gIntern\s+PROC\b.*?gIntern\s+ENDP)', $stagedGin, 1)
    Write-Host "[PATCHED] Replaced gIntern PROC..ENDP from _staged_rgie\rgie_core.asm" -ForegroundColor Green
} else {
    throw "Could not locate gIntern PROC..ENDP block cleanly; inspect lines 186-255 of $LiveCore"
}

# Audit lines 1245-1280 for RGIE_ABI_WRAP invocations around GenesisIntern / gIntern
$lines = $liveSrc -split "`r?`n"
$start = [Math]::Max(0, 1245)
$end   = [Math]::Min($lines.Count - 1, 1280)
Write-Host "`n=== [AUDIT] RGIE_ABI_WRAP lines $($start+1)..$($end+1) ===" -ForegroundColor Cyan
for ($i = $start; $i -le $end; $i++) {
    if ($lines[$i] -match 'Intern|RGIE_ABI_WRAP') {
        Write-Host ("{0,4}: {1}" -f ($i + 1), $lines[$i])
    }
}

Set-Content -Path $LiveCore -Value $liveSrc -Encoding ASCII

# Re-run Phase 2 -> Phase 3 orchestration script to rebuild rgie_engine.lib and execute rgie_cert_harness.exe
Write-Host "`n=== [EXEC] Running execute_phase2_to_phase3.ps1 ===" -ForegroundColor Cyan
powershell -ExecutionPolicy Bypass -File "F:\rawrxd\execute_phase2_to_phase3.ps1"