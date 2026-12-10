# ==============================================================================
# recover_residency_and_build.ps1
# Signature-Based Reconciliation of ResidencyManager.cpp + Continuous Build
# ==============================================================================
$ErrorActionPreference = "Stop"
$RepoRoot = "F:\rawrxd"
Set-Location $RepoRoot

$Stamp     = (Get-Date).ToUniversalTime().ToString("yyyyMMdd_HHmmss")
$AuditDir  = Join-Path $RepoRoot "_recovery_audit_$Stamp"
New-Item -ItemType Directory -Force -Path $AuditDir | Out-Null

$HppPath   = Join-Path $RepoRoot "src\deep2\ResidencyManager.hpp"
$CppPath   = Join-Path $RepoRoot "src\deep2\ResidencyManager.cpp"

# ------------------------------------------------------------------------------
# Batch 1.1 & 1.2: Preserve Dirty Tree & Record Exact Local/Remote Identities
# ------------------------------------------------------------------------------
Copy-Item $HppPath (Join-Path $AuditDir "ResidencyManager.hpp.orig") -Force
Copy-Item $CppPath (Join-Path $AuditDir "ResidencyManager.cpp.orig") -Force
git -C $RepoRoot diff > (Join-Path $AuditDir "working_tree.patch") 2>$null

$LocalHead  = (git -C $RepoRoot rev-parse HEAD 2>$null).Trim()
$BranchName = (git -C $RepoRoot rev-parse --abbrev-ref HEAD 2>$null).Trim()
$RemoteHead = (git -C $RepoRoot rev-parse "origin/$BranchName" 2>$null).Trim()
$DirtyFiles = @(git -C $RepoRoot status --porcelain 2>$null)

Write-Host "[GIT] Branch=$BranchName | LocalHEAD=$LocalHead | RemoteHEAD=$RemoteHead | Dirty=$($DirtyFiles.Count)" -ForegroundColor Cyan

# ------------------------------------------------------------------------------
# Batch 1.3 .. 1.14: Signature-Driven Semantic Reconciliation of ResidencyManager
# ------------------------------------------------------------------------------
$hppText  = Get-Content $HppPath -Raw
$hppLines = Get-Content $HppPath

# Detect methods already defined inline in ResidencyManager.hpp (e.g., AcquireLease)
$InlineInHpp = New-Object System.Collections.Generic.HashSet[string]
for ($i = 0; $i -lt $hppLines.Count; $i++) {
    $l = ($hppLines[$i] -replace '//.*$', '').Trim()
    if ($l -match '^(?:[\w:<>&*\s]+?\s+)?([A-Za-z_~][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?\{') {
        [void]$InlineInHpp.Add($Matches[1])
    } elseif ($l -match '^(?:[\w:<>&*\s]+?\s+)?([A-Za-z_~][A-Za-z0-9_]*)\s*\([^;]*\)\s*(?:const\s*)?(?:noexcept\s*)?$' -and
              ($i + 1 -lt $hppLines.Count) -and ($hppLines[$i + 1].Trim().StartsWith('{'))) {
        [void]$InlineInHpp.Add($Matches[1])
    }
}

# Extract all candidate ResidencyManager::Method blocks semantically from .cpp
$cppLines   = Get-Content $CppPath
$Preamble   = New-Object System.Collections.Generic.List[string]
$Candidates = @{}  # methodName -> List of candidate blocks

$i = 0
$inPreamble = $true
while ($i -lt $cppLines.Count) {
    $line = $cppLines[$i]

    # Match start of any ResidencyManager::MethodName(...) definition
    if ($line -match 'ResidencyManager::([A-Za-z_~][A-Za-z0-9_]*)\s*\(') {
        $inPreamble = $false
        $mName = $Matches[1]
        $blk   = New-Object System.Collections.Generic.List[string]
        $depth = 0
        $opened = $false
        $hasPrematureBreak = $false
        $j = $i

        while ($j -lt $cppLines.Count) {
            $cur = $cppLines[$j]

            # Detect malformed unclosed function followed immediately by another signature
            if ($j -gt $i -and $depth -gt 0 -and $cur -match '^\s*(?:[\w:<>&*\s]+\s+)?ResidencyManager::[A-Za-z_~][A-Za-z0-9_]*\s*\(') {
                $hasPrematureBreak = $true
                break
            }

            $blk.Add($cur)
            $clean = ($cur -replace '"(?:\\.|[^"\\])*"', '""') -replace '//.*$', ''
            foreach ($ch in $clean.ToCharArray()) {
                if ($ch -eq '{') { $depth++; $opened = $true }
                elseif ($ch -eq '}') { $depth-- }
            }

            if ($opened -and $depth -le 0) {
                $j++
                break
            }
            $j++
        }

        if (-not $Candidates.ContainsKey($mName)) {
            $Candidates[$mName] = New-Object System.Collections.Generic.List[object]
        }
        $Candidates[$mName].Add([pscustomobject]@{
            MethodName = $mName
            StartLine  = $i + 1
            EndLine    = $j
            Complete   = ($opened -and $depth -eq 0 -and -not $hasPrematureBreak)
            LineCount  = $blk.Count
            Text       = ($blk -join "`r`n")
            Lines      = $blk
        })

        $i = $j
        continue
    }

    if ($inPreamble) {
        $Preamble.Add($line)
    }
    $i++
}

# Semantic selection rules per method:
# 1. Skip any method already defined inline in ResidencyManager.hpp (prevents LNK2005/C2084)
# 2. Prefer Complete blocks over truncated fragments
# 3. For AcquireAsync, align return type with ResidencyManager.hpp declaration
# 4. For all other methods, select the longest Complete implementation (preserving real logic)
$HppWantsFutureAcquire = ($hppText -match 'std::future<[^>]+>\s+AcquireAsync\s*\(')

$ReconciledLines = New-Object System.Collections.Generic.List[string]
foreach ($pl in $Preamble) { $ReconciledLines.Add($pl) }
$ReconciledLines.Add("")

$MethodAudit = [ordered]@{}
foreach ($mName in $Candidates.Keys) {
    if ($InlineInHpp.Contains($mName)) {
        $MethodAudit[$mName] = "OMITTED_OUT_OF_LINE (defined inline in ResidencyManager.hpp)"
        continue
    }

    $opts = $Candidates[$mName]
    $completeOpts = @($opts | Where-Object { $_.Complete })

    $chosen = $null
    if ($mName -eq "AcquireAsync" -and $completeOpts.Count -gt 1) {
        if ($HppWantsFutureAcquire) {
            $chosen = ($completeOpts | Where-Object { $_.Text -match 'promise' } | Select-Object -First 1)
        } else {
            $chosen = ($completeOpts | Where-Object { $_.Text -notmatch 'promise' } | Select-Object -First 1)
        }
    }
    if (-not $chosen -and $completeOpts.Count -gt 0) {
        $chosen = ($completeOpts | Sort-Object LineCount -Descending | Select-Object -First 1)
    }
    if (-not $chosen) {
        # Repair unclosed block by appending missing closing brace if needed
        $fallback = ($opts | Sort-Object LineCount -Descending | Select-Object -First 1)
        $fallback.Lines.Add("}")
        $chosen = $fallback
        $MethodAudit[$mName] = "REPAIRED_BRACE (lines $($chosen.StartLine)..$($chosen.EndLine))"
    } else {
        $MethodAudit[$mName] = "RETAINED_COMPLETE ($($opts.Count) candidates -> lines $($chosen.StartLine)..$($chosen.EndLine))"
    }

    foreach ($l in $chosen.Lines) { $ReconciledLines.Add($l) }
    $ReconciledLines.Add("")
}

Set-Content $CppPath -Value $ReconciledLines -Encoding UTF8
Write-Host "[RECONCILE] Wrote semantic ResidencyManager.cpp ($($MethodAudit.Count) methods audited)" -ForegroundColor Green

# ------------------------------------------------------------------------------
# Integration Batch: Sequential Target Builds -> Full Release -> CTest -> GUI
# ------------------------------------------------------------------------------
$Targets = @(
    "rawrxd_gpu_compute",
    "deep2_exec_trace",
    "reap_zero_mla_test",
    "RawrXD-Win32IDE-Native",
    "RawrXD-IDE"
)

$TargetResults = [ordered]@{}
$AllTargetsOk  = $true

foreach ($tgt in $Targets) {
    Write-Host "[BUILD] Building target: $tgt (Release)..." -ForegroundColor Cyan
    $logFile = Join-Path $AuditDir "build_$tgt.log"
    cmake --build build --config Release --target $tgt --parallel 8 > $logFile 2>&1
    $ec = $LASTEXITCODE
    $TargetResults[$tgt] = [ordered]@{ exit_code = $ec; passed = ($ec -eq 0); log = $logFile }
    if ($ec -eq 0) {
        Write-Host "  [PASS] $tgt" -ForegroundColor Green
    } else {
        Write-Host "  [FAIL] $tgt (exit $ec) - inspect $logFile" -ForegroundColor Red
        $AllTargetsOk = $false
        break
    }
}

$FullBuildExit = $null
$CTestExit     = $null
$GuiSmokeExit  = $null

if ($AllTargetsOk) {
    Write-Host "[BUILD] Running full Release build..." -ForegroundColor Cyan
    cmake --build build --config Release --parallel 8 > (Join-Path $AuditDir "build_full_release.log") 2>&1
    $FullBuildExit = $LASTEXITCODE

    if ($FullBuildExit -eq 0) {
        Write-Host "[CTEST] Running full Release CTest suite..." -ForegroundColor Cyan
        ctest --test-dir build -C Release --output-on-failure > (Join-Path $AuditDir "ctest_release.log") 2>&1
        $CTestExit = $LASTEXITCODE
    }

    if ($CTestExit -eq 0 -and (Test-Path ".\scripts\verify_real_gui_startup.ps1")) {
        Write-Host "[GUI] Running verify_real_gui_startup.ps1..." -ForegroundColor Cyan
        powershell -NoProfile -ExecutionPolicy Bypass -File .\scripts\verify_real_gui_startup.ps1 -Configuration Release > (Join-Path $AuditDir "gui_smoke.log") 2>&1
        $GuiSmokeExit = $LASTEXITCODE
    }
}

# Emit honest, fail-closed receipt (PROMOTE=0 enforced until all 24 gates verified)
$Receipt = [ordered]@{
    timestamp_utc       = (Get-Date).ToUniversalTime().ToString("o")
    branch              = $BranchName
    local_head          = $LocalHead
    remote_head         = $RemoteHead
    audit_dir           = $AuditDir
    residency_methods   = $MethodAudit
    target_builds       = $TargetResults
    full_release_exit   = $FullBuildExit
    ctest_exit          = $CTestExit
    gui_smoke_exit      = $GuiSmokeExit
    promote_eligibility = 0
}

$ReceiptPath = Join-Path $RepoRoot "recovery_batch_receipt.json"
$Receipt | ConvertTo-Json -Depth 6 | Set-Content $ReceiptPath -Encoding UTF8
Write-Host "[RECEIPT] Saved $ReceiptPath (PROMOTE=0)" -ForegroundColor Cyan

if (-not $AllTargetsOk -or $FullBuildExit -ne 0 -or $CTestExit -ne 0) {
    exit 1
}
exit 0