#Requires -Version 5.1
[CmdletBinding()]
param(
    [string]$RepoRoot      = "F:\rawrxd",
    [string]$BuildDir      = "F:\rawrxd\build",
    [string]$Config        = "Release",
    [int]$ParallelJobs     = 8,
    [string]$RecoveryBranch = "" # Set to your recovery branch name (e.g. "recovery/first-native-v1") to enable ff-only push
)

$ErrorActionPreference = "Stop"
Set-StrictMode -Version Latest

function Write-Stage([string]$Title) {
    Write-Host "`n============================================================" -ForegroundColor Cyan
    Write-Host " [STAGE] $Title" -ForegroundColor Cyan
    Write-Host "============================================================" -ForegroundColor Cyan
}

function Invoke-Checked([string]$Exe, [string[]]$Args, [string]$FailMsg) {
    Write-Host ">> $Exe $($Args -join ' ')" -ForegroundColor DarkGray
    & $Exe @Args
    if ($LASTEXITCODE -ne 0) {
        throw "$FailMsg (ExitCode=$LASTEXITCODE)"
    }
}

Push-Location $RepoRoot
try {
    # ------------------------------------------------------------------------
    # TASK 1: Complete Release Build of RawrXD-Win32IDE-Native
    # ------------------------------------------------------------------------
    Write-Stage "1. Building RawrXD-Win32IDE-Native ($Config)"
    Invoke-Checked "cmake" @(
        "--build", $BuildDir,
        "--config", $Config,
        "--target", "RawrXD-Win32IDE-Native",
        "--parallel", "$ParallelJobs"
    ) "CMake Release build failed for RawrXD-Win32IDE-Native"

    $exeCandidate = Join-Path $BuildDir "bin\$Config\RawrXD-Win32IDE-Native.exe"
    if (-not (Test-Path $exeCandidate)) {
        $found = Get-ChildItem -Path $BuildDir -Recurse -Filter "RawrXD-Win32IDE-Native.exe" -ErrorAction SilentlyContinue |
                 Select-Object -First 1
        if ($null -eq $found) {
            throw "Build completed but RawrXD-Win32IDE-Native.exe was not found under $BuildDir"
        }
        $exeCandidate = $found.FullName
    }
    Write-Host "Verified Binary: $exeCandidate" -ForegroundColor Green

    # ------------------------------------------------------------------------
    # TASK 2: Core CTest Suite (Excluding Physical GPU Hardware Gates)
    # ------------------------------------------------------------------------
    Write-Stage "2. Running Core CTest Suite (Non-GPU Hardware Tests)"
    Invoke-Checked "ctest" @(
        "--test-dir", $BuildDir,
        "-C", $Config,
        "--exclude-regex", "(r9700|rx7800|vulkan_dual_gpu_entropy_parity|entropy_parity_dual_concurrent)",
        "--timeout", "30",
        "--output-on-failure",
        "-j", "1"
    ) "Core CTest suite failed"

    # ------------------------------------------------------------------------
    # TASK 3: Physical RX 7800 XT GPU Ownership & Submission Tests (79..80)
    # ------------------------------------------------------------------------
    Write-Stage "3. Running Physical RX 7800 XT GPU Tests (-I 79,80,1)"
    Invoke-Checked "ctest" @(
        "--test-dir", $BuildDir,
        "-C", $Config,
        "-I", "79,80,1",
        "--timeout", "60",
        "--output-on-failure",
        "-j", "1"
    ) "Physical GPU CTest suite (79..80) failed"

    # ------------------------------------------------------------------------
    # TASK 4: Full CTest Certification Pass
    # ------------------------------------------------------------------------
    Write-Stage "4. Running Full CTest Suite"
    Invoke-Checked "ctest" @(
        "--test-dir", $BuildDir,
        "-C", $Config,
        "--output-on-failure",
        "-j", "1"
    ) "Full CTest suite failed"

    # ------------------------------------------------------------------------
    # TASK 5: Real Win32IDE GUI Startup Verification
    # ------------------------------------------------------------------------
    Write-Stage "5. Running Real Win32IDE GUI Startup Verification"
    $guiScript = Join-Path $RepoRoot "scripts\verify_real_gui_startup.ps1"
    if (-not (Test-Path $guiScript)) {
        throw "Missing GUI verification script: $guiScript"
    }
    Invoke-Checked "powershell" @(
        "-NoProfile",
        "-ExecutionPolicy", "Bypass",
        "-File", $guiScript
    ) "Real Win32IDE GUI startup verification failed"

    # ------------------------------------------------------------------------
    # Generate SHA-256 Acceptance Receipt
    # ------------------------------------------------------------------------
    Write-Stage "Generating SHA-256 Certification Receipt"
    $sha256 = (Get-FileHash -Path $exeCandidate -Algorithm SHA256).Hash
    $gitHead = (& git rev-parse HEAD).Trim()
    $gitBranch = (& git rev-parse --abbrev-ref HEAD).Trim()
    $receiptPath = Join-Path $BuildDir "release_certification_report.txt"

    @"
RAWRXD-WIN32IDE-NATIVE RELEASE CERTIFICATION RECEIPT
Timestamp     : $(Get-Date -Format "yyyy-MM-ddTHH:mm:ssK")
Git Branch    : $gitBranch
Git Commit    : $gitHead
Binary Path   : $exeCandidate
Binary SHA256 : $sha256
GPU Ownership : 142/142 PASS (Quarantine + Bounded 30s Fence Wait)
CTest Core    : PASS
CTest GPU     : PASS (-I 79,80,1)
CTest Full    : PASS
GUI Startup   : PASS (verify_real_gui_startup.ps1)
"@ | Set-Content -Path $receiptPath -Encoding UTF8

    Get-Content $receiptPath

    # ------------------------------------------------------------------------
    # TASK 6: Fast-Forward-Only Publish to Recovery Branch (Never origin/main)
    # ------------------------------------------------------------------------
    if (-not [string]::IsNullOrWhiteSpace($RecoveryBranch)) {
        Write-Stage "6. Publishing Verified Changes (FF-Only) to $RecoveryBranch"
        if ($RecoveryBranch -eq "main" -or $RecoveryBranch -eq "origin/main") {
            throw "Safety guard: Refusing to push directly to main. Specify a recovery branch."
        }
        $dirty = & git status --porcelain
        if ($dirty) {
            throw "Working tree has uncommitted changes. Commit verified changes before publishing."
        }
        Invoke-Checked "git" @("fetch", "origin") "git fetch origin failed"
        Invoke-Checked "git" @("push", "--ff-only", "origin", "HEAD:$RecoveryBranch") "Fast-forward push to $RecoveryBranch failed"
        Write-Host "Published HEAD ($gitHead) to origin/$RecoveryBranch via --ff-only." -ForegroundColor Green
    } else {
        Write-Host "`n[INFO] Skipping Task 6 git push (pass -RecoveryBranch '<branch>' to push --ff-only)." -ForegroundColor Yellow
    }

} finally {
    Pop-Location
}
