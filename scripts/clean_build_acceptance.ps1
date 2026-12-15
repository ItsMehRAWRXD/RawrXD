# RawrXD clean-build acceptance (P0-BUILD-03 / P0-BUILD-05)
#
# Produces a guaranteed-from-scratch Release build of the native IDE in a fresh
# empty directory and writes a CLEAN_BUILD receipt that is kept strictly separate
# from incremental-build receipts. Re-running resumes the SAME directory (ninja
# incremental within a from-empty build) so an expired window can continue.
#
# Usage (from an ordinary PowerShell prompt; the script loads vcvars64 itself):
#   pwsh -File scripts/clean_build_acceptance.ps1
#   pwsh -File scripts/clean_build_acceptance.ps1 -BuildDir F:\rawrxd\evidence\clean_builds\myclean
#
# Exit code 0 only if configure + build + link all succeed.

[CmdletBinding()]
param(
    [string]$BuildDir = "",
    [string]$Target = "RawrXD-Win32IDE-Native",
    [string]$SourceRoot = "F:\rawrxd"
)

$ErrorActionPreference = "Stop"

function Find-Vcvars64 {
    $vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
    if (Test-Path -LiteralPath $vswhere) {
        $ip = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath 2>$null
        if ($ip) {
            $p = Join-Path $ip "VC\Auxiliary\Build\vcvars64.bat"
            if (Test-Path -LiteralPath $p) { return $p }
        }
    }
    $cands = @(
        "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat",
        "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"
    )
    foreach ($c in $cands) { if (Test-Path -LiteralPath $c) { return $c } }
    throw "vcvars64.bat not found; run from an x64 Native Tools prompt."
}

if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $stamp = Get-Date -Format "yyyyMMdd-HHmmss"
    $BuildDir = Join-Path $SourceRoot "evidence\clean_builds\$stamp"
}
New-Item -ItemType Directory -Path $BuildDir -Force | Out-Null

$commit = (& git -C $SourceRoot rev-parse HEAD) 2>$null
$dirty  = (& git -C $SourceRoot status --short) 2>$null
$vcvars = Find-Vcvars64
$exe    = Join-Path $BuildDir "bin\$Target.exe"
$sw     = [System.Diagnostics.Stopwatch]::StartNew()

Write-Host "[CLEAN_BUILD] dir=$BuildDir target=$Target commit=$commit"

# Configure only if not already configured (so re-runs resume, not reconfigure).
if (-not (Test-Path -LiteralPath (Join-Path $BuildDir "CMakeCache.txt"))) {
    Write-Host "[CLEAN_BUILD] configuring (fresh)..."
    $cfg = "call `"$vcvars`" >nul 2>&1 && cmake -S `"$SourceRoot`" -B `"$BuildDir`" -G Ninja " +
           "-DCMAKE_BUILD_TYPE=Release -DENABLE_VULKAN=ON -DGGML_ACCELERATE=ON -DGGML_AVX2=ON"
    & cmd.exe /d /s /c $cfg
    if ($LASTEXITCODE -ne 0) { throw "CMake configure failed ($LASTEXITCODE)" }
}

Write-Host "[CLEAN_BUILD] building (resumable)..."
$build = "call `"$vcvars`" >nul 2>&1 && cmake --build `"$BuildDir`" --target $Target"
& cmd.exe /d /s /c $build
$buildExit = $LASTEXITCODE
$sw.Stop()

$sha = if (Test-Path -LiteralPath $exe) { (Get-FileHash -Algorithm SHA256 -LiteralPath $exe).Hash } else { "MISSING" }
$objCount = (Get-ChildItem -Recurse -Path $BuildDir -Filter *.obj -ErrorAction SilentlyContinue | Measure-Object).Count
$exeBytes = if (Test-Path -LiteralPath $exe) { (Get-Item -LiteralPath $exe).Length } else { 0 }
$cleanPass = ($buildExit -eq 0) -and (Test-Path -LiteralPath $exe)

$receiptDir = Join-Path $SourceRoot "evidence\clean_build_receipts"
New-Item -ItemType Directory -Path $receiptDir -Force | Out-Null
$receipt = Join-Path $receiptDir ("CLEAN_BUILD_" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".txt")
@(
    "CLEAN_BUILD_RECEIPT"
    "SOURCE_COMMIT=$commit"
    "WORKTREE_DIRTY_LINES=" + ($dirty | Measure-Object).Count
    "BUILD_DIR=$BuildDir"
    "TARGET=$Target"
    "GENERATOR=Ninja"
    "CONFIGURATION=Release"
    "OBJECT_COUNT=$objCount"
    "EXE_SHA256=$sha"
    "EXE_BYTES=$exeBytes"
    "ELAPSED_SECONDS=$([int]$sw.Elapsed.TotalSeconds)"
    "BUILD_EXIT=$buildExit"
    "RESULT=" + $(if ($cleanPass) { "CLEAN_BUILD_PASS" } else { "CLEAN_BUILD_FAIL" })
) | Set-Content -LiteralPath $receipt

Write-Host "[CLEAN_BUILD] receipt=$receipt"
Write-Host "[CLEAN_BUILD] RESULT=$cleanPass"
if (-not $cleanPass) { exit 1 }
exit 0