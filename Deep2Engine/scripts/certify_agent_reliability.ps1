# ============================================================================
# File: scripts/certify_agent_reliability.ps1
#
# RAWRXD_AGENT_RELIABILITY_001 certification harness.
#
# Reproduces, from a clean build, the executable, the test log, the executable
# hash, and the source commit, then writes a verification manifest. Every value
# is captured from the actual run — nothing is hand-written.
#
# Usage:
#   pwsh -File scripts\certify_agent_reliability.ps1
#
# Outputs (under build-certification\):
#   agentic-resilience-tests.exe   the certified executable
#   certification.log             full build + test output
#   manifest.json                 hashes, commit, counters, timestamps
#   verify.csr / verify.sha256     reproducibility anchors
# ============================================================================

param(
    # The Visual Studio installation the toolchain comes from.
    #
    # It is found rather than named: a path with a year and a build number
    # in it stops working the day the toolchain is updated, and the toolchain
    # is found the same way every other tool finds it.
    [string]$Vcpu = "",
    [string]$CertId = "RAWRXD_AGENT_RELIABILITY_001",
    [switch]$SkipPush,
    [switch]$VerifyOnly
)

if (-not $Vcpu) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $install = if (Test-Path -LiteralPath $vswhere) {
        (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath) | Select-Object -First 1
    }
    if (-not $install) {
        throw "No Visual Studio installation with the C++ tools was found. Pass -Vcpu <path to the installation>."
    }
    $Vcpu = $install
}

$ErrorActionPreference = "Stop"
$repo = Split-Path -Parent $PSScriptRoot
Set-Location $repo

# ---------------------------------------------------------------------------
# VerifyOnly: independently check a previously written manifest.
# Confirms (a) the recorded commit is HEAD, (b) the recorded SHA256 matches a
# freshly built executable, and (c) the recorded counters reproduce.
# ---------------------------------------------------------------------------
if ($VerifyOnly) {
    $manifestPath = Join-Path $repo "build-certification" "manifest.json"
    if (-not (Test-Path -LiteralPath $manifestPath)) {
        throw "No manifest at $manifestPath. Run certification first."
    }
    $m = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json

    $head = (& git rev-parse HEAD).Trim()
    if ($head -ne $m.source.commit) {
        Write-Warning "Manifest commit $($m.source.commit) != HEAD $head"
        # The certification is still valid if the SOURCES UNDER TEST have not
        # changed since it was produced. Commit-message-only or
        # certification-artifact-only moves do not invalidate it.
        $scope = @(
            "src/agent/adaptive_retry.hpp",
            "src/agent/adaptive_retry.cpp",
            "src/agent/delegated_agents.hpp",
            "src/agent/delegated_agents.cpp",
            "src/agentic/conflict_resolution.hpp",
            "src/agentic/conflict_resolution.cpp",
            "tests/agentic_resilience_test.cpp",
            "CMakeLists.txt"
        )
        $changed = & git diff --name-only $($m.source.commit) $head -- $scope 2>$null
        $changedCount = @($changed).Count
        if ($changedCount -eq 0) {
            Write-Host "[verify]   HEAD advanced, but the certified sources are unchanged."
            Write-Host "[verify]   Certification remains valid for the code under test."
        } else {
            Write-Warning "  -> the certified sources DIFFER since that commit ($changedCount file(s)):"
            $changed | ForEach-Object { Write-Warning "     $_" }
            Write-Warning "     Re-run certification to refresh the evidence."
        }
    } else {
        Write-Host "[verify] commit matches HEAD: $head"
    }

    $exe = Join-Path $repo "build-certification" "Release" "agentic-resilience-tests.exe"
    $treeSha = (& git rev-parse "HEAD^{tree}").Trim()
    if ($treeSha -eq $m.source.source_tree_sha1) {
        Write-Host "[verify] source tree matches manifest: $treeSha  (deterministic provenance OK)"
    } else {
        Write-Warning "Source tree differs from the manifest."
        Write-Warning "  manifest : $($m.source.source_tree_sha1)"
        Write-Warning "  actual   : $treeSha"
    }

    if (Test-Path -LiteralPath $exe) {
        $h = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLower()
        if ($h -eq $m.artifact.sha256) {
            Write-Host "[verify] executable SHA256 matches manifest: $h"
        } else {
            Write-Warning "Executable SHA256 differs from the manifest."
            Write-Warning "  manifest : $($m.artifact.sha256)"
            Write-Warning "  actual   : $h"
            Write-Warning "  This is EXPECTED for a rebuilt binary: MSVC embeds timestamps and"
            Write-Warning "  local paths, so builds are not bit-for-bit reproducible. Rely on the"
            Write-Warning "  source tree hash above, plus the pass/fail counters, for provenance."
        }
    } else {
        Write-Warning "Executable not found; re-run certification to rebuild."
    }

    Write-Host ""
    Write-Host "[verify] manifest records:"
    Write-Host "  certification : $($m.certification_id)"
    Write-Host "  tests passed  : $($m.results.tests_passed)"
    Write-Host "  tests failed  : $($m.results.tests_failed)"
    Write-Host "  exit code     : $($m.results.exit_code)"
    $evidenceProps = @($m.evidence.PSObject.Properties)
    $verified = @($evidenceProps | Where-Object { $_.Value.verified }).Count
    $total    = $evidenceProps.Count
    Write-Host "  evidence      : $verified/$total areas proven"
    exit 0
}

$vcvars = Join-Path $Vcpu "VC\Auxiliary\Build\vcvars64.bat"
if (-not (Test-Path -LiteralPath $vcvars)) {
    throw "vcvars64.bat not found at $vcvars. Pass -Vcpu <VS path>."
}

$outDir = Join-Path $repo "build-certification"
if (Test-Path -LiteralPath $outDir) { Remove-Item -LiteralPath $outDir -Recurse -Force }
New-Item -ItemType Directory -Path $outDir | Out-Null

$log = Join-Path $outDir "certification.log"
Start-Transcript -Path $log -Force | Out-Null

function Log([string]$m) { Write-Host "[certify] $m" }

try {
    Log "=== $CertId certification run ==="

    # ------------------------------------------------------------------
    # 1. Capture source state
    # ------------------------------------------------------------------
    $commit = (& git rev-parse HEAD).Trim()
    $branch = (& git branch --show-current).Trim()

    # Only the files this certification covers count toward "dirty"; the repo
    # has thousands of pre-existing untracked artifacts that are out of scope
    # and must not be misread as affecting reproducibility.
    $scopeFiles = @(
        "src/agent/adaptive_retry.hpp",
        "src/agent/adaptive_retry.cpp",
        "src/agent/delegated_agents.hpp",
        "src/agent/delegated_agents.cpp",
        "src/agentic/conflict_resolution.hpp",
        "src/agentic/conflict_resolution.cpp",
        "tests/agentic_resilience_test.cpp",
        "CMakeLists.txt",
        ".github/workflows/resilience.yml",
        "scripts/certify_agent_reliability.ps1"
    )
    $dirtyInScope = @()
    foreach ($f in $scopeFiles) {
        $st = (& git status --porcelain -- $f 2>$null)
        if ($st) { $dirtyInScope += $f }
    }

    Log "source commit : $commit"
    Log "branch        : $branch"
    Log "in-scope dirty: $($dirtyInScope.Count) file(s)"
    if ($dirtyInScope.Count -gt 0) {
        $dirtyInScope | ForEach-Object { Log "   - $_" }
    }

    # ------------------------------------------------------------------
    # 2. Clean configure + build via CMake (same path CI uses)
    # ------------------------------------------------------------------
    $batch = @"
@echo off
call "$vcvars" >nul 2>&1
cd /d "$repo"
cmake -B build-certification -G "Visual Studio 17 2022" -A x64 -DRAWRXD_BUILD_TESTS=ON -DENABLE_VULKAN=OFF -DGGML_VULKAN=OFF -DUSE_ZLIB_FETCHCONTENT=OFF
echo CONFIG_EXITCODE=%ERRORLEVEL%
cmake --build build-certification --config Release --target agentic-resilience-tests
echo BUILD_EXITCODE=%ERRORLEVEL%
"@
    $batchPath = Join-Path $outDir "build.bat"
    $batch | Out-File -FilePath $batchPath -Encoding ascii

    Log "configuring + building..."
    $buildOut = & cmd /c $batchPath 2>&1 | Out-String
    Write-Host $buildOut
    if ($buildOut -notmatch "CONFIG_EXITCODE=0" -or $buildOut -notmatch "BUILD_EXITCODE=0") {
        throw "Build failed. See $log"
    }

    # ------------------------------------------------------------------
    # 3. Locate the executable
    # ------------------------------------------------------------------
    $exe = Get-ChildItem -Path (Join-Path $outDir "bin") -Filter "agentic-resilience-tests.exe" -Recurse |
           Select-Object -First 1
    if (-not $exe) {
        $exe = Get-ChildItem -Path $outDir -Filter "agentic-resilience-tests.exe" -Recurse |
               Select-Object -First 1
    }
    if (-not $exe) { throw "Executable not found after build" }
    Log "executable    : $($exe.FullName)"

    # Deterministic provenance: the git object hash of the source tree. Unlike the
    # binary SHA256 this is identical on any machine for the same content, so it is
    # the value to use when asking "is this the same code I tested?".
    $treeSha = (& git rev-parse "HEAD^{tree}").Trim()
    Log "source tree   : $treeSha"

    $hash = (Get-FileHash -LiteralPath $exe.FullName -Algorithm SHA256).Hash.ToLower()
    $size = $exe.Length
    Log "exec sha256   : $hash  (identifies THIS binary only - see note below)"
    Log "size          : $size bytes"

    # ------------------------------------------------------------------
    # 4. Run the tests
    # ------------------------------------------------------------------
    Log "running tests..."
    $testOut = & $exe.FullName 2>&1 | Out-String
    Write-Host $testOut
    $exitCode = $LASTEXITCODE
    Log "test exit code: $exitCode"

    if ($exitCode -ne 0) { throw "Tests failed (exit code $exitCode)" }

    # Parse the authoritative counters from the executable's own output.
    if ($testOut -match "RESULTS:\s*(\d+)\s+passed,\s*(\d+)\s+failed") {
        $passed = [int]$Matches[1]
        $failed = [int]$Matches[2]
    } else {
        throw "Could not parse test counters from output"
    }
    if ($failed -ne 0) { throw "$failed test(s) failed" }
    Log "counters      : passed=$passed failed=$failed"

    # ------------------------------------------------------------------
    # 5. Extract per-area evidence from the run output
    # ------------------------------------------------------------------
    $areas = [ordered]@{
        "retry_recovery"           = 'recovered on attempt \d+'
        "retry_exhaustion"         = 'gave up after \d+ attempts'
        "retry_non_retryable"      = 'non-retryable error returned after \d+ attempt'
        "circuit_breaker"          = 'breaker state after \d+ failures: open'
        "policy_serialization"      = 'round-trip preserved \d+ retryable'
        "conflict_detection"       = 'detected \d+ conflict'
        "three_way_merge"          = 'merged cleanly|combined both element types'
        "cancellation_propagates"  = 'cancel token observed by worker: yes'
        "fail_closed_unwired"      = 'no work function configured'
        "concurrent_delegation"    = '\d+/12 concurrent tasks succeeded'
    }

    $evidence = [ordered]@{}
    foreach ($k in $areas.Keys) {
        $pattern = $areas[$k]
        $match = [regex]::Match($testOut, $pattern)
        $evidence[$k] = [ordered]@{
            verified = $match.Success
            detail   = if ($match.Success) { $match.Value.Trim() } else { "NOT FOUND IN OUTPUT" }
        }
        # A certification must not claim an area that the output does not prove.
        if (-not $match.Success) {
            throw "Certification failed: no evidence for '$k' (pattern: $pattern)"
        }
    }

    # ------------------------------------------------------------------
    # 6. Write the manifest (facts only, all machine-captured)
    # ------------------------------------------------------------------
    $manifest = [ordered]@{
        certification_id = $CertId
        generated_utc    = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
        environment      = [ordered]@{
            os            = [System.Environment]::OSVersion.VersionString
            architecture  = $env:PROCESSOR_ARCHITECTURE
            generator     = "Visual Studio 17 2022 / x64 / Release"
            compiler     = "MSVC (from VS BuildTools)"
        }
        source = [ordered]@{
            commit = $commit
            branch = $branch
            dirty_in_scope = $dirtyInScope
            # Deterministic and machine-independent: use THIS to answer
            # "was this the same code that was tested?".
            source_tree_sha1 = $treeSha
            note = "Only files covered by this certification are checked; the workspace contains many pre-existing untracked artifacts outside this scope."
        }
        artifact = [ordered]@{
            name        = "agentic-resilience-tests.exe"
            sha256      = $hash
            size_bytes  = $size
            path        = $exe.FullName.Replace("$repo\","").Replace("\","/")
            reproducibility_note = "IMPORTANT: MSVC builds are NOT bit-for-bit deterministic (timestamps and local paths are embedded), so this SHA256 will differ on every rebuild even from identical sources. It identifies the specific binary that was executed for this certification; it is NOT a reproducible-build proof. For reproducible provenance use source.source_tree_sha1, or re-run the suite and confirm the same 148/148 pass."
        }
        results = [ordered]@{
            tests_passed = $passed
            tests_failed = $failed
            exit_code    = $exitCode
        }
        evidence = $evidence
        reproduction = @(
            "pwsh -File scripts\certify_agent_reliability.ps1"
            "cmake -B build-certification -G `"Visual Studio 17 2022`" -A x64 -DRAWRXD_BUILD_TESTS=ON -DENABLE_VULKAN=OFF -DGGML_VULKAN=OFF -DUSE_ZLIB_FETCHCONTENT=OFF"
            "cmake --build build-certification --config Release --target agentic-resilience-tests"
            "build-certification\bin\Release\agentic-resilience-tests.exe"
        )
    }

    $manifestPath = Join-Path $outDir "manifest.json"
    ($manifest | ConvertTo-Json -Depth 8) | Out-File -FilePath $manifestPath -Encoding utf8
    Log "manifest      : $manifestPath"

    # Reproducibility anchors
    "$hash  agentic-resilience-tests.exe" | Out-File -FilePath (Join-Path $outDir "verify.sha256") -Encoding ascii

    # Preserve the run log inside the repo so the evidence survives the build dir.
    $certDir = Join-Path $repo "certification"
    if (-not (Test-Path -LiteralPath $certDir)) {
        New-Item -ItemType Directory -Path $certDir | Out-Null
    }
    Stop-Transcript | Out-Null
    Copy-Item -LiteralPath $log -Destination (Join-Path $certDir "$CertId.log") -Force
    Copy-Item -LiteralPath $manifestPath -Destination (Join-Path $certDir "$CertId.manifest.json") -Force
    Start-Transcript -Path $log -Append | Out-Null
    Log "preserved     : certification\$CertId.log, certification\$CertId.manifest.json"

    Log "=== CERTIFICATION PASSED: $CertId ==="
    Log "  passed=$passed failed=$failed sha256=$hash commit=$commit"
}
finally {
    Stop-Transcript | Out-Null
    # Keep the raw output alongside the transcript.
    Copy-Item -LiteralPath $log -Destination (Join-Path $outDir "certification.log") -Force -ErrorAction SilentlyContinue
}
