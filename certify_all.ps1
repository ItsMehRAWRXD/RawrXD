# ============================================================================
#  KartGib certification
#
#  Runs every gate and reports one verdict.
#
#  The scaffold report is included deliberately. A subsystem that is only
#  generated scaffolding compiles and links, but it is not implemented, and
#  a certification run that hid that would be reporting a pass the machine
#  did not earn.
#
#  Usage: pwsh -File certify_all.ps1
# ============================================================================
param(
    [string]$ProjectRoot = $PSScriptRoot,
    [int]$RaceSeconds = 300,
    [int]$RenderFrames = 300
)

$ErrorActionPreference = 'Stop'
$build = Join-Path $ProjectRoot 'build'
$release = Join-Path $build 'Release'

$results = @()

function Invoke-Gate {
    param(
        [string]$Name,
        [string]$Command,
        [string]$WorkingDirectory = $ProjectRoot,
        [int[]]$SuccessCodes = @(0)
    )

    Write-Host ''
    Write-Host ("=" * 70) -ForegroundColor Cyan
    Write-Host " $Name" -ForegroundColor Cyan
    Write-Host ("=" * 70) -ForegroundColor Cyan

    Push-Location $WorkingDirectory
    $output = & cmd /c $Command 2>&1
    $code = $LASTEXITCODE
    Pop-Location

    $output | ForEach-Object { Write-Host "  $_" }
    $ok = $SuccessCodes -contains $code
    $script:results += [pscustomobject]@{ Name = $Name; Ok = $ok; Code = $code }
    Write-Host ("  -> {0} (exit {1})" -f $(if ($ok) { 'PASS' } else { 'FAIL' }), $code) `
        -ForegroundColor $(if ($ok) { 'Green' } else { 'Red' })
}

# ---------------------------------------------------------------------------
# 1. Build
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host ("=" * 70) -ForegroundColor Cyan
Write-Host ' KartGib certification' -ForegroundColor Cyan
Write-Host ("=" * 70) -ForegroundColor Cyan

Push-Location $build
cmake --build . --config Release --parallel 2>&1 | Out-Null
$buildCode = $LASTEXITCODE
Pop-Location
$results += [pscustomobject]@{ Name = 'BUILD'; Ok = ($buildCode -eq 0); Code = $buildCode }
Write-Host ("  -> {0} (exit {1})" -f $(if ($buildCode -eq 0) { 'PASS' } else { 'FAIL' }), $buildCode) `
    -ForegroundColor $(if ($buildCode -eq 0) { 'Green' } else { 'Red' })

# ---------------------------------------------------------------------------
# 2. Header certification
# ---------------------------------------------------------------------------
Invoke-Gate -Name 'HEADER CERTIFICATION (standalone, c++20 + c++latest)' `
    -Command 'pwsh -NoProfile -ExecutionPolicy Bypass -File "certify_headers.ps1"' `
    -WorkingDirectory $ProjectRoot

# ---------------------------------------------------------------------------
# 3. Math convention gate
# ---------------------------------------------------------------------------
Invoke-Gate -Name 'MATH CONVENTIONS (column-major, oblique rotations)' `
    -Command 'KartGibMathCertify.exe' `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 4. Vertical slice gate
# ---------------------------------------------------------------------------
Invoke-Gate -Name "VERTICAL SLICE GATE ($RaceSeconds s simulated race)" `
    -Command "KartGibCertify.exe $RaceSeconds" `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 5. Draw gate
# ---------------------------------------------------------------------------
Invoke-Gate -Name 'KARTGIB_DRAW_001 (geometry reaches the screen)' `
    -Command "KartGibDrawCertify.exe 180 `"$ProjectRoot\certification\evidence\kartgib-draw-001.ppm`"" `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 6. World dress gate
# ---------------------------------------------------------------------------
Invoke-Gate -Name 'KARTGIB_WORLD_DRESS_001 (deterministic dressing)' `
    -Command "KartGibDressCertify.exe `"$ProjectRoot\certification\evidence`"" `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 7. Camera gate
# ---------------------------------------------------------------------------
Invoke-Gate -Name 'KARTGIB_CAMERA_001 (karts visible, horizon, determinism)' `
    -Command "KartGibCameraCertify.exe 120 `"$ProjectRoot\certification\evidence`"" `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 8. Render conventions gate
#
# Every convention defect in the vertical slice produced plausible output
# rather than an error, so the conventions are tested explicitly.
# ---------------------------------------------------------------------------
Invoke-Gate -Name 'KARTGIB_RENDER_CONVENTIONS_001 (conventions)' `
    -Command "KartGibConventionsCertify.exe `"$ProjectRoot\certification\evidence`"" `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 9. Vulkan validation run
# ---------------------------------------------------------------------------
Invoke-Gate -Name "VULKAN VALIDATION RUN ($RenderFrames frames)" `
    -Command "KartGib.exe --validate --frames $RenderFrames" `
    -WorkingDirectory $release

# ---------------------------------------------------------------------------
# 5. Scaffold status
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host ("=" * 70) -ForegroundColor Cyan
Write-Host ' SCAFFOLD STATUS (implemented vs generated stubs)' -ForegroundColor Cyan
Write-Host ("=" * 70) -ForegroundColor Cyan

Push-Location (Join-Path $ProjectRoot 'tools')
$scaffoldOut = & py scaffold.py status 2>&1
$scaffoldCode = $LASTEXITCODE
Pop-Location

$scaffoldOut | ForEach-Object { Write-Host "  $_" }
$results += [pscustomobject]@{ Name = 'SCAFFOLD'; Ok = ($scaffoldCode -eq 0); Code = $scaffoldCode }

# ---------------------------------------------------------------------------
# Summary
# ---------------------------------------------------------------------------
Write-Host ''
Write-Host ("=" * 70) -ForegroundColor Cyan
Write-Host ' SUMMARY' -ForegroundColor Cyan
Write-Host ("=" * 70) -ForegroundColor Cyan

foreach ($r in $results) {
    $mark = if ($r.Ok) { 'PASS' } else { 'FAIL' }
    $colour = if ($r.Ok) { 'Green' } else { 'Red' }
    Write-Host ("  {0,-6} {1}" -f $mark, $r.Name) -ForegroundColor $colour
}

$failed = @($results | Where-Object { -not $_.Ok })
Write-Host ''
if ($failed.Count -gt 0) {
    Write-Host "  RESULT: FAIL ($($failed.Count) gate(s) failed)" -ForegroundColor Red
    exit 1
}
Write-Host '  RESULT: PASS (all gates green)' -ForegroundColor Green
exit 0
