#requires -Version 5.1
[CmdletBinding()]
param([switch]$Clean)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$build = Join-Path $root 'build-thermal-ci'
$evidence = Join-Path $build 'thermal-ci-evidence.json'
$source = Join-Path $root 'src/thermal/agent_clients/metrics.json'

if (-not (Test-Path -LiteralPath $source -PathType Leaf)) {
    throw "Thermal telemetry source is missing: $source"
}
if (-not (Get-Command cmake -ErrorAction SilentlyContinue)) {
    throw 'CMake is required for the thermal CI pipeline.'
}
if ($Clean -and (Test-Path -LiteralPath $build)) {
    Remove-Item -LiteralPath $build -Recurse -Force
}
New-Item -ItemType Directory -Path $build -Force | Out-Null

# Fail closed: the telemetry heartbeat is not a measured temperature.
$data = Get-Content -LiteralPath $source -Raw | ConvertFrom-Json
if ($null -eq $data.protocol -or $null -eq $data.state) {
    throw 'Thermal telemetry metadata is malformed.'
}
$testSpec = Join-Path $root 'tests/thermal'
if (-not (Test-Path -LiteralPath $testSpec -PathType Container)) {
    throw 'THERMAL_NOT_CERTIFIED: tests/thermal is missing. A telemetry JSON heartbeat is not a thermal stress test. Add the real thermal test target and its assertions before certification.'
}
$cmakeSpec = Join-Path $testSpec 'CMakeLists.txt'
if (-not (Test-Path -LiteralPath $cmakeSpec -PathType Leaf)) {
    throw 'THERMAL_NOT_CERTIFIED: tests/thermal/CMakeLists.txt is missing.'
}

& cmake -S $testSpec -B $build -DCMAKE_BUILD_TYPE=Release
if ($LASTEXITCODE -ne 0) { throw "Thermal configure failed: $LASTEXITCODE" }
& cmake --build $build --config Release
if ($LASTEXITCODE -ne 0) { throw "Thermal compile failed: $LASTEXITCODE" }
& ctest --test-dir $build -C Release --output-on-failure --no-tests=error
if ($LASTEXITCODE -ne 0) { throw "Thermal tests failed: $LASTEXITCODE" }

$report = [ordered]@{
    schema = 1
    head = $env:GITHUB_SHA
    tested_at_utc = [DateTime]::UtcNow.ToString('o')
    source_sha256 = (Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
    test_target = 'tests/thermal'
    configure = 'PASS'
    build = 'PASS'
    ctest = 'PASS'
}
$report | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $evidence -Encoding UTF8
Write-Host "THERMAL TEST PASS: $evidence"
