#requires -Version 5.1
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$path = Join-Path $root 'build-thermal-ci/thermal-ci-evidence.json'
if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
    throw 'THERMAL_NOT_CERTIFIED: No thermal test evidence found.'
}
$r = Get-Content -LiteralPath $path -Raw | ConvertFrom-Json
$checks = @(
    @{ name='Schema'; result=($r.schema -eq 1) }
    @{ name='Head commit'; result=([string]::IsNullOrEmpty($env:GITHUB_SHA) -or $r.head -eq $env:GITHUB_SHA) }
    @{ name='Timestamp'; result=([bool]$r.tested_at_utc) }
    @{ name='Telemetry checksum'; result=($r.source_sha256 -match '^[a-fA-F0-9]{64}$') }
    @{ name='Real thermal test target'; result=($r.test_target -eq 'tests/thermal') }
    @{ name='Configure'; result=($r.configure -eq 'PASS') }
    @{ name='Build'; result=($r.build -eq 'PASS') }
    @{ name='Test'; result=($r.ctest -eq 'PASS') }
)
foreach ($check in $checks) {
    Write-Host ("{0}: {1}" -f $check.name, $(if ($check.result) {'PASS'} else {'FAIL'}))
}
if (@($checks | Where-Object { -not $_.result }).Count -gt 0) {
    throw 'THERMAL_NOT_CERTIFIED: dashboard gate failed.'
}
Write-Host 'THERMAL DASHBOARD EVIDENCE GATE PASS (8/8)'
