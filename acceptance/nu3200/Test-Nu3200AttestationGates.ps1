#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $AttestationPath,
    [Parameter(Mandatory = $true)] [string] $ExpectedCommit,
    [int] $RequiredGateCount = 4
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $AttestationPath -PathType Leaf)) { throw "Attestation file not found: $AttestationPath" }
$raw = Get-Content -LiteralPath $AttestationPath -Raw
$section = [regex]::Match($raw, '(?ms)##\s+Gate Checks\s+(.*?)(?=\r?\n##\s+|\z)')
if (-not $section.Success) { throw "Missing '## Gate Checks' section" }
$gateLines = @($section.Groups[1].Value -split '\r?\n' | Where-Object { $_ -match '^\s*-\s*\[[xX ]\]\s+' })
$checked = @($gateLines | Where-Object { $_ -match '^\s*-\s*\[[xX]\]\s+' })
$unchecked = @($gateLines | Where-Object { $_ -match '^\s*-\s*\[\s*\]\s+' })
$commitMatches = $raw -match [regex]::Escape($ExpectedCommit)
$approved = $raw -match '(?m)^\s*-\s*\[[xX]\]\s+\*\*APPROVED\*\*'
$held = $raw -match '(?m)^\s*-\s*\[[xX]\]\s+\*\*HELD\*\*'
$gatesOk = $gateLines.Count -ge $RequiredGateCount -and $unchecked.Count -eq 0 -and $checked.Count -ge $RequiredGateCount
$consistent = -not ($approved -and -not $gatesOk)
$ready = $gatesOk -and $commitMatches -and $consistent
[pscustomobject]@{
    attestation_path = $AttestationPath; expected_commit = $ExpectedCommit; commit_matches_expected = $commitMatches
    gate_lines_total = $gateLines.Count; gates_checked = $checked.Count; gates_unchecked = $unchecked.Count
    unchecked_items = @($unchecked | ForEach-Object { $_.Trim() }); held_checked = $held; approved_checked = $approved
    decision_consistent = $consistent; ready_for_manual_review = $ready; automated_gate_mutation = "FORBIDDEN_OUT_OF_BAND_ONLY"
} | Format-List
if (-not $ready) { exit 1 }
