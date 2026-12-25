#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $GateScriptPath = "F:\rawrxd\acceptance\nu3200\Test-Nu3200AttestationGates.ps1",
    [string[]] $AttestationPaths = @(),
    [Parameter(Mandatory = $true)] [string] $ExpectedCommit,
    [switch] $AsJson
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $GateScriptPath -PathType Leaf)) { throw "Gate script not found: $GateScriptPath" }

$results = foreach ($path in $AttestationPaths) {
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        [pscustomobject]@{ attestation_path=$path; ready_for_manual_review=$false; field_errors=@("MISSING_FILE:$path"); unchecked_items=@(); exit_code=1 }
        continue
    }
    $output = @(& pwsh -NoProfile -File $GateScriptPath -AttestationPath $path -ExpectedCommit $ExpectedCommit 2>&1)
    $exit = [int]$LASTEXITCODE
    $ready = $false
    $unchecked = @()
    foreach ($line in $output) {
        $text = "$line"
        if ($text -match 'ready_for_manual_review\s*:\s*(True|False)') { $ready = $Matches[1] -eq "True" }
        if ($text -match 'unchecked_items\s*:\s*(.+)$') { $unchecked += $Matches[1].Trim() }
    }
    [pscustomobject]@{ attestation_path=$path; ready_for_manual_review=$ready; field_errors=@(); unchecked_items=@($unchecked); exit_code=$exit }
}
$results = @($results)
if ($AsJson) { $results | ConvertTo-Json -Depth 5 } else {
    $results | Select-Object @{n="file";e={[IO.Path]::GetFileName($_.attestation_path)}},ready_for_manual_review,exit_code,@{n="unchecked_items";e={ if ($_.unchecked_items.Count) {$_.unchecked_items -join " | "} else {"none"} }} | Format-Table -AutoSize -Wrap
}
if (@($results | Where-Object { -not $_.ready_for_manual_review -or $_.exit_code -ne 0 }).Count) { exit 1 }
