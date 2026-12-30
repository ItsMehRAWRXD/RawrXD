#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $StatusPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$status = Get-Content -LiteralPath $StatusPath -Raw | ConvertFrom-Json
$occupied = [System.Numerics.BigInteger]::Parse([string]$status.occupied_bytes)
$unoccupied = [System.Numerics.BigInteger]::Parse([string]$status.unoccupied_bytes)
$capacity = [System.Numerics.BigInteger]::Parse([string]$status.capacity_bytes)
if ($occupied + $unoccupied -ne $capacity) { throw "Occupied and unoccupied bytes do not sum to capacity" }
$codes = @($status.codes)

if ($null -eq $status.schema_version) { throw "Missing schema_version" }
if ($status.observed_commit -ne $status.expected_commit) { throw "Commit mismatch" }
if ($status.baseline_status -eq "HELD" -and ($status.release_lock -ne "PRESERVED" -or $status.promote -ne 0 -or $status.certified -ne 0)) { throw "Invalid HELD lock state" }
if ($status.exit_code -ne 0 -or $codes.Count -gt 0) {
    "GATE_HELD: exit_code=$($status.exit_code) codes=$($codes.Count) occupied=$occupied unoccupied=$unoccupied release=$($status.release)"
    exit 1
}
if ($status.promote -ne 1 -or $status.certified -ne 1 -or [string]::IsNullOrWhiteSpace([string]$status.release) -or $status.release -eq "HELD") { throw "Invalid promotion state" }
"GATE_PASS: commit=$($status.observed_commit) release=$($status.release)"
exit 0
