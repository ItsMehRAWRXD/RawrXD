#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $ReceiptPath,
    [Parameter(Mandatory = $true)] [string] $ManifestPath,
    [string] $OutReport = ""
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $PSCommandPath
$root = Split-Path -Parent (Resolve-Path -LiteralPath $ReceiptPath).Path
$failures = [System.Collections.Generic.List[string]]::new()

& pwsh -NoProfile -File (Join-Path $here "Test-Nu3200SealedReceipt.ps1") -ReceiptPath $ReceiptPath 2>$null | Out-Null
if ($LASTEXITCODE -ne 0) { $failures.Add("SEAL_INVALID") }

$receipt = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
$manifestDigest = (Get-FileHash -LiteralPath $ManifestPath -Algorithm SHA256).Hash.ToLowerInvariant()
if ($manifestDigest -ne [string]$receipt.manifest_digest_sha256) { $failures.Add("MANIFEST_DIGEST_MISMATCH") }

$artifacts = @($receipt.artifacts)
if ($artifacts.Count -eq 0) { $failures.Add("NO_ARTIFACTS") }
foreach ($a in $artifacts) {
    $path = Join-Path $root ([string]$a.name)
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { $failures.Add("MISSING:$($a.name)"); continue }
    $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($actual -ne [string]$a.sha256) { $failures.Add("DIGEST_MISMATCH:$($a.name)") }
}

$result = [ordered]@{
    schema_version = 1
    verified_utc = [DateTime]::UtcNow.ToString("o")
    passed = ($failures.Count -eq 0)
    failures = $failures.Count
    findings = @($failures)
    artifacts_checked = $artifacts.Count
}
if ($OutReport) { $result | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $OutReport -Encoding utf8 }
"DIGEST_VERIFY=$(if ($result.passed) { 'PASS' } else { 'FAIL' }) failures=$($failures.Count)"
if (-not $result.passed) { exit 1 }
