#Requires -Version 7.0
[CmdletBinding()]
param([string] $WorkDirectory = "")

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$here = Split-Path -Parent $PSCommandPath
$temp = if ($WorkDirectory) { $WorkDirectory } else { Join-Path ([IO.Path]::GetTempPath()) ("nu3200-seal-" + [Guid]::NewGuid().ToString("N")) }
New-Item -ItemType Directory -Path $temp -Force | Out-Null
$receipt = Join-Path $temp "receipt.json"

try {
    [ordered]@{
        schema_version = "nu3200.evidence.test.v1"
        commit = "fixture"
        status = "HELD"
        promote = 0
        certified = 0
        release = "HELD"
    } | ConvertTo-Json | Set-Content -LiteralPath $receipt -Encoding utf8

    & pwsh -NoProfile -File (Join-Path $here "Seal-Nu3200EvidenceReceipt.ps1") -ReceiptPath $receipt | Out-Null
    & pwsh -NoProfile -File (Join-Path $here "Test-Nu3200SealedReceipt.ps1") -ReceiptPath $receipt | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "sealed receipt did not verify" }

    $tampered = Get-Content -LiteralPath $receipt -Raw | ConvertFrom-Json
    $tampered.status = "VERIFIED"
    $tampered | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $receipt -Encoding utf8
    & pwsh -NoProfile -File (Join-Path $here "Test-Nu3200SealedReceipt.ps1") -ReceiptPath $receipt 2>$null | Out-Null
    if ($LASTEXITCODE -eq 0) { throw "tampered receipt unexpectedly verified" }
    "SEAL_REGRESSION=PASS"
} finally {
    if (-not $WorkDirectory -and (Test-Path -LiteralPath $temp)) { Remove-Item -LiteralPath $temp -Recurse -Force }
}
