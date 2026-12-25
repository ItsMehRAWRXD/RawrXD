#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $ReceiptPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) { throw "Receipt not found: $ReceiptPath" }
$raw = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
$claimed = [string]$raw.receipt_sha256
if ($claimed -notmatch "^[0-9a-f]{64}$") { throw "INVALID_RECEIPT_SHA256: $ReceiptPath" }
$copy = $raw.PSObject.Copy()
if ($copy.PSObject.Properties.Name -contains "receipt_sha256") { $copy.PSObject.Properties.Remove("receipt_sha256") }
$canonical = $copy | ConvertTo-Json -Depth 32 -Compress
$sha = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))
$computed = ([BitConverter]::ToString($sha) -replace "-", "").ToLowerInvariant()
if ($computed -ne $claimed) { throw "SEAL_MISMATCH: claimed=$claimed computed=$computed" }
"SEAL_OK: $ReceiptPath ($computed)"
