#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $ReceiptPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) { throw "Receipt not found: $ReceiptPath" }

$raw = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json
$copy = $raw.PSObject.Copy()
if ($copy.PSObject.Properties.Name -contains "receipt_sha256") { $copy.PSObject.Properties.Remove("receipt_sha256") }
$canonical = $copy | ConvertTo-Json -Depth 32 -Compress
$bytes = [Text.Encoding]::UTF8.GetBytes($canonical)
$sha = [Security.Cryptography.SHA256]::HashData($bytes)
$digest = ([BitConverter]::ToString($sha) -replace "-", "").ToLowerInvariant()
$raw | Add-Member -NotePropertyName receipt_sha256 -NotePropertyValue $digest -Force
$raw | ConvertTo-Json -Depth 32 | Set-Content -LiteralPath $ReceiptPath -Encoding utf8
"SEALED: $ReceiptPath -> $digest"
