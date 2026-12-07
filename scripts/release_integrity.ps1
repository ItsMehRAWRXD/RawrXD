# release_integrity.ps1 — authoritative, fail-closed release enforcement (item 15).
# Validates artifact hashes + mandatory receipts; exits non-zero (fail-closed) if
# anything is missing, stale, or failed. Does NOT promote; CERTIFIED stays 0.
#
# Usage: pwsh scripts/release_integrity.ps1 [-Manifest <json>] [-ArtifactsDir <dir>]
param(
  [string]$Manifest = (Join-Path $PSScriptRoot "..\evidence\release_manifest.json"),
  [string]$ArtifactsDir = (Join-Path $PSScriptRoot "..\build\bin\Release"),
  [string]$ReceiptsDir = (Join-Path $PSScriptRoot "..\evidence\RECEIPTS_2026-11-25"),
  [string]$ExpectedCommitSha = $env:GITHUB_SHA
)
$ErrorActionPreference = 'Stop'
$fail = @()
if ($ExpectedCommitSha -cnotmatch '^[0-9a-fA-F]{40}$' -or $ExpectedCommitSha -match '^0+$') {
  $fail += 'Missing or invalid source revision binding'
}
foreach ($root in @($ArtifactsDir, $ReceiptsDir)) {
  if (!(Test-Path -LiteralPath $root -PathType Container)) { $fail += "MISSING directory: $root"; continue }
  if ((Get-Item -LiteralPath $root).Attributes -band [IO.FileAttributes]::ReparsePoint) { $fail += "REDIRECTED directory: $root" }
}

# 1) Hash verification.
if (Test-Path -LiteralPath $Manifest -PathType Leaf) {
  $manifestItem = Get-Item -LiteralPath $Manifest
  if ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'Redirected release manifest' }
  if ($manifestItem.Length -le 0 -or $manifestItem.Length -gt 16777216) { throw 'Invalid release manifest size' }
  $m = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
  $revision = [string]$m.commit_sha
  if ($revision -cnotmatch '^[0-9a-fA-F]{40}$' -or $revision -ine $ExpectedCommitSha) {
    $fail += 'RELEASE manifest revision does not match expected commit'
  }
  if ($null -eq $m.artifacts -or @($m.artifacts).Count -eq 0) { $fail += 'EMPTY artifact inventory' }
  $seen = [System.Collections.Generic.HashSet[string]]::new([System.StringComparer]::OrdinalIgnoreCase)
  foreach ($a in $m.artifacts) {
    $name = [string]$a.name
    $digest = [string]$a.sha256
    if ([string]::IsNullOrWhiteSpace($name) -or $name -match '[/\\:]' -or $name -in @('.', '..') -or $name.EndsWith('.') -or $name.EndsWith(' ') -or $name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or $digest -notmatch '^[0-9a-fA-F]{64}$' -or !$seen.Add($name)) {
      $fail += "INVALID or duplicate artifact record: $name"; continue
    }
    $p = Join-Path $ArtifactsDir $name
    if (!(Test-Path -LiteralPath $p -PathType Leaf)) { $fail += "MISSING artifact: $name"; continue }
    $item = Get-Item -LiteralPath $p
    if ($item.Length -le 0 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
      $fail += "EMPTY or redirected artifact: $name"; continue
    }
    $beforeLength = $item.Length
    $beforeWrite = $item.LastWriteTimeUtc
    $h = (Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash
    $after = Get-Item -LiteralPath $p
    if ($after.Length -ne $beforeLength -or $after.LastWriteTimeUtc -ne $beforeWrite -or ($after.Attributes -band [IO.FileAttributes]::ReparsePoint)) { $fail += "ARTIFACT CHANGED: $name" }
    if ($h -ne $digest) { $fail += "HASH MISMATCH: $name" }
  }
} else { $fail += "MISSING manifest: $Manifest" }

# 2) Mandatory receipts must exist and not be empty.
$receipts = @(
  (Join-Path $ReceiptsDir 'RECEIPT_001.txt'),
  (Join-Path $ReceiptsDir 'RECEIPT_002_crash_filter.txt'),
  (Join-Path $ReceiptsDir 'INTEGRATION_RECEIPT.txt')
)
foreach ($r in $receipts) {
  if (!(Test-Path -LiteralPath $r -PathType Leaf)) { $fail += "MISSING receipt: $r"; continue }
  $item = Get-Item -LiteralPath $r
  if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -or $item.Length -eq 0 -or [string]::IsNullOrWhiteSpace((Get-Content -LiteralPath $r -Raw))) {
    $fail += "EMPTY or redirected receipt: $r"
  }
}

# 3) Fail-closed promotion gate: CERTIFIED must remain 0 until all gates pass.
$certified = 0   # authoritative: no gate promoted
if ($certified -ne 0) { $fail += "CERTIFIED != 0 without evidence" }

# 4) Result.
if ($fail.Count -eq 0) { Write-Host "RELEASE_INTEGRITY: EVIDENCE_VALID_CERTIFICATION_HELD (CERTIFIED=0)"; exit 0 }
else {
  Write-Host "RELEASE_INTEGRITY: FAIL (fail-closed)"
  $fail | ForEach-Object { Write-Host "  - $_" }
  exit 3
}