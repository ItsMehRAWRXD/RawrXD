#Requires -Version 5.1
[CmdletBinding()]
param([string]$PackageDirectory = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ReleaseHash.ps1')
$packageItem = Get-Item -LiteralPath $PackageDirectory
if (-not $packageItem.PSIsContainer -or ($packageItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid or redirected release root'
}
$root = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
$separator = [IO.Path]::DirectorySeparatorChar
$prefix = $root.TrimEnd([char[]]@('\','/')) + $separator
$manifestPath = Join-Path $root 'manifest.json'
$manifestItem = Get-Item -LiteralPath $manifestPath
if ($manifestItem.Length -le 0 -or $manifestItem.Length -gt 16777216 -or
    ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid release manifest file'
}
$manifest = Get-Content -LiteralPath (Join-Path $root 'manifest.json') -Raw | ConvertFrom-Json
if ($manifest.schema_version -ne 1 -or $null -eq $manifest.files -or @($manifest.files).Count -eq 0) {
    throw 'Missing or unsupported release manifest.'
}
$seen = @{}
foreach ($entry in $manifest.files) {
    $relative = [string]$entry.path
    if ([string]::IsNullOrWhiteSpace($relative) -or [IO.Path]::IsPathRooted($relative)) {
        throw "Invalid manifest path: $relative"
    }
    $path = [IO.Path]::GetFullPath((Join-Path $root $relative))
    if (-not $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Invalid manifest path: $relative"
    }
    $canonical = $path.Substring($prefix.Length).Replace('/', '\')
    if ($seen.ContainsKey($canonical) -or $entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid or duplicate manifest artifact: $relative"
    }
    $seen[$canonical] = $true
    $file = Get-Item -LiteralPath $path
    if ($file.PSIsContainer -or ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Non-regular manifest artifact: $relative"
    }
    $declaredSize = [string]$entry.size_bytes
    if ($declaredSize -cnotmatch '^(0|[1-9][0-9]*)
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.sha256) {
        throw "Release integrity check failed: $relative"
    }
}
foreach ($required in @('RawrXD-Win32IDE-Native-Ext.exe', 'deep2_agentic_loop.exe',
                       'Start-RawrXD.ps1', 'Verify-PortableRelease.ps1', 'ReleaseHash.ps1', 'README.md',
                       'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')) {
    if (-not $seen.ContainsKey($required)) { throw "Required file omitted: $required" }
}
$ideSha = (Get-FileHash -LiteralPath (Join-Path $root 'RawrXD-Win32IDE-Native-Ext.exe') -Algorithm SHA256).Hash
if ($ideSha -ne $manifest.ide_sha256) { throw 'IDE identity does not match release metadata.' }
[pscustomobject]@{ Integrity = 'PASS'; IdeSha256 = $ideSha; FilesVerified = $seen.Count; Package = $root }
) {
        throw "Invalid artifact length metadata: $relative"
    }
    if ($file.Length -ne [uint64]$declaredSize -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne $entry.sha256) {
        throw "Release integrity check failed: $relative"
    }
}
foreach ($required in @('RawrXD-Win32IDE-Native-Ext.exe', 'deep2_agentic_loop.exe',
                       'Start-RawrXD.ps1', 'Verify-PortableRelease.ps1', 'ReleaseHash.ps1', 'README.md',
                       'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll')) {
    if (-not $seen.ContainsKey($required)) { throw "Required file omitted: $required" }
}
$ideSha = (Get-FileHash -LiteralPath (Join-Path $root 'RawrXD-Win32IDE-Native-Ext.exe') -Algorithm SHA256).Hash
if ($ideSha -ne $manifest.ide_sha256) { throw 'IDE identity does not match release metadata.' }
[pscustomobject]@{ Integrity = 'PASS'; IdeSha256 = $ideSha; FilesVerified = $seen.Count; Package = $root }
