#Requires -Version 5.1
[CmdletBinding()]
param([string]$PackageDirectory = $PSScriptRoot)
$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot 'ReleaseHash.ps1')

$packageItem = Get-Item -LiteralPath $PackageDirectory
if (-not $packageItem.PSIsContainer -or
    ($packageItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid or redirected release root'
}
$root = (Resolve-Path -LiteralPath $PackageDirectory).ProviderPath
$separator = [IO.Path]::DirectorySeparatorChar
$prefix = $root.TrimEnd([char[]]@('\','/')) + $separator
$manifestPath = Join-Path $root 'manifest.json'
$manifestItem = Get-Item -LiteralPath $manifestPath
if ($manifestItem.PSIsContainer -or $manifestItem.Length -le 0 -or
    $manifestItem.Length -gt 16777216 -or
    ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
    throw 'Invalid release manifest file'
}
$manifest = Get-Content -LiteralPath $manifestPath -Raw | ConvertFrom-Json
if ($manifest.schema_version -ne 1 -or $null -eq $manifest.files -or
    @($manifest.files).Count -eq 0) {
    throw 'Missing or unsupported release manifest.'
}
if ([string]$manifest.ide_sha256 -notmatch '^[0-9a-fA-F]{64}$') {
    throw 'Invalid IDE artifact identity'
}
$seen = @{}
foreach ($entry in $manifest.files) {
    $relative = [string]$entry.path
    if ([string]::IsNullOrWhiteSpace($relative) -or
        [IO.Path]::IsPathRooted($relative)) {
        throw "Invalid manifest path: $relative"
    }
    $path = [IO.Path]::GetFullPath((Join-Path $root $relative))
    if (-not $path.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "Invalid manifest path: $relative"
    }
    $canonical = $path.Substring($prefix.Length).Replace('/', '\')
    if ([string]::IsNullOrWhiteSpace($canonical) -or
        $seen.ContainsKey($canonical) -or
        [string]$entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') {
        throw "Invalid or duplicate manifest artifact: $relative"
    }
    $declaredSize = [string]$entry.size_bytes
    if ($declaredSize -cnotmatch '^(0|[1-9][0-9]*)$') {
        throw "Invalid artifact length metadata: $relative"
    }
    try {
        $expectedLength = [uint64]::Parse(
            $declaredSize,
            [Globalization.NumberStyles]::None,
            [Globalization.CultureInfo]::InvariantCulture)
    } catch {
        throw "Invalid artifact length metadata: $relative"
    }
    # Reject symlinks/junctions at EVERY path component. A final regular file
    # can still escape the package through a redirected parent directory.
    $cursor = $root
    foreach ($component in $canonical.Split([char]'\')) {
        if ([string]::IsNullOrWhiteSpace($component)) {
            throw "Empty manifest path component: $relative"
        }
        $cursor = Join-Path $cursor $component
        $node = Get-Item -LiteralPath $cursor
        if (($node.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Redirected manifest path component: $relative"
        }
    }
    $file = Get-Item -LiteralPath $path
    if ($file.PSIsContainer -or
        ($file.Attributes -band [IO.FileAttributes]::ReparsePoint)) {
        throw "Non-regular manifest artifact: $relative"
    }
    if ([uint64]$file.Length -ne $expectedLength -or
        (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash -ne [string]$entry.sha256) {
        throw "Release integrity check failed: $relative"
    }
    $seen[$canonical] = $true
}
foreach ($required in @(
    'RawrXD-Win32IDE-Native-Ext.exe', 'deep2_agentic_loop.exe',
    'Start-RawrXD.ps1', 'Verify-PortableRelease.ps1', 'ReleaseHash.ps1',
    'README.md', 'msvcp140.dll', 'vcruntime140.dll', 'vcruntime140_1.dll'
)) {
    if (-not $seen.ContainsKey($required)) {
        throw "Required file omitted: $required"
    }
}
$ideSha = (Get-FileHash -LiteralPath
    (Join-Path $root 'RawrXD-Win32IDE-Native-Ext.exe') -Algorithm SHA256).Hash
if ($ideSha -ne [string]$manifest.ide_sha256) {
    throw 'IDE identity does not match release metadata.'
}
[pscustomobject]@{
    Integrity = 'PASS'
    IdeSha256 = $ideSha
    FilesVerified = $seen.Count
    Package = $root
}
