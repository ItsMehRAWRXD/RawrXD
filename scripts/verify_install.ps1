#requires -Version 5.1
<#
.SYNOPSIS
  Verifies a portable RawrXD installation from a directory outside the build
  tree with no developer-specific RAWRXD_* overrides (M-CFG-07).
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$InstallDir,
    [string]$CliName = 'rawr.exe'
)
$ErrorActionPreference = 'Stop'

if (-not (Test-Path -LiteralPath $InstallDir -PathType Container)) {
    throw "install directory not found: $InstallDir"
}
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $InstallDir).ProviderPath)
if (($root -match '(?i)(^|[\\/])build(?:[\\/_-][^\\/]*)?([\\/]|$)') -or
    (($root -match '(?i)(^|[\\/])(?:cmake-build[^\\/]*|out[\\/]build)([\\/]|$)'))) {
    throw "portable installation test must run outside source build trees (run it outside the source build tree): $root"
}
if ([string]::IsNullOrWhiteSpace($CliName) -or
    [IO.Path]::GetFileName($CliName) -cne $CliName -or
    $CliName -in @('.', '..') -or
    $CliName.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
    $CliName.IndexOfAny([char[]]@('*','?','[',']')) -ge 0 -or
    [IO.Path]::GetExtension($CliName) -ine '.exe') {
    throw 'CLI executable must be a valid basename (a literal .exe basename)'
}
# Do not recurse into redirected directories; an installer is not portable
# if its executables only exist through links into a developer build directory.
$pending = New-Object 'System.Collections.Generic.Queue[string]'
$pending.Enqueue($root)
$cli = $null
while ($pending.Count -gt 0 -and -not $cli) {
    $dir = $pending.Dequeue()
    foreach ($item in (Get-ChildItem -LiteralPath $dir -Force -ErrorAction Stop)) {
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "Redirected installation entry: $($item.FullName)"
        }
        if ($item.PSIsContainer) { $pending.Enqueue($item.FullName); continue }
        if ($item.Name -ieq $CliName -or $item.Name -ieq 'RawrXD-CLI-V2.exe') {
            $cli = $item
            break
        }
    }
}
if (-not $cli) { throw "$CliName not found under $root" }
if (($cli.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "CLI executable is a redirected link"
}
# A portable-install receipt is not valid if required runtime files were
# merely warned about, or if the executable was an arbitrary text fixture.
$runtimeAssets = Join-Path $root 'share/rawrxd'
if (-not (Test-Path -LiteralPath $runtimeAssets -PathType Container)) {
    throw 'Required runtime assets (share/rawrxd) are absent: portable runtime assets missing'
}
if (((Get-Item -LiteralPath $runtimeAssets -Force).Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'Runtime assets directory is redirected'
}
if (-not (Get-ChildItem -LiteralPath $runtimeAssets -Recurse -File -ErrorAction Stop |
          Select-Object -First 1)) {
    throw 'portable runtime assets are empty'
}
$cliPath = [IO.Path]::GetFullPath($cli.FullName)
$relativePrefix = $root.TrimEnd([char[]]@('\','/')) + [IO.Path]::DirectorySeparatorChar
if (-not $cliPath.StartsWith($relativePrefix,
                             [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CLI executable escaped the installation root'
}
if ($cli.Length -lt 512) { throw 'Portable CLI executable is empty or truncated (not a valid x64 PE executable)' }
$stream = [IO.File]::Open($cliPath,[IO.FileMode]::Open,
                          [IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
try {
    $binary = New-Object System.IO.BinaryReader($stream)
    if ($binary.ReadUInt16() -ne 0x5a4d) {
        throw 'CLI is not a valid x64 PE executable'
    }
    $stream.Position = 0x3c
    $peOffset = [int64]$binary.ReadUInt32()
    if ($peOffset -lt 64 -or $peOffset -gt $stream.Length - 6) {
        throw 'CLI PE header is out of bounds'
    }
    $stream.Position = $peOffset
    if ($binary.ReadUInt32() -ne 0x00004550 -or
        $binary.ReadUInt16() -ne 0x8664) {
        throw 'CLI executable is not a native x64 PE'
    }
} finally {
    $stream.Dispose()
}

$old = @{}
foreach ($k in [Environment]::GetEnvironmentVariables().Keys) {
    if ($k -like 'RAWRXD_*') { $old[$k] = [Environment]::GetEnvironmentVariable($k); [Environment]::SetEnvironmentVariable($k, $null) }
}

try {
    $ErrorActionPreference = 'Continue'
    $out = & $cli.FullName --help 2>$null
    $code = $LASTEXITCODE
    $ErrorActionPreference = 'Stop'
    Write-Host "exit=$code"
    Write-Host ($out -join "`n")
    if ($code -ne 0) { throw "CLI --help failed with exit $code" }
    if (@($out).Count -eq 0 -or [string]::IsNullOrWhiteSpace(($out -join "`n"))) {
        throw 'Portable CLI --help returned empty output'
    }
    Write-Host 'PORTABLE_INSTALL=PASS'
} finally {
    foreach ($k in $old.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) }
}