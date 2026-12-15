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
if ($root -match '(^|[\\/])build(?:[\\/_-][^\\/]*)?([\\/]|$)') {
    throw "portable install test must run outside the source build tree: $root"
}
if ([string]::IsNullOrWhiteSpace($CliName) -or
    [IO.Path]::GetFileName($CliName) -ne $CliName -or
    [IO.Path]::GetExtension($CliName) -ine '.exe' -or
    $CliName.IndexOfAny([char[]]@('*','?','[',']')) -ge 0) {
    throw 'CLI executable must be a literal .exe basename'
}
$cli = Get-ChildItem -LiteralPath $root -Recurse -Filter $CliName -File |
       Select-Object -First 1
if (-not $cli) {
    $cli = Get-ChildItem -LiteralPath $root -Recurse -Filter 'RawrXD-CLI-V2.exe' -File |
           Select-Object -First 1
}
if (-not $cli) { throw "$CliName not found under $root" }
if (($cli.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw "CLI executable is a redirected link"
}
# A portable-install receipt is not valid if required runtime files were
# merely warned about, or if the executable was an arbitrary text fixture.
$assets = Join-Path $root 'share/rawrxd'
if (-not (Test-Path -LiteralPath $assets -PathType Container)) {
    throw 'portable runtime assets missing (share/rawrxd)'
}
if (((Get-Item -LiteralPath $assets -Force).Attributes -band
     [IO.FileAttributes]::ReparsePoint) -ne 0) {
    throw 'portable runtime assets must not be a redirected directory'
}
if (-not (Get-ChildItem -LiteralPath $assets -Recurse -File -ErrorAction Stop |
          Select-Object -First 1)) {
    throw 'portable runtime assets are empty'
}
$cliPath = [IO.Path]::GetFullPath($cli.FullName)
$relativePrefix = $root.TrimEnd([char[]]@('\','/')) + [IO.Path]::DirectorySeparatorChar
if (-not $cliPath.StartsWith($relativePrefix,
                             [StringComparison]::OrdinalIgnoreCase)) {
    throw 'CLI executable escaped the installation root'
}
# Every ancestor inside the portable tree must be an actual directory, not
# a symlink/junction that redirects the selected binary outside the package.
$parent = [IO.Path]::GetDirectoryName($cliPath)
while ($parent -and -not $parent.Equals($root,
                                      [StringComparison]::OrdinalIgnoreCase)) {
    if (-not $parent.StartsWith($relativePrefix,
                               [StringComparison]::OrdinalIgnoreCase) -or
        ((Get-Item -LiteralPath $parent -Force).Attributes -band
         [IO.FileAttributes]::ReparsePoint) -ne 0) {
        throw 'CLI executable parent escapes portable install'
    }
    $parent = [IO.Path]::GetDirectoryName($parent)
}
$stream = [IO.File]::Open($cliPath,[IO.FileMode]::Open,
                          [IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
try {
    if ($stream.Length -lt 512) { throw 'CLI is not a valid x64 PE executable' }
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
        throw "CLI --help returned empty output"
    }
    Write-Host 'PORTABLE_INSTALL=PASS'
} finally {
    foreach ($k in $old.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) }
}