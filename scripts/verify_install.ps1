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
    throw "install dir not found: $InstallDir"
}
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $InstallDir).ProviderPath)
if ($root -match '(^|[\\/])build(?:[\\/_-][^\\/]*)?([\\/]|$)') {
    throw "portable install must be verified outside the build tree: $root"
}
$cli = Get-ChildItem -LiteralPath $root -Recurse -Filter $CliName -File | Select-Object -First 1
if (-not $cli) { $cli = Get-ChildItem -LiteralPath $root -Recurse -Filter 'RawrXD-CLI-V2.exe' -File | Select-Object -First 1 }
if (-not $cli) { throw "$CliName not found under $root" }
$actual = [IO.Path]::GetFullPath($cli.FullName)
if (-not $actual.StartsWith($root.TrimEnd([char[]]@([char]'/',[char]'\')) +
                           [IO.Path]::DirectorySeparatorChar,
                           [StringComparison]::OrdinalIgnoreCase)) {
    throw "CLI executable escaped the installation root"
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
    if (-not (Test-Path -LiteralPath (Join-Path $root 'share/rawrxd') -PathType Container)) {
        throw 'share/rawrxd missing: standalone shaders/registry are not installed'
    }
    if (-not $out -or [string]::IsNullOrWhiteSpace(($out -join "`n"))) {
        throw 'CLI help produced no user-visible output'
    }
    Write-Host 'PORTABLE_INSTALL=PASS'
} finally {
    foreach ($k in $old.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) }
}