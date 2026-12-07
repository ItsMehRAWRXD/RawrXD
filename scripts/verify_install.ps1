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
if ([IO.Path]::GetFileName($CliName) -ne $CliName) {
    throw 'CLI executable must be a basename'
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
        throw "share/rawrxd missing (shaders or runtime registry not installed)"
    }
    if (@($out).Count -eq 0 -or [string]::IsNullOrWhiteSpace(($out -join "`n"))) {
        throw "CLI --help returned empty output"
    }
    Write-Host 'PORTABLE_INSTALL=PASS'
} finally {
    foreach ($k in $old.Keys) { [Environment]::SetEnvironmentVariable($k, $old[$k]) }
}