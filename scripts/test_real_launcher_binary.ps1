# Evidence gate for a compiled native executable. Does not claim GUI launch.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BuildDir,
    [ValidateSet('x64','Win32')][string]$Arch='x64',
    [ValidateSet('ide','cli')][string]$Mode='ide'
)
$ErrorActionPreference='Stop'
$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$build = if ([IO.Path]::IsPathRooted($BuildDir)) { $BuildDir } else { Join-Path $root $BuildDir }
$launcher = Join-Path $root 'STARTUP.ps1'
$hostExe = (Get-Process -Id $PID).Path
$native = & $hostExe -NoProfile -File $launcher -Mode $Mode -BuildDir $build -ResolveOnly
if ($LASTEXITCODE -ne 0 -or @($native).Count -ne 1) {
    throw "Native $Mode launcher resolution failed for $build"
}
$selected = [string]$native
$verified = Join-Path $PSScriptRoot 'verify_native_binary.ps1'
& $hostExe -NoProfile -File $verified -ExePath $selected -Arch $Arch
if ($LASTEXITCODE -ne 0) { exit $LASTEXITCODE }
Write-Host "RAWRXD_REAL_LAUNCHER_BINARY=PASS ($Mode)"
exit 0
