[CmdletBinding()]
param(
    [ValidateSet('ide','cli')][string]$Mode = 'ide',
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build_native'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
if (-not [IO.Path]::IsPathRooted($BuildDir)) { $BuildDir = Join-Path $PSScriptRoot $BuildDir }
$names = if ($Mode -eq 'ide') { @('RawrXD-Chromatic.exe','rawrxd.exe') } else { @('rawrxd_cli.exe','rawr.exe') }
$dirs = @((Join-Path $BuildDir "bin/$Configuration"), (Join-Path $BuildDir $Configuration), (Join-Path $BuildDir 'bin'), $BuildDir)
foreach ($dir in $dirs) {
    foreach ($name in $names) {
        $candidate = Join-Path $dir $name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            Push-Location $PSScriptRoot
            try { & $candidate @Arguments; $code = $LASTEXITCODE }
            finally { Pop-Location }
            if ($null -eq $code) { $code = 0 }
            exit $code
        }
    }
}
Write-Error "No $Mode executable found under $BuildDir. Build the selected configuration first."
exit 1
