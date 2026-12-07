[CmdletBinding()]
param(
    [ValidateSet('ide','cli')][string]$Mode = 'ide',
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build_native'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
if (-not [IO.Path]::IsPathRooted($BuildDir)) { $BuildDir = Join-Path $PSScriptRoot $BuildDir }
$names = if ($Mode -eq 'ide') { @('RawrXD-Win32IDE-Native-Ext.exe','RawrXD-Win32IDE-Native.exe','RawrXD-Win32IDE.exe','RawrXD-Chromatic.exe','rawrxd.exe') } else { @('rawrxd_cli.exe','rawr.exe') }
$dirs = @((Join-Path $BuildDir "bin/$Configuration"), (Join-Path $BuildDir "bin-msvc/$Configuration"), (Join-Path $BuildDir "bin-clang/$Configuration"), (Join-Path $BuildDir $Configuration), (Join-Path $BuildDir 'bin'), (Join-Path $BuildDir 'bin-msvc'), (Join-Path $BuildDir 'bin-clang'), $BuildDir)
foreach ($dir in $dirs) {
    foreach ($name in $names) {
        $candidate = Join-Path $dir $name
        if (Test-Path -LiteralPath $candidate -PathType Leaf) {
            $candidate = (Resolve-Path -LiteralPath $candidate).ProviderPath
            if ($ResolveOnly) { Write-Output $candidate; exit 0 }
            $LASTEXITCODE = 0
            Push-Location $PSScriptRoot
            try {
                & $candidate @Arguments | Out-Default
                $code = $LASTEXITCODE
            }
            finally { Pop-Location }
            if ($null -eq $code) { $code = 0 }
            exit $code
        }
    }
}
[Console]::Error.WriteLine("No $Mode executable found under $BuildDir. Build the selected configuration first.")
exit 1
