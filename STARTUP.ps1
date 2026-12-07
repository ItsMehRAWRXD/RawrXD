[CmdletBinding()]
param(
    [ValidateSet('ide','cli')][string]$Mode = 'ide',
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build_native'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($BuildDir)) { [Console]::Error.WriteLine('BuildDir cannot be empty'); exit 2 }
if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    [Console]::Error.WriteLine('BuildDir must not be empty.')
    exit 1
}
if (-not [IO.Path]::IsPathRooted($BuildDir)) { $BuildDir = Join-Path $PSScriptRoot $BuildDir }
$BuildDir = [IO.Path]::GetFullPath($BuildDir)
if (-not (Test-Path -LiteralPath $BuildDir -PathType Container)) {
    [Console]::Error.WriteLine("Build directory does not exist: $BuildDir")
    exit 1
}
$names = if ($Mode -eq 'ide') { @('RawrXD-Win32IDE-Native-Ext.exe','RawrXD-Win32IDE-Native.exe','RawrXD-Win32IDE.exe','RawrXD-Chromatic.exe','RawrXD.exe') } else { @('rawrxd_cli.exe','RawrXD-CLI-V2.exe','rawr.exe') }
$dirs = @((Join-Path $BuildDir "bin/$Configuration"), (Join-Path $BuildDir "bin-msvc/$Configuration"), (Join-Path $BuildDir "bin-clang/$Configuration"), (Join-Path $BuildDir $Configuration), (Join-Path $BuildDir 'bin'), (Join-Path $BuildDir 'bin-msvc'), (Join-Path $BuildDir 'bin-clang'), $BuildDir)
$BuildDir = [IO.Path]::GetFullPath($BuildDir)
if ($BuildDir -eq [IO.Path]::GetFullPath((Join-Path $PSScriptRoot 'build_native'))) {
    $dirs += @(
        (Join-Path $PSScriptRoot "build/bin/$Configuration"),
        (Join-Path $PSScriptRoot 'build/bin'),
        (Join-Path $PSScriptRoot 'build_crashfix_verify/bin'),
        (Join-Path $PSScriptRoot "build_crashfix_verify/bin/$Configuration")
    )
}
foreach ($dir in ($dirs | Select-Object -Unique)) {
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
exit 2
