[CmdletBinding()]
param(
    [ValidateSet('ide','cli')][string]$Mode = 'ide',
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build_native'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    [Console]::Error.WriteLine('BuildDir cannot be empty')
    exit 2
}
if (-not [IO.Path]::IsPathRooted($BuildDir)) { $BuildDir = Join-Path $PSScriptRoot $BuildDir }
$names = if ($Mode -eq 'ide') { @('RawrXD-Win32IDE-Native-Ext.exe','RawrXD-Win32IDE-Native.exe','RawrXD-Win32IDE.exe','RawrXD-Chromatic.exe','RawrXD.exe') } else { @('rawrxd_cli.exe','RawrXD-CLI-V2.exe','rawr.exe') }
$dirs = @((Join-Path $BuildDir "bin/$Configuration"), (Join-Path $BuildDir "bin-msvc/$Configuration"), (Join-Path $BuildDir "bin-clang/$Configuration"), (Join-Path $BuildDir $Configuration), (Join-Path $BuildDir 'bin'), (Join-Path $BuildDir 'bin-msvc'), (Join-Path $BuildDir 'bin-clang'), $BuildDir)
# Keep all MSVC/Clang variants while recovering the historical paths only
# for the default build selection. Explicit -BuildDir never searches elsewhere.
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
            Write-Host "RAWRXD_LAUNCH_MODE=$Mode"
            Write-Host "RAWRXD_LAUNCH_EXECUTABLE=$candidate"
            $global:LASTEXITCODE = 0
            Push-Location $PSScriptRoot
            try {
                & $candidate @Arguments
                $code = [int]$global:LASTEXITCODE
            } catch {
                [Console]::Error.WriteLine("Failed to launch: $candidate : $($_.Exception.Message)")
                exit 3
            } finally { Pop-Location }
            exit $code
        }
    }
}
[Console]::Error.WriteLine("No $Mode executable found under $BuildDir. Build the selected configuration first.")
exit 2
