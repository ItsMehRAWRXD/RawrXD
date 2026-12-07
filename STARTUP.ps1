#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('ide','cli')][string]$Mode = 'ide',
    [string]$BuildDir = 'build_native',
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
$root = $PSScriptRoot
if ([string]::IsNullOrWhiteSpace($BuildDir)) { Write-Error 'BuildDir cannot be empty'; exit 2 }
if (-not [IO.Path]::IsPathRooted($BuildDir)) { $BuildDir = Join-Path $root $BuildDir }
$BuildDir = [IO.Path]::GetFullPath($BuildDir)

$names = if ($Mode -eq 'ide') {
    @('RawrXD-Win32IDE-Native.exe','RawrXD-Win32IDE.exe','RawrXD-Chromatic.exe','RawrXD.exe')
} else {
    @('rawrxd_cli.exe','RawrXD-CLI-V2.exe','rawr.exe')
}
# Preserve explicit BuildDir selection first. Only use well-defined historical
# build layouts when the default build tree was requested.
$dirs = @(
    (Join-Path $BuildDir "bin/$Configuration"),
    (Join-Path $BuildDir $Configuration),
    (Join-Path $BuildDir 'bin'),
    $BuildDir
)
if ($BuildDir -eq [IO.Path]::GetFullPath((Join-Path $root 'build_native'))) {
    $dirs += @(
        (Join-Path $root "build/bin/$Configuration"),
        (Join-Path $root 'build/bin'),
        (Join-Path $root 'build_crashfix_verify/bin'),
        (Join-Path $root "build_crashfix_verify/bin/$Configuration"),
        (Join-Path $root "build/$Configuration")
    )
}
foreach ($dir in ($dirs | Select-Object -Unique)) {
    foreach ($name in $names) {
        $candidate = Join-Path $dir $name
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        Write-Host "RAWRXD_LAUNCH_MODE=$Mode"
        Write-Host "RAWRXD_LAUNCH_EXECUTABLE=$candidate"
        Push-Location $root
        try {
            $global:LASTEXITCODE = 0
            & $candidate @Arguments
            $code = [int]$global:LASTEXITCODE
        } catch {
            Write-Error "Launching '$candidate' failed: $($_.Exception.Message)"
            exit 3
        } finally {
            Pop-Location
        }
        exit $code
    }
}
Write-Host "RAWRXD_LAUNCH_FAILED=ExecutableNotFound"
Write-Error "No $Mode executable found for configuration $Configuration. Searched: $($dirs -join '; ')"
exit 2
