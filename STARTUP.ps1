#requires -Version 5.1
# RawrXD original startup compatibility entry. Native GUI is the default; CLI
# is explicit. No external model hosting, dynamic download or stale fixed drive.
[CmdletBinding()]
param(
    [ValidateSet('ide', 'cli')][string]$Mode = 'ide',
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build_native'),
    [ValidateSet('Debug', 'Release', 'RelWithDebInfo', 'MinSizeRel')]
    [string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments = $true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'

if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    [Console]::Error.WriteLine('RawrXD launcher: BuildDir cannot be empty')
    exit 2
}
try {
    if (-not [IO.Path]::IsPathRooted($BuildDir)) {
        $BuildDir = Join-Path $PSScriptRoot $BuildDir
    }
    $BuildDir = [IO.Path]::GetFullPath($BuildDir)
} catch {
    [Console]::Error.WriteLine('RawrXD launcher: invalid build directory')
    exit 2
}

# Only an explicitly selected build directory is mandatory. Historically,
# build_native was not always created; the original launcher must still find
# the IDE under an existing build, build_ide or crashfix verify tree.
$explicitBuild = $PSBoundParameters.ContainsKey('BuildDir')
if ($explicitBuild -and
    -not (Test-Path -LiteralPath $BuildDir -PathType Container)) {
    [Console]::Error.WriteLine("RawrXD launcher: build directory missing: $BuildDir")
    exit 2
}
$names = if ($Mode -eq 'ide') {
    @('RawrXD-Win32IDE-Native-Ext.exe', 'RawrXD-Win32IDE-Native.exe',
      'RawrXD-Win32IDE.exe', 'RawrXD-Chromatic.exe')
} else {
    @('rawrxd_cli.exe', 'RawrXD-CLI-V2.exe', 'rawr.exe')
}
$roots = @($BuildDir)
if (-not $explicitBuild) {
    $roots += @(
        (Join-Path $PSScriptRoot 'build'),
        (Join-Path $PSScriptRoot 'build_ide'),
        (Join-Path $PSScriptRoot 'build_crashfix_verify')
    )
}

# Order is source-root scoped and deterministic. ResolveOnly never starts a
# process; CLI and IDE are selected from disjoint executable name sets.
foreach ($root in ($roots | Select-Object -Unique)) {
    if (-not (Test-Path -LiteralPath $root -PathType Container)) { continue }
    $dirs = @(
        (Join-Path $root "bin/$Configuration"),
        (Join-Path $root "bin-msvc/$Configuration"),
        (Join-Path $root "bin-clang/$Configuration"),
        (Join-Path $root $Configuration),
        (Join-Path $root 'bin'),
        (Join-Path $root 'bin-msvc'),
        (Join-Path $root 'bin-clang'),
        $root
    )
    foreach ($dir in ($dirs | Select-Object -Unique)) {
        foreach ($name in $names) {
            $candidate = Join-Path $dir $name
            if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
            $candidate = (Resolve-Path -LiteralPath $candidate).ProviderPath
            if ($ResolveOnly) { Write-Output $candidate; exit 0 }
            Push-Location $PSScriptRoot
            try {
                # Native exit status is never replaced by a pipeline's status
                # or a stale LASTEXITCODE from a previous command.
                $global:LASTEXITCODE = 0
                & $candidate @Arguments
                $exitCode = $LASTEXITCODE
                if ($null -eq $exitCode) { $exitCode = 0 }
            } catch {
                [Console]::Error.WriteLine("RawrXD launcher: execution failed: $($_.Exception.Message)")
                exit 1
            } finally {
                Pop-Location
            }
            exit ([int]$exitCode)
        }
    }
}
[Console]::Error.WriteLine("RawrXD launcher: no $Mode executable found. Configure/build the selected target first.")
exit 2
