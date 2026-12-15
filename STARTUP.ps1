#requires -Version 5.1
[CmdletBinding()]
param(
    [ValidateSet('ide','cli')][string]$Mode = 'ide',
    [string]$BuildDir = (Join-Path $PSScriptRoot 'build_native'),
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [switch]$ResolveOnly,
    [Parameter(ValueFromRemainingArguments=$true)][string[]]$Arguments
)
$ErrorActionPreference = 'Stop'
if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    [Console]::Error.WriteLine('BuildDir must not be empty.')
    exit 2
}
$root = [IO.Path]::GetFullPath($PSScriptRoot)
if (-not [IO.Path]::IsPathRooted($BuildDir)) { $BuildDir = Join-Path $root $BuildDir }
$BuildDir = [IO.Path]::GetFullPath($BuildDir)
$defaultBuild = [IO.Path]::GetFullPath((Join-Path $root 'build_native'))
$explicitBuild = $PSBoundParameters.ContainsKey('BuildDir')
# An explicitly selected build root must exist. The default may not: historical
# build/bin and crashfix_verify/bin must still be searched during recovery.
if (($explicitBuild -or $BuildDir -ne $defaultBuild) -and
    -not (Test-Path -LiteralPath $BuildDir -PathType Container)) {
    [Console]::Error.WriteLine("Build directory does not exist: $BuildDir")
    exit 2
}
$names = if ($Mode -eq 'ide') {
    @('RawrXD-Win32IDE-Native-Ext.exe','RawrXD-Win32IDE-Native.exe',
      'RawrXD-Win32IDE.exe','RawrXD-Chromatic.exe','RawrXD.exe')
} else {
    @('rawrxd_cli.exe','RawrXD-CLI-V2.exe','rawr.exe')
}
$dirs = @(
    (Join-Path $BuildDir "bin/$Configuration"),
    (Join-Path $BuildDir "bin-msvc/$Configuration"),
    (Join-Path $BuildDir "bin-clang/$Configuration"),
    (Join-Path $BuildDir $Configuration),
    (Join-Path $BuildDir 'bin'),
    (Join-Path $BuildDir 'bin-msvc'),
    (Join-Path $BuildDir 'bin-clang'),
    $BuildDir
)
if (-not $explicitBuild -and $BuildDir -eq $defaultBuild) {
    $dirs += @(
        (Join-Path $root "build/bin/$Configuration"),
        (Join-Path $root "build/bin-msvc/$Configuration"),
        (Join-Path $root "build/bin-clang/$Configuration"),
        (Join-Path $root 'build/bin'),
        (Join-Path $root 'build/bin-msvc'),
        (Join-Path $root 'build/bin-clang'),
        (Join-Path $root "build_ide/bin/$Configuration"),
        (Join-Path $root "build_ide/bin-msvc/$Configuration"),
        (Join-Path $root "build_ide/bin-clang/$Configuration"),
        (Join-Path $root "build_ide/$Configuration"),
        (Join-Path $root 'build_ide/bin'),
        (Join-Path $root 'build_ide/bin-msvc'),
        (Join-Path $root 'build_ide/bin-clang'),
        (Join-Path $root "build_crashfix_verify/bin/$Configuration"),
        (Join-Path $root "build_crashfix_verify/bin-msvc/$Configuration"),
        (Join-Path $root "build_crashfix_verify/bin-clang/$Configuration"),
        (Join-Path $root 'build_crashfix_verify/bin'),
        (Join-Path $root 'build_crashfix_verify/bin-msvc'),
        (Join-Path $root 'build_crashfix_verify/bin-clang')
    )
}
# Native binary identity includes the directories used to reach it.
# Checking only the executable's ReparsePoint bit misses a junction in
# build/bin/Release or a linked explicitly selected build root.
function Test-TrustedLauncherParents([string]$filePath, [string]$boundaryPath) {
    $boundary = [IO.Path]::GetFullPath($boundaryPath)
    $current = [IO.Path]::GetDirectoryName([IO.Path]::GetFullPath($filePath))
    $prefix = $boundary.TrimEnd([char[]]@('\','/')) +
              [IO.Path]::DirectorySeparatorChar
    while (-not [string]::IsNullOrWhiteSpace($current)) {
        if (-not ($current.Equals($boundary,[StringComparison]::OrdinalIgnoreCase) -or
                  $current.StartsWith($prefix,[StringComparison]::OrdinalIgnoreCase))) {
            return $false
        }
        try {
            $item = Get-Item -LiteralPath $current -Force -ErrorAction Stop
            if (-not $item.PSIsContainer -or
                (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
                return $false
            }
        } catch { return $false }
        if ($current.Equals($boundary,[StringComparison]::OrdinalIgnoreCase)) {
            return $true
        }
        $next = [IO.Path]::GetDirectoryName($current)
        if (-not $next -or $next -eq $current) { return $false }
        $current = $next
    }
    return $false
}

foreach ($dir in ($dirs | Select-Object -Unique)) {
    foreach ($name in $names) {
        $candidate = Join-Path $dir $name
        if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
        # A symlinked executable could escape an explicitly chosen build tree.
        $selected = Get-Item -LiteralPath $candidate
        if (($selected.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            [Console]::Error.WriteLine("Refusing linked RawrXD executable: $candidate")
            exit 3
        }
        # Include every ancestor from the selected binary back to the
        # checkout root, or to an explicitly selected external build root.
        # ResolveOnly must fail closed too: GUI acceptance relies on its path.
        $checkoutPrefix = $root.TrimEnd([char[]]@('\','/')) +
                          [IO.Path]::DirectorySeparatorChar
        $boundary = if ($candidate.StartsWith($checkoutPrefix,
                         [StringComparison]::OrdinalIgnoreCase)) { $root }
                    else { $BuildDir }
        if (-not (Test-TrustedLauncherParents $candidate $boundary)) {
            [Console]::Error.WriteLine("Refusing linked/escaped RawrXD build directory: $candidate")
            exit 3
        }
        $candidate = (Resolve-Path -LiteralPath $candidate).ProviderPath
        if ($ResolveOnly) { Write-Output $candidate; exit 0 }
        # ResolveOnly can inspect historical fixtures. Real launch MUST reject
        # truncated or non-PE files instead of passing their path to Windows.
        try {
            if ($selected.Length -lt 512) { throw 'truncated executable' }
            $stream=[IO.File]::Open($candidate,[IO.FileMode]::Open,
                                    [IO.FileAccess]::Read,[IO.FileShare]::ReadWrite)
            try {
                $dos=[byte[]]::new(64)
                if ($stream.Read($dos,0,64) -ne 64 -or
                    $dos[0] -ne 0x4d -or $dos[1] -ne 0x5a) {
                    throw 'invalid DOS executable signature'
                }
                $peOffset=[BitConverter]::ToInt32($dos,0x3c)
                if ($peOffset -lt 64 -or
                    $peOffset -gt $stream.Length - 26) {
                    throw 'invalid PE header offset'
                }
                [void]$stream.Seek($peOffset,[IO.SeekOrigin]::Begin)
                $pe=[byte[]]::new(26)
                if ($stream.Read($pe,0,26) -ne 26 -or
                    $pe[0] -ne 0x50 -or $pe[1] -ne 0x45 -or
                    $pe[2] -ne 0 -or $pe[3] -ne 0) {
                    throw 'missing PE executable signature'
                }
                $machine=[BitConverter]::ToUInt16($pe,4)
                $kind=[BitConverter]::ToUInt16($pe,24)
                $characteristics=[BitConverter]::ToUInt16($pe,22)
                if (($machine -ne 0x8664 -or $kind -ne 0x20b) -and
                    ($machine -ne 0x014c -or $kind -ne 0x10b)) {
                    throw 'unrecognized or inconsistent PE architecture'
                }
                if (($characteristics -band 0x0002) -eq 0 -or
                    ($characteristics -band 0x2000) -ne 0) {
                    throw 'selected executable is not an executable PE image'
                }
                # Validate the complete optional header and a supported Win32
                # subsystem. Some historical IDE variants are console-hosted,
                # so retain support for GUI(2) and Console(3) executables.
                $sectionCount=[BitConverter]::ToUInt16($pe,6)
                $optionalBytes=[BitConverter]::ToUInt16($pe,20)
                if ($sectionCount -lt 1 -or $sectionCount -gt 96 -or
                    $optionalBytes -lt 70 -or
                    [int64]$peOffset + 24 + $optionalBytes -gt $stream.Length) {
                    throw 'invalid or truncated PE section/optional header'
                }
                [void]$stream.Seek(([int64]$peOffset+24+68),[IO.SeekOrigin]::Begin)
                $subsystemBytes=[byte[]]::new(2)
                if ($stream.Read($subsystemBytes,0,2) -ne 2) {
                    throw 'missing PE subsystem'
                }
                $subsystem=[BitConverter]::ToUInt16($subsystemBytes,0)
                if ($subsystem -ne 2 -and $subsystem -ne 3) {
                    throw 'unsupported PE subsystem'
                }
            } finally {
                $stream.Dispose()
            }
        } catch {
            [Console]::Error.WriteLine("Invalid RawrXD binary: $candidate : $($_.Exception.Message)")
            exit 3
        }
        Write-Host "RAWRXD_LAUNCH_MODE=$Mode"
        Write-Host "RAWRXD_LAUNCH_EXECUTABLE=$candidate"
        Push-Location -LiteralPath $root
        try {
            # A nonzero native process exit is a result, not a PowerShell exception.
            if (Test-Path Variable:PSNativeCommandUseErrorActionPreference) {
                $PSNativeCommandUseErrorActionPreference = $false
            }
            $LASTEXITCODE = 0
            & $candidate @Arguments | Out-Default
            $code = [int]$LASTEXITCODE
        } catch {
            [Console]::Error.WriteLine("Failed to launch $candidate : $($_.Exception.Message)")
            exit 3
        } finally {
            Pop-Location
        }
        exit $code
    }
}
[Console]::Error.WriteLine("No $Mode executable found for $Configuration under $BuildDir")
exit 2
