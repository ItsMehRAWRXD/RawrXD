# Windows smoke test of the historical RawrXD STARTUP entrypoint.
# Creates a disposable executable fixture, never launches an actual IDE.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$launcher = Join-Path $root 'STARTUP.ps1'
# Parse the opt-in real GUI acceptance script in CI without starting a GUI.
$guiSmoke = Join-Path $root 'scripts/verify_real_gui_startup.ps1'
$parseTokens = $null
$parseErrors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    $guiSmoke, [ref]$parseTokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    throw ("Native GUI smoke script contains syntax errors: " + ($parseErrors -join '; '))
}

# A failed interactive smoke must clean up its actual child even when
# -LeaveRunning was explicitly selected for an otherwise successful run.
$guiSource = [IO.File]::ReadAllText($guiSmoke)
foreach ($required in @(
    '$smokeSucceeded = $false',
    '$smokeSucceeded = $true',
    'if (-not $LeaveRunning -or -not $smokeSucceeded)',
    '$process.Dispose()'
)) {
    if (-not $guiSource.Contains($required)) {
        throw "GUI process-lifetime contract missing: $required"
    }
}

$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-startup-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    & $launcher -BuildDir $tmp -Mode ide
    if ($LASTEXITCODE -ne 2) { throw 'missing IDE did not return exit 2' }
    $bin = Join-Path $tmp 'bin/Release'
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    $cmd = Join-Path $env:SystemRoot 'System32/cmd.exe'
    if (-not (Test-Path -LiteralPath $cmd -PathType Leaf)) { throw 'cmd.exe fixture unavailable' }
    Copy-Item -LiteralPath $cmd -Destination (Join-Path $bin 'RawrXD-Win32IDE-Native.exe')
    & $launcher -BuildDir $tmp -Mode ide -Arguments @('/c','exit','23')
    if ($LASTEXITCODE -ne 23) { throw "IDE exit was not propagated: $LASTEXITCODE" }
    & $launcher -BuildDir $tmp -Mode cli
    if ($LASTEXITCODE -ne 2) { throw 'IDE executable was incorrectly admitted as CLI' }
    Copy-Item -LiteralPath $cmd -Destination (Join-Path $bin 'rawr.exe')
    & $launcher -BuildDir $tmp -Mode cli -Arguments @('/c','exit','29')
    if ($LASTEXITCODE -ne 29) { throw "CLI exit was not propagated: $LASTEXITCODE" }
    # Exercise the documented batch entry point in an isolated repository layout.
    $batchRoot = Join-Path $tmp 'batch fixture with spaces'
    New-Item -ItemType Directory -Path $batchRoot | Out-Null
    $batch = Join-Path $batchRoot 'Launch_RawrXD_IDE.bat'
    Copy-Item -LiteralPath (Join-Path $root 'Launch_RawrXD_IDE.bat') -Destination $batch
    & $batch
    if ($LASTEXITCODE -ne 2) { throw 'batch launcher did not reject missing canonical delegate' }
    # Install the complete original wrapper chain before positive fallback tests.
    # A historical alias by itself cannot launch; it delegates via the canonical
    # CMD entrypoint to STARTUP.ps1 in the *same* checkout directory.
    $canonical = Join-Path $batchRoot 'Launch-RawrXD-Canonical.cmd'
    $batchStartup = Join-Path $batchRoot 'STARTUP.ps1'
    Copy-Item -LiteralPath (Join-Path $root 'Launch-RawrXD-Canonical.cmd') -Destination $canonical
    Copy-Item -LiteralPath $launcher -Destination $batchStartup
    $historical = Join-Path $batchRoot 'build_ide/bin'
    New-Item -ItemType Directory -Path $historical -Force | Out-Null
    $historicalExe = Join-Path $historical 'RawrXD-Win32IDE.exe'
    Copy-Item -LiteralPath $cmd -Destination $historicalExe
    $resolved = @(& $batch -ResolveOnly)
    if ($LASTEXITCODE -ne 0 -or $resolved.Count -ne 1 -or
        [IO.Path]::GetFullPath(([string]$resolved[0]).Trim()) -ne
        [IO.Path]::GetFullPath($historicalExe)) {
        throw 'historical batch launcher resolved a different native artifact'
    }
    & $batch /c exit 31
    if ($LASTEXITCODE -ne 31) { throw 'historical batch fallback or exit propagation failed' }
    $native = Join-Path $batchRoot 'build_native/bin/Release'
    New-Item -ItemType Directory -Path $native -Force | Out-Null
    $nativeExe = Join-Path $native 'RawrXD-Win32IDE-Native.exe'
    Copy-Item -LiteralPath $cmd -Destination $nativeExe
    Remove-Item -LiteralPath $historicalExe
    $resolved = @(& $batch -ResolveOnly)
    if ($LASTEXITCODE -ne 0 -or $resolved.Count -ne 1 -or
        [IO.Path]::GetFullPath(([string]$resolved[0]).Trim()) -ne
        [IO.Path]::GetFullPath($nativeExe)) {
        throw 'native batch launcher did not prioritize the configured executable'
    }
    & $batch /c exit 37
    if ($LASTEXITCODE -ne 37) { throw 'native batch launcher resolution failed' }
    $original = Join-Path $batchRoot 'STARTUP.bat'
    Copy-Item -LiteralPath (Join-Path $root 'STARTUP.bat') -Destination $original
    # A missing-script negative control needs an absent script. Remove only
    # the disposable checkout copy, then restore it for positive tests.
    Remove-Item -LiteralPath $batchStartup
    & $original
    if ($LASTEXITCODE -ne 2) { throw 'STARTUP.bat missing script did not return 2' }
    Copy-Item -LiteralPath $launcher -Destination $batchStartup
    & $original -Mode ide -BuildDir (Join-Path $batchRoot 'build_native') -ResolveOnly
    if ($LASTEXITCODE -ne 0) { throw 'STARTUP.bat resolution failed' }
    & $original -Mode ide -BuildDir (Join-Path $batchRoot 'build_native') /c exit 41
    if ($LASTEXITCODE -ne 41) { throw "STARTUP.bat exit propagation failed: $LASTEXITCODE" }
    Remove-Item -LiteralPath (Join-Path $native 'RawrXD-Win32IDE-Native.exe')
    $msvc=Join-Path $batchRoot 'build_native/bin-msvc/Release'
    New-Item -ItemType Directory -Path $msvc -Force | Out-Null
    Copy-Item -LiteralPath $cmd -Destination (Join-Path $msvc 'RawrXD-Win32IDE-Native.exe')
    & $batch /c exit 43
    if ($LASTEXITCODE -ne 43) { throw 'MSVC batch launcher resolution failed' }
    Remove-Item -LiteralPath (Join-Path $msvc 'RawrXD-Win32IDE-Native.exe')
    $clang=Join-Path $batchRoot 'build_native/bin-clang/Release'
    New-Item -ItemType Directory -Path $clang -Force | Out-Null
    Copy-Item -LiteralPath $cmd -Destination (Join-Path $clang 'RawrXD-Win32IDE-Native.exe')
    & $batch /c exit 47
    if ($LASTEXITCODE -ne 47) { throw 'Clang batch launcher resolution failed' }
    Write-Host 'RAWRXD_BATCH_LAUNCHER_ASSERTIONS=10'
    Write-Host 'RAWRXD_BATCH_CHECKOUT_SPACES=EXERCISED'
    Write-Host 'RAWRXD_STARTUP_LAUNCHER=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
