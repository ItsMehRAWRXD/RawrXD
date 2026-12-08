# Windows-only native path discovery regression (no real IDE or CLI is launched).
$ErrorActionPreference = 'Stop'
$fixtureRoot = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-startup-fallback-' + [guid]::NewGuid().ToString('N'))
$sourceLauncher = Join-Path $PSScriptRoot '../STARTUP.ps1'
$hostExe = (Get-Process -Id $PID).Path
New-Item -ItemType Directory -Path $fixtureRoot | Out-Null
try {
    Copy-Item -LiteralPath $sourceLauncher -Destination (Join-Path $fixtureRoot 'STARTUP.ps1')
    $native = Join-Path $fixtureRoot 'build/bin/RawrXD-Win32IDE-Native.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $native) -Force | Out-Null
    [IO.File]::WriteAllText($native, 'resolution-only; never run this file')
    if (Test-Path -LiteralPath (Join-Path $fixtureRoot 'build_native')) {
        throw 'test fixture unexpectedly has a build_native directory'
    }
    $launcher = Join-Path $fixtureRoot 'STARTUP.ps1'
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($actual -join '').Trim()) -ne [IO.Path]::GetFullPath($native)) {
        throw 'default search did not recover historical build/bin IDE'
    }
    $cli = Join-Path $fixtureRoot 'build/bin/rawr.exe'
    [IO.File]::WriteAllText($cli, 'resolution-only; never run this file')
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode cli
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($actual -join '').Trim()) -ne [IO.Path]::GetFullPath($cli)) {
        throw 'default search did not recover historical CLI'
    }
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide -BuildDir (Join-Path $fixtureRoot 'build_native')
    if ($LASTEXITCODE -ne 2) { throw 'explicit default directory unexpectedly searched historical IDE' }
    New-Item -ItemType Directory -Path (Join-Path $fixtureRoot 'build_native') -Force | Out-Null
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode cli -BuildDir (Join-Path $fixtureRoot 'build_native')
    if ($LASTEXITCODE -ne 2) { throw 'explicit existing default directory unexpectedly searched historical CLI' }
    $explicit = Join-Path $fixtureRoot 'explicit'
    New-Item -ItemType Directory -Path $explicit | Out-Null
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -BuildDir $explicit -Mode ide
    if ($LASTEXITCODE -ne 2) { throw 'explicit BuildDir improperly searched historical fallback' }
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -BuildDir (Join-Path $fixtureRoot 'absent')
    if ($LASTEXITCODE -ne 2) { throw 'absent explicit BuildDir was admitted' }
    $legacy = Join-Path $fixtureRoot 'build_ide/bin/Release/RawrXD-Win32IDE.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $legacy) -Force | Out-Null
    [IO.File]::WriteAllText($legacy, 'resolution-only')
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne $native) { throw 'native fallback priority changed' }
    Remove-Item -LiteralPath $native
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne $legacy) { throw 'historical build_ide fallback failed' }
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide -BuildDir $explicit
    if ($LASTEXITCODE -ne 2) { throw 'explicit build root leaked historical build_ide fallback' }
    $spaceRoot = Join-Path $fixtureRoot 'build with spaces'
    $debugExe = Join-Path $spaceRoot 'bin/Debug/RawrXD-Win32IDE-Native.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $debugExe) -Force | Out-Null
    [IO.File]::WriteAllText($debugExe, 'resolution-only')
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide -BuildDir $spaceRoot -Configuration Debug
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne $debugExe) { throw 'space-containing debug root resolution failed' }
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide -BuildDir $spaceRoot -Configuration Release
    if ($LASTEXITCODE -ne 2) { throw 'Debug fixture incorrectly selected for Release' }
    $null = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode cli -BuildDir $spaceRoot -Configuration Debug
    if ($LASTEXITCODE -ne 2) { throw 'IDE fixture incorrectly selected for CLI' }
    Remove-Item -LiteralPath $legacy
    $crashRoot = Join-Path $fixtureRoot 'build_crashfix_verify'
    $generic = Join-Path $crashRoot 'bin/RawrXD-Win32IDE-Native.exe'
    $configured = Join-Path $crashRoot 'bin/Release/RawrXD-Win32IDE-Native.exe'
    $msvc = Join-Path $crashRoot 'bin-msvc/Release/RawrXD-Win32IDE-Native.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $configured),(Split-Path -Parent $msvc) -Force | Out-Null
    foreach ($p in @($generic,$configured,$msvc)) { [IO.File]::WriteAllText($p,'resolution-only') }
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne $configured) { throw 'configured crashfix build should precede generic executable' }
    Remove-Item -LiteralPath $configured
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne $msvc) { throw 'configured historical MSVC build should precede generic executable' }
    # Same-directory native names must take precedence over historical aliases.
    $nativeFirst = Join-Path $fixtureRoot 'build_ide/bin/Release/RawrXD-Win32IDE-Native-Ext.exe'
    New-Item -ItemType Directory -Path (Split-Path -Parent $nativeFirst) -Force | Out-Null
    [IO.File]::WriteAllText($nativeFirst, 'resolution-only')
    $actual = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode ide
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne $nativeFirst) { throw 'native executable precedence failed' }
    $cliResolved = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode cli
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($cliResolved -join '').Trim()) -ne [IO.Path]::GetFullPath($cli)) {
        throw 'IDE/CLI selection isolation failed'
    }
    # Confirm CLI discovery succeeds only with a real CLI-named executable.
    $debugCli = Join-Path $spaceRoot 'bin/Debug/RawrXD-CLI-V2.exe'
    [IO.File]::WriteAllText($debugCli, 'resolution-only')
    $cliResolved = & $hostExe -NoProfile -File $launcher -ResolveOnly -Mode cli -BuildDir $spaceRoot -Configuration Debug
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($cliResolved -join '').Trim()) -ne [IO.Path]::GetFullPath($debugCli)) {
        throw 'CLI-specific executable discovery failed in space-containing Debug directory'
    }
    Write-Host 'STARTUP_DEFAULT_FALLBACK=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $fixtureRoot -Recurse -Force -ErrorAction SilentlyContinue
}
