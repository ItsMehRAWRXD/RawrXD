# Windows smoke test of the historical RawrXD STARTUP entrypoint.
# Creates a disposable executable fixture, never launches an actual IDE.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$launcher = Join-Path $root 'STARTUP.ps1'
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
    Write-Host 'RAWRXD_STARTUP_LAUNCHER=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
