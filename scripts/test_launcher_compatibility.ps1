# Windows-only end-to-end native launcher wrapper acceptance, using cmd.exe as fixture.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-launch-compat-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    foreach ($entry in @('STARTUP.ps1','Launch-RawrXD.ps1','STARTUP.bat','Launch-RawrXD-Canonical.cmd')) {
        Copy-Item -LiteralPath (Join-Path $root $entry) -Destination (Join-Path $tmp $entry)
    }
    $wrapper = Join-Path $tmp 'Launch-RawrXD.ps1'
    $binary = Join-Path $tmp 'build_native/bin/Release/RawrXD-Win32IDE-Native.exe'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $binary) | Out-Null
    $cmd = Join-Path $env:SystemRoot 'System32/cmd.exe'
    if (-not (Test-Path -LiteralPath $cmd -PathType Leaf)) { throw 'Windows cmd.exe fixture missing' }
    Copy-Item -LiteralPath $cmd -Destination $binary
    $selected = & $wrapper -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or [IO.Path]::GetFullPath(($selected -join '').Trim()) -ne [IO.Path]::GetFullPath($binary)) {
        throw 'compatibility wrapper did not resolve the native IDE'
    }
    & $wrapper -BuildDir (Join-Path $tmp 'build_native') -Passthrough @('/c','exit','17')
    if ($LASTEXITCODE -ne 17) { throw "PowerShell wrapper did not propagate exit 17: $LASTEXITCODE" }
    $canonical = Join-Path $tmp 'Launch-RawrXD-Canonical.cmd'
    & $canonical /c exit 19
    if ($LASTEXITCODE -ne 19) { throw "canonical CMD did not propagate exit 19: $LASTEXITCODE" }
    $batch = Join-Path $tmp 'STARTUP.bat'
    & $batch -Mode ide /c exit 23
    if ($LASTEXITCODE -ne 23) { throw "STARTUP.bat did not propagate exit 23: $LASTEXITCODE" }
    Remove-Item -LiteralPath $binary
    $selected = & $wrapper -ResolveOnly
    if ($LASTEXITCODE -ne 2) { throw "wrapper did not fail on missing native IDE: $LASTEXITCODE" }
    Write-Host 'RAWRXD_COMPAT_LAUNCHERS=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
