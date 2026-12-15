# Windows: exercise the original canonical CMD entrypoint without launching a model.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd canonical launch with spaces ' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp | Out-Null
try {
    Copy-Item (Join-Path $repo 'STARTUP.ps1') (Join-Path $tmp 'STARTUP.ps1')
    Copy-Item (Join-Path $repo 'Launch-RawrXD-Canonical.cmd') (Join-Path $tmp 'Launch-RawrXD-Canonical.cmd')
    $launcher = Join-Path $tmp 'Launch-RawrXD-Canonical.cmd'
    $native = Join-Path $tmp 'build_native/bin/Release/RawrXD-Win32IDE-Native.exe'
    $legacy = Join-Path $tmp 'build/bin/Release/RawrXD-Win32IDE-Native.exe'
    foreach ($path in @($native,$legacy)) {
        New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
        [IO.File]::WriteAllText($path, 'path-resolution fixture only')
    }
    $invoke = ('"' + $launcher + '" -ResolveOnly')
    $actual = & $env:ComSpec /d /c $invoke
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($actual -join '').Trim()) -ne [IO.Path]::GetFullPath($native)) {
        throw 'canonical launcher did not prioritize native build'
    }
    Remove-Item -LiteralPath $native
    $actual = & $env:ComSpec /d /c $invoke
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($actual -join '').Trim()) -ne [IO.Path]::GetFullPath($legacy)) {
        throw 'canonical launcher did not recover historical build'
    }
    Remove-Item -LiteralPath $legacy
    $flat = Join-Path $tmp 'build_crashfix_verify/bin/RawrXD-Win32IDE-Native.exe'
    $configured = Join-Path $tmp 'build_crashfix_verify/bin/Release/RawrXD-Win32IDE-Native.exe'
    foreach ($path in @($flat,$configured)) {
        New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
        [IO.File]::WriteAllText($path,'historical resolution fixture')
    }
    $actual = & $env:ComSpec /d /c $invoke
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($actual -join '').Trim()) -ne [IO.Path]::GetFullPath($configured)) {
        throw 'canonical launcher ignored selected historical configuration'
    }
    Remove-Item -LiteralPath $configured
    $actual = & $env:ComSpec /d /c $invoke
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($actual -join '').Trim()) -ne [IO.Path]::GetFullPath($flat)) {
        throw 'canonical launcher did not recover flat historical configuration'
    }
    Remove-Item -LiteralPath (Join-Path $tmp 'STARTUP.ps1')
    $null = & $env:ComSpec /d /c $invoke
    if ($LASTEXITCODE -ne 2) { throw 'canonical launcher missing-script error not forwarded' }
    Write-Host 'CANONICAL_LAUNCHER_SPACED_CHECKOUT=EXERCISED'
    Write-Host 'CANONICAL_LAUNCHER=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
