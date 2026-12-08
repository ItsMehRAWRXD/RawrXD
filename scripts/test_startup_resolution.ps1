# Synthetic executable names only: ResolveOnly never launches the fixtures.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$launcher = Join-Path $repo 'STARTUP.ps1'
$hostExe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-startup-' + [guid]::NewGuid().ToString('N'))
function Assert-Resolve([string]$Mode, [string]$Expected) {
    $actual = & $hostExe -NoProfile -File $launcher -Mode $Mode -BuildDir $root -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or [string]$actual -ne $Expected) { throw "Unexpected $Mode resolution: $actual" }
}
try {
    $release = Join-Path $root 'bin/Release'
    $debug = Join-Path $root 'bin/Debug'
    New-Item -ItemType Directory -Path $release,$debug | Out-Null
    $ide = Join-Path $release 'RawrXD-Win32IDE-Native-Ext.exe'
    $cli = Join-Path $release 'RawrXD-CLI-V2.exe'
    $debugIde = Join-Path $debug 'RawrXD-Win32IDE-Native-Ext.exe'
    foreach ($file in @($ide,$cli,$debugIde)) { [IO.File]::WriteAllBytes($file,[byte[]]@()) }
    Assert-Resolve 'ide' $ide
    Assert-Resolve 'cli' $cli
    $actual = & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $root -Configuration Debug -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or [string]$actual -ne $debugIde) { throw "Unexpected Debug resolution: $actual" }
    $missing = Join-Path $root 'missing'
    $null = & $hostExe -NoProfile -File $launcher -Mode cli -BuildDir $missing -ResolveOnly 2>$null
    if ($LASTEXITCODE -ne 2) { throw "Expected missing executable exit 2, got $LASTEXITCODE" }
    $isolated = Join-Path $root 'isolated'
    New-Item -ItemType Directory -Path $isolated | Out-Null
    $null = & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $isolated -ResolveOnly 2>$null
    if ($LASTEXITCODE -ne 2) { throw 'Explicit empty build directory must not use repository fallback' }
    $batch = Join-Path $repo 'STARTUP.bat'
    if (-not (Test-Path -LiteralPath $batch -PathType Leaf)) { throw 'Batch launcher missing' }
    Write-Host 'STARTUP_RESOLUTION_ASSERTIONS=6'
    exit 0  # do not leak an intentional nonzero child $LASTEXITCODE as the step result
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
