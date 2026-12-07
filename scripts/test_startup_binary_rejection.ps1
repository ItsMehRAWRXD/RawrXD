# Test that the original launcher never executes a resolution-only fake EXE.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$hostExe=(Get-Process -Id $PID).Path
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$temp=Join-Path ([IO.Path]::GetTempPath()) ("rawrxd-invalid-launch-"+[guid]::NewGuid().ToString('N'))
$build=Join-Path $temp 'build_native'
$bin=Join-Path $build 'bin/Release'
try {
    New-Item -ItemType Directory -Path $bin -Force | Out-Null
    $launcher=Join-Path $temp 'STARTUP.ps1'
    Copy-Item -LiteralPath (Join-Path $root 'STARTUP.ps1') -Destination $launcher
    $fake=Join-Path $bin 'RawrXD-Win32IDE-Native.exe'
    [IO.File]::WriteAllText($fake,'resolution-only fixture')
    $resolved=& $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or
        [IO.Path]::GetFullPath(($resolved -join '').Trim()) -ne [IO.Path]::GetFullPath($fake)) {
        throw 'negative fixture did not reach the real candidate selection logic'
    }
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "truncated executable launch accepted: exit $LASTEXITCODE" }
    [IO.File]::WriteAllBytes($fake,[byte[]]::new(512))
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "non-PE executable launch accepted: exit $LASTEXITCODE" }
    Write-Host 'ORIGINAL_LAUNCHER_INVALID_BINARY=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $temp -Force -Recurse -ErrorAction SilentlyContinue
}
