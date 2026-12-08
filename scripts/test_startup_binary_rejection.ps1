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
    $coff = [byte[]]::new(512)
    $coff[0]=0x4d; $coff[1]=0x5a
    [Array]::Copy([BitConverter]::GetBytes([int]128),0,$coff,0x3c,4)
    [Array]::Copy([byte[]]@(0x50,0x45,0,0),0,$coff,128,4)
    # Valid PE signature but inconsistent x64 + PE32 optional magic.
    [Array]::Copy([BitConverter]::GetBytes([uint16]0x8664),0,$coff,132,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]0x10b),0,$coff,152,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]2),0,$coff,150,2)
    [IO.File]::WriteAllBytes($fake,$coff)
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "mismatched PE architecture was accepted: $LASTEXITCODE" }
    # Valid machine and optional magic, but DLL image characteristics.
    [Array]::Copy([BitConverter]::GetBytes([uint16]0x20b),0,$coff,152,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]0x2002),0,$coff,150,2)
    [IO.File]::WriteAllBytes($fake,$coff)
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "DLL substituted for EXE was accepted: $LASTEXITCODE" }
    # Build a superficially valid PE header with an unsupported subsystem.
    [Array]::Copy([BitConverter]::GetBytes([uint16]2),0,$coff,150,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),0,$coff,134,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]240),0,$coff,148,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]1),0,$coff,220,2)
    [IO.File]::WriteAllBytes($fake,$coff)
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "unsupported PE subsystem accepted: $LASTEXITCODE" }
    # A truncated optional header must be denied before Windows starts it.
    [Array]::Copy([BitConverter]::GetBytes([uint16]2),0,$coff,220,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]32),0,$coff,148,2)
    [IO.File]::WriteAllBytes($fake,$coff)
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "short optional header accepted: $LASTEXITCODE" }
    # An otherwise plausible image with no executable sections is invalid.
    [Array]::Copy([BitConverter]::GetBytes([uint16]240),0,$coff,148,2)
    [Array]::Copy([BitConverter]::GetBytes([uint16]0),0,$coff,134,2)
    [IO.File]::WriteAllBytes($fake,$coff)
    & $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build 2>$null | Out-Null
    if ($LASTEXITCODE -ne 3) { throw "zero-section PE accepted: $LASTEXITCODE" }
    Write-Host 'ORIGINAL_LAUNCHER_INVALID_BINARY=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $temp -Force -Recurse -ErrorAction SilentlyContinue
}
