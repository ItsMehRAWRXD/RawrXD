# Test historical launcher discovery without executing placeholder files.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-launcher-' + [guid]::NewGuid().ToString('N'))
$hostExe = (Get-Process -Id $PID).Path
$count = 0
function Assert-Resolve([string]$Name,[string]$Mode,[string]$Config,[string]$Relative,[string]$Script='STARTUP.ps1') {
    $dir = Join-Path $root $Name
    $path = Join-Path $dir $Relative
    New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
    [IO.File]::WriteAllText($path,'resolution fixture, not executable')
    $argsList = @('-NoProfile','-File',(Join-Path $repo $Script),'-BuildDir',$dir,'-Configuration',$Config,'-ResolveOnly')
    if ($Script -eq 'STARTUP.ps1') { $argsList += @('-Mode',$Mode) }
    $actual = & $hostExe @argsList
    if ($LASTEXITCODE -ne 0 -or ($actual -join '').Trim() -ne [IO.Path]::GetFullPath($path)) { throw "Resolution failed: $Name ($actual)" }
    $script:count++
}
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    Assert-Resolve 'native-ext' ide Release 'bin/Release/RawrXD-Win32IDE-Native-Ext.exe'
    Assert-Resolve 'native' ide Release 'bin/RawrXD-Win32IDE-Native.exe'
    Assert-Resolve 'win32' ide Release 'bin/RawrXD-Win32IDE.exe'
    Assert-Resolve 'chromatic' ide Release 'bin/RawrXD-Chromatic.exe'
    Assert-Resolve 'legacy' ide Release 'RawrXD.exe'
    Assert-Resolve 'msvc-debug' ide Debug 'bin-msvc/Debug/RawrXD-Win32IDE-Native.exe'
    Assert-Resolve 'msvc-flat' ide Release 'bin-msvc/RawrXD-Win32IDE-Native.exe'
    Assert-Resolve 'clang-debug' ide Debug 'bin-clang/Debug/RawrXD-Win32IDE-Native-Ext.exe'
    Assert-Resolve 'clang-flat' ide Release 'bin-clang/RawrXD-Win32IDE-Native.exe'
    Assert-Resolve 'config' ide RelWithDebInfo 'RelWithDebInfo/RawrXD-Win32IDE-Native.exe'
    Assert-Resolve 'cli-native' cli Release 'bin/rawr.exe'
    Assert-Resolve 'cli-legacy' cli Release 'bin/rawrxd_cli.exe'
    Assert-Resolve 'cli-msvc' cli Release 'bin-msvc/Release/rawr.exe'
    Assert-Resolve 'historical' ide Release 'bin/RawrXD-Win32IDE-Native.exe' 'Launch-RawrXD.ps1'
    $missing = Join-Path $root 'missing'
    New-Item -ItemType Directory -Path $missing | Out-Null
    $null = & $hostExe -NoProfile -File (Join-Path $repo 'STARTUP.ps1') -BuildDir $missing -ResolveOnly
    if ($LASTEXITCODE -ne 2) { throw 'missing executable did not fail with launcher exit 2' }
    $count++
    Write-Host "LAUNCHER_RESOLUTION_ASSERTIONS=$count"
    if ($count -ne 15) { throw 'wrong test count' }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
# All assertions passed. The last native call intentionally exited 2; do not leak
# that $LASTEXITCODE as the step result (pwsh -command returns it).
exit 0
