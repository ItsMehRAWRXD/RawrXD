# Isolated copy of the original launchers. Resolve fixtures only, never launch them.
$ErrorActionPreference='Stop'
$repo=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$root=Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-startup-fallback-'+[guid]::NewGuid().ToString('N'))
$hostExe=(Get-Process -Id $PID).Path
$count=0
function New-Case([string]$name) {
    $dir=Join-Path $root $name
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    foreach($script in @('STARTUP.ps1','Launch-RawrXD.ps1')) {
        Copy-Item -LiteralPath (Join-Path $repo $script) -Destination $dir
    }
    return $dir
}
function Add-Fixture([string]$dir,[string]$relative) {
    $path=Join-Path $dir $relative
    New-Item -ItemType Directory -Path (Split-Path -Parent $path) -Force | Out-Null
    [IO.File]::WriteAllText($path,'resolve-only fixture')
    return [IO.Path]::GetFullPath($path)
}
function Assert-Case([string]$name,[string[]]$files,[string]$expected,[string[]]$opts=@(),[int]$code=0,[string]$script='STARTUP.ps1') {
    $dir=New-Case $name
    foreach($f in $files){ $null=Add-Fixture $dir $f }
    $actual=& $hostExe -NoProfile -File (Join-Path $dir $script) -ResolveOnly @opts
    $actualCode=$LASTEXITCODE
    if($actualCode -ne $code){throw "$name expected exit $code got $actualCode"}
    if($code -eq 0 -and ($actual -join '').Trim() -ne [IO.Path]::GetFullPath((Join-Path $dir $expected))){throw "$name resolved $actual"}
    if($code -ne 0 -and ($actual -join '').Trim()){throw "$name unexpectedly returned a path"}
    $script:count++
}
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    Assert-Case 'legacy-flat' @('build/bin/RawrXD-Win32IDE-Native.exe') 'build/bin/RawrXD-Win32IDE-Native.exe'
    Assert-Case 'legacy-config' @('build/bin/Release/RawrXD-Win32IDE-Native.exe') 'build/bin/Release/RawrXD-Win32IDE-Native.exe'
    Assert-Case 'crashfix-flat' @('build_crashfix_verify/bin/RawrXD-Win32IDE-Native.exe') 'build_crashfix_verify/bin/RawrXD-Win32IDE-Native.exe'
    Assert-Case 'crashfix-config' @('build_crashfix_verify/bin/Release/RawrXD-Win32IDE-Native.exe') 'build_crashfix_verify/bin/Release/RawrXD-Win32IDE-Native.exe'
    Assert-Case 'native-first' @('build/bin/RawrXD-Win32IDE-Native.exe','build_native/bin/RawrXD-Win32IDE-Native.exe') 'build_native/bin/RawrXD-Win32IDE-Native.exe'
    Assert-Case 'extended-first' @('build_native/bin/RawrXD-Win32IDE-Native.exe','build_native/bin/RawrXD-Win32IDE-Native-Ext.exe') 'build_native/bin/RawrXD-Win32IDE-Native-Ext.exe'
    Assert-Case 'config-first' @('build_native/bin/RawrXD-Win32IDE-Native.exe','build_native/bin/Release/RawrXD-Win32IDE-Native.exe') 'build_native/bin/Release/RawrXD-Win32IDE-Native.exe'
    Assert-Case 'explicit-isolated' @('build/bin/RawrXD-Win32IDE-Native.exe') '' @('-BuildDir','custom') 2
    Assert-Case 'explicit-relative' @('custom/bin/RawrXD-Win32IDE-Native.exe') 'custom/bin/RawrXD-Win32IDE-Native.exe' @('-BuildDir','custom')
    Assert-Case 'cli-v2' @('build_native/bin/RawrXD-CLI-V2.exe') 'build_native/bin/RawrXD-CLI-V2.exe' @('-Mode','cli')
    Assert-Case 'cli-no-ide' @('build_native/bin/RawrXD-Win32IDE-Native.exe') '' @('-Mode','cli') 2
    Assert-Case 'ide-no-cli' @('build_native/bin/rawr.exe') '' @() 2
    Assert-Case 'nothing-built' @() '' @() 2
    Assert-Case 'historical-wrapper' @('build/bin/RawrXD-Win32IDE-Native.exe') 'build/bin/RawrXD-Win32IDE-Native.exe' @() 0 'Launch-RawrXD.ps1'
    Assert-Case 'historical-cli-fallback' @('build/bin/rawr.exe') 'build/bin/rawr.exe' @('-Mode','cli')
    if($count -ne 15){throw 'wrong assertion count'}
    Write-Host "STARTUP_FALLBACK_ASSERTIONS=$count"
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
