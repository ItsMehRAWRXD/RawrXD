#requires -Version 5.1
# Negative controls for the actual portable installer validator. These fixtures
# do not certify or execute an installed RawrXD binary.
$ErrorActionPreference = 'Stop'
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$validator = Join-Path $repo 'scripts/verify_install.ps1'
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd portable integrity ' + [Guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root -Force | Out-Null
$tests = 0
function ExpectFailure {
    param([string]$Case,[string]$Install,[string]$Name,[string]$Message)
    $errorText = ''
    try {
        & $validator -InstallDir $Install -CliName $Name | Out-Null
    } catch { $errorText = $_.Exception.Message }
    if (-not $errorText.Contains($Message)) {
        throw "Expected [$Case] error [$Message], got [$errorText]"
    }
    $script:tests++
}
try {
    ExpectFailure 'absent install' (Join-Path $root 'missing') 'rawr.exe' 'install directory not found'
    $build = Join-Path $root 'build_ide'
    New-Item -ItemType Directory -Path $build -Force | Out-Null
    ExpectFailure 'build tree forbidden' $build 'rawr.exe' 'outside the source build tree'
    ExpectFailure 'CLI traversal' $root '../outside.exe' 'literal .exe basename'
    ExpectFailure 'CLI wildcard' $root '*.exe' 'literal .exe basename'
    ExpectFailure 'CLI invalid extension' $root 'README.md' 'literal .exe basename'
    ExpectFailure 'CLI empty' $root '' 'literal .exe basename'
    ExpectFailure 'CLI absent' $root 'rawr.exe' 'not found under'
    $exe = Join-Path $root 'rawr.exe'
    [IO.File]::WriteAllBytes($exe,[byte[]](0x4d,0x5a,0,0))
    ExpectFailure 'required share directory' $root 'rawr.exe' 'runtime assets missing'
    $assets = Join-Path $root 'share/rawrxd'
    New-Item -ItemType Directory -Path $assets -Force | Out-Null
    ExpectFailure 'empty share tree' $root 'rawr.exe' 'runtime assets are empty'
    [IO.File]::WriteAllText((Join-Path $assets 'runtime-fixture.txt'),'fixture')
    ExpectFailure 'truncated executable' $root 'rawr.exe' 'valid x64 PE executable'
    $corrupt = New-Object byte[] 512
    $corrupt[0]=0x4d; $corrupt[1]=0x5a
    [IO.File]::WriteAllBytes($exe,$corrupt)
    ExpectFailure 'out-of-range PE header' $root 'rawr.exe' 'PE header is out of bounds'
    Write-Host "PORTABLE_INSTALL_NEGATIVE_PASS=$tests"
    if ($tests -ne 11) { throw 'missing portable negative scenarios' }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
