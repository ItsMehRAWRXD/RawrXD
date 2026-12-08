# Positive and negative controls for native IDE integration source encoding.
$ErrorActionPreference = 'Stop'
$path = Join-Path ([System.IO.Path]::GetTempPath()) ('rawrxd-ide-encoding-' + [guid]::NewGuid().ToString('N') + '.hpp')
$checker = Join-Path $PSScriptRoot 'check_ide_source_encoding.ps1'
try {
    $valid = "#pragma once" + [Environment]::NewLine +
             "// Deep2 IDE loader bridge" + [Environment]::NewLine +
             "class Deep2ModelLoader;" + [Environment]::NewLine +
             "bool Deep2LoadModelForBridge();" + [Environment]::NewLine +
             ('// pad ' + ('x' * 180))
    [System.IO.File]::WriteAllText($path, $valid, [System.Text.UTF8Encoding]::new($false))
    & $checker -Source $path
    if ($LASTEXITCODE -ne 0) { throw 'valid UTF-8 fixture was rejected' }
    [System.IO.File]::WriteAllText($path, $valid, [System.Text.Encoding]::Unicode)
    & $checker -Source $path
    if ($LASTEXITCODE -ne 2) { throw 'UTF-16 fixture was accepted' }
    [System.IO.File]::WriteAllBytes($path, ([byte[]](35,112,114,97,103,109,97,32,111,110,99,101,0) + [byte[]](120) * 200))
    & $checker -Source $path
    if ($LASTEXITCODE -ne 2) { throw 'NUL byte fixture was accepted' }
    Write-Host 'IDE_ENCODING_NEGATIVE_CONTROLS=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $path -Force -ErrorAction SilentlyContinue
}
