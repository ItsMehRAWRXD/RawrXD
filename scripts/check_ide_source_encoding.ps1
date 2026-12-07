# Byte-level IDE source gate: reject UTF-16 and embedded NULs in C++ headers.
[CmdletBinding()]
param([string]$Source = (Join-Path $PSScriptRoot '../src/deep2/Deep2IDEIntegration.hpp'))
$ErrorActionPreference = 'Stop'
if (-not (Test-Path -LiteralPath $Source -PathType Leaf)) {
    Write-Host "IDE_INTEGRATION_SOURCE_ENCODING=FAIL (missing header)"
    exit 2
}
[byte[]]$bytes = [System.IO.File]::ReadAllBytes((Resolve-Path -LiteralPath $Source).Path)
if ($bytes.Length -lt 128 -or
    ($bytes[0] -eq 0xFF -and $bytes[1] -eq 0xFE) -or
    ($bytes -contains [byte]0)) {
    Write-Host 'IDE_INTEGRATION_SOURCE_ENCODING=FAIL (binary or UTF-16)'
    exit 2
}
$utf8 = [System.Text.UTF8Encoding]::new($false,$true)
try { $text = $utf8.GetString($bytes) }
catch {
    Write-Host 'IDE_INTEGRATION_SOURCE_ENCODING=FAIL (invalid UTF-8)'
    exit 2
}
if (-not $text.Contains('#pragma once') -or
    -not $text.Contains('class Deep2ModelLoader') -or
    -not $text.Contains('Deep2LoadModelForBridge')) {
    Write-Host 'IDE_INTEGRATION_SOURCE_ENCODING=FAIL (entrypoint missing)'
    exit 2
}
Write-Host 'IDE_INTEGRATION_SOURCE_ENCODING=PASS'
exit 0
