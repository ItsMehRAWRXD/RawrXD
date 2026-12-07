#requires -Version 5.1
# Source contracts for fail-closed portable installation. No executable mocks,
# fake PASS output, or developer workstation paths are used in this test.
$ErrorActionPreference = 'Stop'
$source = Join-Path $PSScriptRoot '../scripts/verify_install.ps1'
$source = [IO.Path]::GetFullPath($source)
$tokens = $null
$errors = $null
[void][Management.Automation.Language.Parser]::ParseFile(
    $source, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) { throw "verify_install.ps1 has syntax errors: $($errors[0].Message)" }
$code = [IO.File]::ReadAllText($source)
$required = @(
    'Test-Path -LiteralPath $InstallDir -PathType Container',
    "portable installation test must run outside source build trees",
    "CLI executable must be a valid basename",
    'Get-ChildItem -LiteralPath $dir -Force',
    "[IO.FileAttributes]::ReparsePoint",
    "Redirected installation entry",
    "Portable CLI executable is empty or truncated",
    "share/rawrxd",
    "Required runtime assets",
    "Portable CLI --help returned empty output",
    'if ($code -ne 0)',
    "PORTABLE_INSTALL=PASS",
    "finally {"
)
foreach ($contract in $required) {
    if (-not $code.Contains($contract)) {
        throw "Missing fail-closed portable installation contract: $contract"
    }
}
if ($code.Contains("Write-Warning 'share/rawrxd missing") -or
    $code.Contains('Get-ChildItem -LiteralPath $InstallDir -Recurse')) {
    throw 'Permissive portable installation verification has returned'
}
if ($code.IndexOf('Required runtime assets') -gt $code.IndexOf('PORTABLE_INSTALL=PASS')) {
    throw 'Install test reports PASS before runtime asset verification'
}
Write-Host 'PORTABLE_INSTALL_SOURCE_CONTRACT=PASS'
