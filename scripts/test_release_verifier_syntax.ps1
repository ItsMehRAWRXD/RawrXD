# Fail the build on malformed PowerShell release-verifier syntax.
# A prior merge left a truncated length-regex and duplicated script tail.
[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$required=@(
    'tools/release/Verify-PortableRelease.ps1',
    'tools/release/Test-PortableRelease.ps1',
    'tools/release/ReleaseHash.ps1',
    'scripts/verify_native_binary.ps1',
    'scripts/test_real_launcher_binary.ps1',
    'scripts/accept_gui_startup.ps1',
    'STARTUP.ps1'
)
foreach ($relative in $required) {
    $path=Join-Path $root $relative
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "Missing required release script: $relative"
    }
    $tokens=$null
    $errors=$null
    $ast=[Management.Automation.Language.Parser]::ParseFile(
        $path,[ref]$tokens,[ref]$errors)
    if ($null -eq $ast -or ($null -ne $errors -and $errors.Count -gt 0)) {
        $detail=@($errors | ForEach-Object { $_.ToString() }) -join '; '
        throw "Malformed PowerShell source: $relative : $detail"
    }
}
Write-Host "RAWRXD_RELEASE_SCRIPT_SYNTAX=PASS ($($required.Count) scripts)"
