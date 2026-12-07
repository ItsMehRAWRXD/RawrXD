# Source-level regression for the interactive-only GUI certification script.
# This does not claim a GUI receipt and never starts a dummy GUI executable.
$ErrorActionPreference = 'Stop'
$source = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'gui_acceptance.ps1')).ProviderPath
$tokens = $null
$errors = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    $source, [ref]$tokens, [ref]$errors)
if ($errors.Count -gt 0) {
    throw "GUI acceptance script cannot be parsed: $($errors[0].Message)"
}
$text = [IO.File]::ReadAllText($source)
$required = @(
    'if ($ni -gt 0 -or $pass -eq 0)',
    "RAWRXD_GUI_ACCEPTANCE=HELD",
    "RAWRXD_GUI_ACCEPTANCE=FAIL",
    "RAWRXD_GUI_ACCEPTANCE=PASS",
    "source commit SHA",
    "source commit does not match checkout HEAD",
    "checkout source commit SHA",
    'git -C $root diff --quiet HEAD --',
    "GUI acceptance requires clean tracked source at checkout HEAD",
    "process alive but no top-level GUI window",
    '$p = $null',
    'finally {',
    'Stop-Process -Id $p.Id -Force -ErrorAction Stop',
    '$p.Dispose()',
    'process_cleanup'
)
foreach ($contract in $required) {
    if (-not $text.Contains($contract)) {
        throw "Required fail-closed GUI acceptance contract missing: $contract"
    }
}
if ($text.Contains('git -C F:\rawrxd') -or
    $text.Contains('if ($fail -gt 0) { exit 1 }' + [Environment]::NewLine + 'exit 0')) {
    throw 'Historical false PASS or hard-coded workstation path reintroduced'
}
# The interactive smoke must gate process launch on structural PE validation,
# even though this portable contract test never starts a real GUI.
$smoke = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot 'verify_real_gui_startup.ps1')).ProviderPath
$parseErrors = $null
$parseTokens = $null
[void][System.Management.Automation.Language.Parser]::ParseFile(
    $smoke, [ref]$parseTokens, [ref]$parseErrors)
if ($parseErrors.Count -gt 0) {
    throw "GUI smoke script cannot be parsed: $($parseErrors[0].Message)"
}
$smokeText = [IO.File]::ReadAllText($smoke)
foreach ($contract in @(
    "verify_native_binary.ps1",
    "failed PE architecture and integrity admission",
     'Start-Process -FilePath $exePath',
    "native_win32_gui_smoke",
    "GUI_WINDOW_OBSERVED"
)) {
    if (-not $smokeText.Contains($contract)) {
        throw "Native GUI smoke verification contract missing: $contract"
    }
}
if ($smokeText.IndexOf("verify_native_binary.ps1") -gt
    $smokeText.IndexOf("Start-Process -FilePath")) {
    throw 'Native GUI smoke starts process before PE validation'
}
Write-Host 'GUI_ACCEPTANCE_SOURCE_CONTRACT=PASS'
exit 0
