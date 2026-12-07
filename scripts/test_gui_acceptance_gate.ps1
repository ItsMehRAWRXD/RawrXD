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
    "process alive but no top-level GUI window",
    'GUI acceptance source commit SHA does not match checked-out HEAD',
    'finally {',
    'Stop-Process -Id $p.Id -Force -ErrorAction Stop'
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
Write-Host 'GUI_ACCEPTANCE_SOURCE_CONTRACT=PASS'
exit 0
