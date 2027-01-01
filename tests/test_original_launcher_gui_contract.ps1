#requires -Version 5.1
# Static regression: only the interactive workstation acceptance script may
# launch the GUI; these assertions never start a synthetic or real IDE.
$ErrorActionPreference = 'Stop'
$target = Join-Path $PSScriptRoot '../scripts/closure/verify_original_launcher_gui.ps1'
$target = [IO.Path]::GetFullPath($target)
if (-not (Test-Path -LiteralPath $target -PathType Leaf)) { throw 'Real launcher acceptance missing' }
$tokens = $null
$errors = $null
[void][Management.Automation.Language.Parser]::ParseFile($target,[ref]$tokens,[ref]$errors)
if ($errors.Count -ne 0) { throw "PowerShell parse failed: $($errors[0].Message)" }
$code = [IO.File]::ReadAllText($target)
$mandatory = @(
    "STARTUP.ps1",
    "verify_native_binary.ps1",
    "-ResolveOnly",
    "Start-Process -FilePath",
    "Get-CimInstance Win32_Process",
    "ParentProcessId=",
    "ExecutablePath",
    "MainWindowHandle",
    "CloseMainWindow()",
    "WaitForExit(10000)",
    "launcher_exit_code",
    "native_exit_code",
    "Get-FileHash",
    "source_sha",
    "RAWRXD_ORIGINAL_LAUNCHER_GUI=PASS",
    "certification='smoke_only'",
    "finally {",
    "throw 'Original launcher did not return after IDE close.'"
)
foreach ($required in $mandatory) {
    if (-not $code.Contains($required)) { throw "Missing launcher evidence contract: $required" }
}
# Do not reject comments mentioning cmd.exe; inspect executable-launch
# syntax instead. A comment is not a process invocation.
$tokensReal = @($tokens | Where-Object { $_.Kind -ne 'Comment' })
$withoutComments = ($tokensReal | ForEach-Object { $_.Text }) -join ' '
if ($withoutComments -match '(?i)(?:Start-Process|&|Invoke-Expression)\s+(?:-FilePath\s+)?(?:''|")?cmd\.exe\b' -or
    $withoutComments -match '(?i)\b(?:ComSpec|COMSPEC)\b' -or
    $code.Contains("certification='production'") -or
    $code.Contains('Start-Process -FilePath $exe')) {
    throw 'Mock executable or bypass of canonical launcher detected'
}
# The direct child identity check must precede a window-handle success claim.
if ($code.IndexOf("ParentProcessId=") -gt $code.IndexOf("MainWindowHandle -ne")) {
    throw 'Native window acceptance not constrained to original launcher child'
}
# Exit-code parity must be checked before PASS.
if ($code.IndexOf('if ($powerShell.ExitCode -ne $nativeCode)') -gt
    $code.IndexOf('RAWRXD_ORIGINAL_LAUNCHER_GUI=PASS')) {
    throw 'PASS emitted before native exit-code propagation proof'
}
# Regression: explanatory comments must not trigger executable-launch rejection.
$commentFixture = '# We intentionally never launch cmd.exe as a stand-in.'
$probeTokens = $null
$probeErrors = $null
[void][Management.Automation.Language.Parser]::ParseInput(
    $commentFixture,[ref]$probeTokens,[ref]$probeErrors)
if ($probeErrors.Count -ne 0) { throw 'Comment fixture failed to parse' }
$commentExecutable = (@($probeTokens | Where-Object { $_.Kind -ne 'Comment' }) |
    ForEach-Object { $_.Text }) -join ' '
if ($commentExecutable -match '(?i)\bcmd\.exe\b') {
    throw 'Comment-only cmd.exe mention falsely rejected'
}
# Regression: an actual executable substitution must still be rejected.
$mockCommand = 'Start-Process -FilePath cmd.exe -PassThru'
if ($mockCommand -notmatch '(?i)(?:Start-Process|&|Invoke-Expression)\s+(?:-FilePath\s+)?(?:''|")?cmd\.exe\b') {
    throw 'Actual cmd.exe process substitution escaped static gate'
}
# Exercise all regex alternatives and reject harmless similarly named files.
$commandPattern = '(?i)(?:Start-Process|&|Invoke-Expression)\s+(?:-FilePath\s+)?(?:''|")?cmd\.exe\b'
foreach ($fixture in @('Start-Process -FilePath cmd.exe -PassThru', '& "CMD.EXE"', "Invoke-Expression 'cmd.exe'")) {
    if ($fixture -notmatch $commandPattern) { throw "Missed substitution fixture: $fixture" }
}
foreach ($fixture in @('Start-Process -FilePath RawrXD.exe', 'Start-Process -FilePath cmdhelper.exe')) {
    if ($fixture -match $commandPattern) { throw "False substitution fixture: $fixture" }
}
if ('$env:ComSpec' -notmatch '(?i)\bComSpec\b') { throw 'ComSpec negative control failed' }
Write-Output 'ORIGINAL_LAUNCHER_GUI_STATIC_CONTRACT=PASS'
