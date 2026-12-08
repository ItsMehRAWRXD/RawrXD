#requires -Version 5.1
# Contract tests only; an actual native GUI must be executed on the Windows
# workstation and its source-bound receipt independently checked for release.
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$source = Join-Path $root 'scripts/verify_real_gui_startup.ps1'
if (-not (Test-Path -LiteralPath $source -PathType Leaf)) { throw 'Missing actual GUI acceptance script' }
$tokens=$null; $errors=$null
$ast=[Management.Automation.Language.Parser]::ParseFile(
    $source,[ref]$tokens,[ref]$errors)
if ($errors.Count -gt 0) { throw "GUI smoke script parse error: $($errors[0].Message)" }
$code=[IO.File]::ReadAllText($source)
$required=@(
    'STARTUP.ps1',
    '-ResolveOnly',
    'verify_native_binary.ps1',
    'Start-Process -FilePath $exePath',
    '$process.MainWindowHandle',
    '$beforeHash',
    '$beforeBytes',
    "throw 'Native GUI smoke requires a clean tracked checkout'",
    'if (-not $LeaveRunning)',
    'if (-not $process.CloseMainWindow())',
    'if (-not $process.WaitForExit(10000))',
    'if ($process.ExitCode -ne 0)',
    'clean_shutdown_verified = $cleanShutdown',
    'native_exit_code = $nativeExitCode',
    'certification = ' + "'smoke_only'",
    "RAWRXD_NATIVE_GUI_SMOKE=PASS"
)
$cases=0
foreach ($needle in $required) {
    if (-not $code.Contains($needle)) { throw "Missing actual GUI exit/receipt contract: $needle" }
    $cases++
}
# The actual graceful termination and image identity checks MUST precede
# publishing the immutable GUI receipt or printing PASS.
$closeAt = $code.IndexOf('if (-not $process.CloseMainWindow())')
$waitAt = $code.IndexOf('if (-not $process.WaitForExit(10000))')
$exitAt = $code.IndexOf('if ($process.ExitCode -ne 0)')
$hashAt = $code.IndexOf('if ($digest -cne $beforeHash')
$writeAt = $code.IndexOf('if ($ReceiptPath) {', $code.IndexOf('$record = [ordered]@{'))
$passAt = $code.IndexOf("RAWRXD_NATIVE_GUI_SMOKE=PASS")
if ($closeAt -lt 0 -or $waitAt -le $closeAt -or
    $exitAt -le $waitAt -or $hashAt -le $exitAt -or
    $writeAt -le $hashAt -or $passAt -le $writeAt) {
    throw 'GUI accepted before real graceful shutdown and image verification'
}
$cases++
# A test claiming a fully graceful exit must be independent of the branch
# allowing an intentionally left-running debug GUI.
$shutdownSection = $code.Substring($code.IndexOf('if (-not $LeaveRunning)'),
                                    $hashAt - $code.IndexOf('if (-not $LeaveRunning)'))
if (-not $shutdownSection.Contains('$cleanShutdown = $true') -or
    -not $shutdownSection.Contains('$nativeExitCode = $process.ExitCode')) {
    throw 'Only a truly exited GUI may be marked clean shutdown'
}
$cases++
# Failures after Start-Process must still clean up the native child.
if (-not $code.Contains('if (-not $LeaveRunning -or -not $smokeSucceeded)') -or
    -not $code.Contains('$process.Dispose()') -or
    -not $code.Contains('$process.Kill()')) {
    throw 'GUI failure cleanup contract missing'
}
$cases++
# Evidence must remain a smoke, never a production certificate.
if ($code.Contains("certification = 'production'") -or
    $code.Contains('PROMOTE=1')) {
    throw 'GUI smoke must not claim full production certification'
}
$cases++
Write-Output "NATIVE_GUI_EXIT_AND_PROVENANCE_STATIC_CONTRACT=PASS CASES=$cases CERTIFIED=0"
