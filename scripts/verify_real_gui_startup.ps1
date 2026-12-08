#requires -Version 5.1
<#
.SYNOPSIS
Launch the actual RawrXD native GUI and verify it presents a top-level window.
.DESCRIPTION
Interactive Windows workstation acceptance tool. Never substitutes cmd.exe for
the IDE; never runs automatically in headless CI. This is a smoke receipt only,
not an end-to-end IDE/Deep2 or GPU certification.
#>
[CmdletBinding()]
param(
    [string]$BuildDir,
    [ValidateSet('Debug','Release','RelWithDebInfo','MinSizeRel')][string]$Configuration = 'Release',
    [ValidateSet('x64','Win32')][string]$Arch = 'x64',
    [ValidateRange(5,120)][int]$TimeoutSeconds = 30,
    [switch]$LeaveRunning,
    [string]$ReceiptPath
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'Native GUI smoke requires interactive Windows.' }
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$launcher = Join-Path $root 'STARTUP.ps1'
if (-not (Test-Path -LiteralPath $launcher -PathType Leaf)) { throw 'Canonical STARTUP.ps1 missing' }
$argsForLauncher = @('-Mode','ide','-Configuration',$Configuration,'-ResolveOnly')
if ($PSBoundParameters.ContainsKey('BuildDir')) {
    if ([string]::IsNullOrWhiteSpace($BuildDir)) { throw 'BuildDir cannot be empty' }
    $argsForLauncher += @('-BuildDir',$BuildDir)
}
$exeOutput = @(& $launcher @argsForLauncher)
if ($LASTEXITCODE -ne 0 -or $exeOutput.Count -ne 1) {
    throw "Native IDE executable resolution failed (exit=$LASTEXITCODE)"
}
$exePath = [IO.Path]::GetFullPath(([string]$exeOutput[0]).Trim())
if (-not (Test-Path -LiteralPath $exePath -PathType Leaf)) { throw "IDE binary missing: $exePath" }
if ([IO.Path]::GetExtension($exePath) -ine '.exe') { throw 'Resolved candidate is not a Windows executable' }
if ([IO.Path]::GetFileName($exePath) -notmatch '^RawrXD(-Win32IDE(-Native(-Ext)?)?|-Chromatic)?\.exe$') {
    throw "Resolved candidate has unexpected IDE executable name: $exePath"
}
# Verify a real PE32/PE32+ executable before spawning it, not just a
# filename matching a RawrXD pattern. Run verifier in a child process because
# its explicit exit code must not terminate this acceptance harness.
$binaryGate = Join-Path $PSScriptRoot 'verify_native_binary.ps1'
if (-not (Test-Path -LiteralPath $binaryGate -PathType Leaf)) {
    throw "Native executable verifier missing: $binaryGate"
}
$hostExe = (Get-Process -Id $PID).Path
& $hostExe -NoProfile -File $binaryGate -ExePath $exePath -Arch $Arch | Out-Null
if ($LASTEXITCODE -ne 0) {
    throw 'Resolved IDE executable failed PE architecture and integrity admission'
}
if ($ReceiptPath -and (Test-Path -LiteralPath $ReceiptPath)) { throw 'Refusing to overwrite an existing GUI receipt' }
$sourceSha = (& git -C $root rev-parse --verify HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or $sourceSha -notmatch '^[0-9a-fA-F]{40}$') {
    throw 'Cannot bind GUI smoke receipt to a source commit'
}
# A dirty checkout cannot truthfully bind this smoke to its HEAD source SHA.
$trackedDiff = @(& git -C $root diff --name-only HEAD -- 2>$null)
if ($LASTEXITCODE -ne 0 -or $trackedDiff.Count -gt 0) {
    throw 'Native GUI smoke requires a clean tracked checkout'
}
$beforeHash = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
$beforeBytes = (Get-Item -LiteralPath $exePath -Force).Length
if ($beforeBytes -le 0) { throw 'Native IDE binary has no bytes' }
$process = $null
$elapsed = [Diagnostics.Stopwatch]::StartNew()
$observed = $false
# -LeaveRunning only applies after a fully completed success receipt. If
# probing/publishing throws, the child must still be retired.
$smokeSucceeded = $false
try {
    $process = Start-Process -FilePath $exePath -WorkingDirectory $root -PassThru -ErrorAction Stop
    while ($elapsed.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        Start-Sleep -Milliseconds 250
        $process.Refresh()
        if ($process.HasExited) { throw "Native IDE exited before opening a window (exit=$($process.ExitCode))" }
        if ($process.MainWindowHandle -ne [IntPtr]::Zero) {
            $observed = $true
            break
        }
    }
    if (-not $observed) { throw "No top-level IDE window observed within $TimeoutSeconds seconds" }
    # Snapshot window identity before closing the actual GUI process.
    $observedHandle = $process.MainWindowHandle.ToInt64()
    if ($observedHandle -eq 0) { throw 'IDE window vanished before receipt' }
    $cleanShutdown = $false
    $nativeExitCode = $null
    if (-not $LeaveRunning) {
        if (-not $process.CloseMainWindow()) {
            throw 'Native IDE rejected a graceful GUI shutdown request'
        }
        if (-not $process.WaitForExit(10000)) {
            throw 'Native IDE did not exit cleanly within ten seconds'
        }
        if ($process.ExitCode -ne 0) {
            throw "Native IDE exited with nonzero code: $($process.ExitCode)"
        }
        $cleanShutdown = $true
        $nativeExitCode = $process.ExitCode
    }
    # Binary bytes must be identical before and after the native GUI run.
    $digest = (Get-FileHash -LiteralPath $exePath -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($digest -cne $beforeHash -or
        (Get-Item -LiteralPath $exePath -Force).Length -ne $beforeBytes) {
        throw 'Native IDE executable changed while running GUI smoke'
    }
    $record = [ordered]@{
        kind = 'native_win32_gui_smoke'
        source_sha = ([string]$sourceSha).Trim().ToLowerInvariant()
        executable = $exePath
        executable_sha256 = $digest
        executable_bytes = $beforeBytes
        process_id = $process.Id
        main_window_handle = $observedHandle
        clean_shutdown_verified = $cleanShutdown
        native_exit_code = $nativeExitCode
        elapsed_ms = [math]::Round($elapsed.Elapsed.TotalMilliseconds,1)
        observed_utc = [DateTime]::UtcNow.ToString('o')
        result = 'GUI_WINDOW_OBSERVED'
        certification = 'smoke_only'
    }
    if ($ReceiptPath) {
        $destination = [IO.Path]::GetFullPath($ReceiptPath)
        $directory = Split-Path -Parent $destination
        if (-not (Test-Path -LiteralPath $directory -PathType Container)) { throw 'GUI receipt directory does not exist' }
        $temporary = $destination + '.tmp-' + [guid]::NewGuid().ToString('N')
        try {
            [IO.File]::WriteAllText($temporary, ($record | ConvertTo-Json -Depth 5), (New-Object Text.UTF8Encoding($false)))
            Move-Item -LiteralPath $temporary -Destination $destination -ErrorAction Stop
        } finally {
            if (Test-Path -LiteralPath $temporary) { Remove-Item -LiteralPath $temporary -Force }
        }
    }
    Write-Output ('RAWRXD_NATIVE_GUI_SMOKE=PASS source_sha=' + $record.source_sha +
                  ' exe_sha256=' + $record.executable_sha256 +
                  ' window=' + $record.main_window_handle +
                  ' clean_shutdown=' + $record.clean_shutdown_verified)
    $smokeSucceeded = $true
} finally {
    if ($process) {
        # A failed smoke must never strand a process, even with -LeaveRunning.
        # The Process handle itself must always be disposed.
        if (-not $LeaveRunning -or -not $smokeSucceeded) {
            try {
                $process.Refresh()
                if (-not $process.HasExited) {
                    if ($process.MainWindowHandle -ne [IntPtr]::Zero) {
                        [void]$process.CloseMainWindow()
                        if (-not $process.WaitForExit(4000)) { $process.Kill() }
                    } else { $process.Kill() }
                }
            } catch { Write-Warning "Unable to close smoke-test process $($process.Id): $_" }
        }
        $process.Dispose()
    }
}
