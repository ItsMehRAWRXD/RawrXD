#requires -Version 5.1
<#
.SYNOPSIS
Interactive acceptance of the actual STARTUP.ps1 -> native RawrXD IDE window path.
.DESCRIPTION
Unlike verify_real_gui_startup.ps1, this launches the canonical STARTUP.ps1
in a child PowerShell process and observes its actual direct native child.
No cmd.exe stand-in, no mock executable, no headless CI substitution.
Requires an interactive Windows desktop and a built native IDE.
A PASS is launcher/window lifecycle smoke, not feature or GPU certification.
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BuildDir,
    [ValidateSet('Release','Debug','RelWithDebInfo','MinSizeRel')][string]$Configuration='Release',
    [ValidateSet('x64','Win32')][string]$Arch='x64',
    [ValidateRange(5,120)][int]$TimeoutSeconds=30,
    [string]$ReceiptPath
)
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT' -or -not [Environment]::UserInteractive) {
    throw 'Actual launcher GUI acceptance requires interactive Windows.'
}
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../..'))
$launcher = Join-Path $root 'STARTUP.ps1'
$peGate = Join-Path $root 'scripts/verify_native_binary.ps1'
if (-not (Test-Path -LiteralPath $launcher -PathType Leaf) -or
    -not (Test-Path -LiteralPath $peGate -PathType Leaf)) {
    throw 'Required native launcher or PE verifier missing.'
}
$BuildDir = [IO.Path]::GetFullPath($BuildDir)
if (-not (Test-Path -LiteralPath $BuildDir -PathType Container)) {
    throw 'Selected native build directory missing.'
}
$hostExe = (Get-Process -Id $PID).Path
if (-not (Test-Path -LiteralPath $hostExe -PathType Leaf)) { throw 'PowerShell host not found' }
# PowerShell 5.1 child argument quoting: forbid literal double quote in paths.
if ($launcher.Contains('"') -or $BuildDir.Contains('"')) {
    throw 'Unsafe quotation mark in launcher or build path.'
}
$resolved = @(& $hostExe -NoProfile -ExecutionPolicy Bypass -File $launcher -Mode ide -BuildDir $BuildDir -Configuration $Configuration -ResolveOnly)
if ($LASTEXITCODE -ne 0 -or $resolved.Count -ne 1) { throw 'Canonical launcher failed to resolve exactly one native IDE.' }
$exe = [IO.Path]::GetFullPath(([string]$resolved[0]).Trim())
if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Resolved native IDE is absent.' }
$peResult = @(& $hostExe -NoProfile -ExecutionPolicy Bypass -File $peGate -ExePath $exe -Arch $Arch -RequireGui)
if ($LASTEXITCODE -ne 0 -or $peResult -notcontains 'RAWRXD_NATIVE_BINARY=PASS') {
    throw 'Selected native IDE failed PE admission.'
}
$sourceSha = [string](& git -C $root rev-parse HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or $sourceSha -notmatch '^[0-9a-fA-F]{40}$') {
    throw 'Cannot tie launcher acceptance to a source commit.'
}
& git -C $root diff --quiet HEAD --
if ($LASTEXITCODE -ne 0) { throw 'Tracked source differs from checkout HEAD.' }
$beforeHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
$powerShell = $null
$native = $null
$windowSeen = $false
$graceful = $false
$elapsed = [Diagnostics.Stopwatch]::StartNew()
# Launch an actual PowerShell host which runs STARTUP; find the resulting
# direct child by parent PID + executable identity (no by-name loose matching).
$argumentLine = '-NoLogo -NoProfile -ExecutionPolicy Bypass -File "' +
                $launcher + '" -Mode ide -BuildDir "' + $BuildDir +
                '" -Configuration ' + $Configuration
try {
    $powerShell = Start-Process -FilePath $hostExe -ArgumentList $argumentLine -WorkingDirectory $root -PassThru
    while ($elapsed.Elapsed.TotalSeconds -lt $TimeoutSeconds) {
        Start-Sleep -Milliseconds 250
        $powerShell.Refresh()
        if ($powerShell.HasExited) {
            throw "Original launcher exited without a verified IDE window (exit=$($powerShell.ExitCode))."
        }
        $children = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($powerShell.Id)" -ErrorAction Stop)
        foreach ($child in $children) {
            if (-not $child.ExecutablePath) { continue }
            $childPath = [IO.Path]::GetFullPath([string]$child.ExecutablePath)
            if ($childPath -ine $exe) { continue }
            $candidate = Get-Process -Id ([int]$child.ProcessId) -ErrorAction SilentlyContinue
            if (-not $candidate) { continue }
            $candidate.Refresh()
            if ($candidate.HasExited) { continue }
            $native = $candidate
            if ($native.MainWindowHandle -ne [IntPtr]::Zero) {
                $windowSeen = $true
                break
            }
        }
        if ($windowSeen) { break }
    }
    if (-not $windowSeen -or -not $native) {
        throw 'No top-level native IDE window observed as a direct child of the original launcher.'
    }
    $window = $native.MainWindowHandle.ToInt64()
    # A smoke receipt must prove the original launcher can return after
    # a graceful GUI close. Forced cleanup always fails this gate.
    if (-not $native.CloseMainWindow()) { throw 'IDE refused WM_CLOSE.' }
    $graceful = $native.WaitForExit(10000)
    if (-not $graceful) { throw 'IDE did not exit after WM_CLOSE.' }
    $nativeCode = $native.ExitCode
    if (-not $powerShell.WaitForExit(10000)) { throw 'Original launcher did not return after IDE close.' }
    if ($powerShell.ExitCode -ne $nativeCode) {
        throw 'Original launcher failed to propagate the native exit code.'
    }
    if ($nativeCode -ne 0) { throw "GUI closed with nonzero native exit code: $nativeCode" }
    $afterHash = (Get-FileHash -LiteralPath $exe -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($afterHash -ne $beforeHash) { throw 'Native executable changed during acceptance.' }
    $record = [ordered]@{
        kind='original_launcher_gui_lifecycle_smoke'
        certification='smoke_only'
        source_sha=$sourceSha.Trim().ToLowerInvariant()
        executable=$exe
        executable_sha256=$afterHash
        launcher=$launcher
        launcher_process_id=$powerShell.Id
        native_process_id=$native.Id
        window_handle=$window
        close_method='WM_CLOSE'
        launcher_exit_code=$powerShell.ExitCode
        native_exit_code=$nativeCode
        elapsed_ms=[math]::Round($elapsed.Elapsed.TotalMilliseconds,1)
        observed_utc=[DateTime]::UtcNow.ToString('o')
        result='LAUNCHER_GUI_LIFECYCLE_OBSERVED'
    }
    if ($ReceiptPath) {
        $target = [IO.Path]::GetFullPath($ReceiptPath)
        $parent = Split-Path -Parent $target
        if (-not (Test-Path -LiteralPath $parent -PathType Container) -or
            (Test-Path -LiteralPath $target)) {
            throw 'Receipt destination directory missing or receipt already exists.'
        }
        $temp = $target + '.tmp-' + [guid]::NewGuid().ToString('N')
        try {
            [IO.File]::WriteAllText($temp, ($record | ConvertTo-Json -Depth 5),
                                   (New-Object Text.UTF8Encoding($false)))
            Move-Item -LiteralPath $temp -Destination $target -ErrorAction Stop
        } finally {
            if (Test-Path -LiteralPath $temp) { Remove-Item -LiteralPath $temp -Force }
        }
    }
    Write-Output ('RAWRXD_ORIGINAL_LAUNCHER_GUI=PASS source_sha=' + $record.source_sha +
                  ' executable_sha256=' + $record.executable_sha256)
} finally {
    # Any forced termination is failure cleanup, never a PASS.
    if ($native) {
        try {
            if (-not $native.HasExited) { $native.Kill(); [void]$native.WaitForExit(5000) }
        } catch { Write-Warning "Native IDE cleanup failed: $_" }
        $native.Dispose()
    }
    if ($powerShell) {
        # If the parent spawned a native IDE but its top-level window never
        # appeared, still find and reap only its exact executable child.
        try {
            $remaining = @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($powerShell.Id)" -ErrorAction Stop)
            foreach ($entry in $remaining) {
                if (-not $entry.ExecutablePath) { continue }
                if ([IO.Path]::GetFullPath([string]$entry.ExecutablePath) -ine $exe) { continue }
                $orphan = Get-Process -Id ([int]$entry.ProcessId) -ErrorAction SilentlyContinue
                if ($orphan) {
                    try {
                        if (-not $orphan.HasExited) { $orphan.Kill(); [void]$orphan.WaitForExit(5000) }
                    } finally { $orphan.Dispose() }
                }
            }
        } catch { Write-Warning "Undetected IDE child cleanup failed: $_" }
        try {
            if (-not $powerShell.HasExited) { $powerShell.Kill(); [void]$powerShell.WaitForExit(5000) }
        } catch { Write-Warning "Launcher cleanup failed: $_" }
        $powerShell.Dispose()
    }
}
