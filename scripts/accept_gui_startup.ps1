# Real Windows GUI acceptance of the original PowerShell launcher.
# Requires an interactive Windows desktop and a built IDE executable.
[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$BuildDir,
    [ValidateRange(5,120)][int]$StartupTimeoutSeconds=30,
    [ValidateRange(5,60)][int]$ShutdownTimeoutSeconds=15
)
$ErrorActionPreference='Stop'
$root=(Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$build=if ([IO.Path]::IsPathRooted($BuildDir)) { $BuildDir } else { Join-Path $root $BuildDir }
$launcher=Join-Path $root 'STARTUP.ps1'
$hostExe=(Get-Process -Id $PID).Path
$launcherProcess=$null
$ideProcess=$null
$passed=$false
try {
    if ($env:OS -ne 'Windows_NT') { throw 'interactive Windows is required' }
    $selected=& $hostExe -NoProfile -File $launcher -Mode ide -BuildDir $build -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or @($selected).Count -ne 1) {
        throw 'launcher could not resolve exactly one IDE executable'
    }
    $selected=[IO.Path]::GetFullPath([string]$selected)
    & $hostExe -NoProfile -File (Join-Path $PSScriptRoot 'verify_native_binary.ps1') -ExePath $selected -Arch x64
    if ($LASTEXITCODE -ne 0) { throw 'selected executable failed PE validation' }
    $info=New-Object Diagnostics.ProcessStartInfo
    $info.FileName=$hostExe
    $info.UseShellExecute=$false
    $info.WorkingDirectory=$root
    $info.Arguments='-NoProfile -File "'+$launcher+'" -Mode ide -BuildDir "'+$build+'"'
    $launcherProcess=[Diagnostics.Process]::Start($info)
    if ($null -eq $launcherProcess) { throw 'PowerShell launcher process could not start' }
    $deadline=[DateTime]::UtcNow.AddSeconds($StartupTimeoutSeconds)
    do {
        if ($null -eq $ideProcess) {
            $children=@(Get-CimInstance -ClassName Win32_Process -Filter ("ParentProcessId = {0}" -f $launcherProcess.Id) -ErrorAction Stop)
            foreach ($child in $children) {
                # Resolve the exact launched binary, not just a matching file name.
                # A similarly named child process must never satisfy certification.
                $observedPath=[string]$child.ExecutablePath
                if (-not [string]::IsNullOrWhiteSpace($observedPath) -and
                    [string]::Equals([IO.Path]::GetFullPath($observedPath),$selected,
                                     [StringComparison]::OrdinalIgnoreCase)) {
                    $ideProcess=[Diagnostics.Process]::GetProcessById([int]$child.ProcessId)
                    Write-Host "RAWRXD_GUI_PROCESS_PATH=$observedPath"
                    break
                }
            }
        }
        if ($null -ne $ideProcess) {
            $ideProcess.Refresh()
            if ($ideProcess.HasExited) { throw 'IDE exited before displaying a window' }
            if ($ideProcess.MainWindowHandle -ne [IntPtr]::Zero) { break }
        }
        if ($launcherProcess.HasExited) { throw 'original launcher exited before GUI acceptance' }
        Start-Sleep -Milliseconds 250
    } while ([DateTime]::UtcNow -lt $deadline)
    if ($null -eq $ideProcess -or $ideProcess.MainWindowHandle -eq [IntPtr]::Zero) {
        throw 'no visible IDE main window before deadline'
    }
    Write-Host "RAWRXD_GUI_WINDOW_HANDLE=$($ideProcess.MainWindowHandle)"
    if (-not $ideProcess.CloseMainWindow()) { throw 'IDE main window refused close request' }
    if (-not $ideProcess.WaitForExit($ShutdownTimeoutSeconds*1000)) {
        throw 'IDE did not shut down after closing its window'
    }
    if (-not $launcherProcess.WaitForExit($ShutdownTimeoutSeconds*1000) -or
        $launcherProcess.ExitCode -ne 0) {
        throw 'original launcher did not propagate clean GUI exit'
    }
    Write-Host 'RAWRXD_ORIGINAL_GUI_LAUNCH=PASS'
    $passed=$true
} catch {
    [Console]::Error.WriteLine("RAWRXD_ORIGINAL_GUI_LAUNCH=FAIL: $($_.Exception.Message)")
} finally {
    if ($null -ne $ideProcess) {
        try { if (-not $ideProcess.HasExited) { $ideProcess.Kill(); $ideProcess.WaitForExit() } } catch {}
        $ideProcess.Dispose()
    }
    if ($null -ne $launcherProcess) {
        try { if (-not $launcherProcess.HasExited) { $launcherProcess.Kill(); $launcherProcess.WaitForExit() } } catch {}
        $launcherProcess.Dispose()
    }
}
if ($passed) { exit 0 }
exit 3
