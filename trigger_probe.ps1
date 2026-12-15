$env:RAWRXD_DEEP2_PROBE_MODEL = "F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf"
$env:RAWRXD_MODEL_PATH = "F:\rawrxd\models\tinyllama-1.1b-chat-v1.0.Q4_K_M.gguf"
$env:RAWRXD_DEEP2_LAZY_LOAD = "1"
$env:RAWRXD_BRIDGE_DISABLE_VULKAN = "0"

# Ensure evidence directory exists
New-Item -ItemType Directory -Path "F:\rawrxd\evidence" -Force | Out-Null

# Clean old logs
Remove-Item -Path "F:\rawrxd\evidence\LOAD_TIME.log" -ErrorAction SilentlyContinue
Remove-Item -Path "F:\rawrxd\evidence\TOP25_C08_C09_DEEP2.log" -ErrorAction SilentlyContinue
Remove-Item -Path "F:\rawrxd\evidence\TOP25_C08_C09_DEEP2_SNAPSHOTS.txt" -ErrorAction SilentlyContinue
Remove-Item -Path "F:\rawrxd\evidence\TOP25_C08_C09_DEEP2_RESPONSE.txt" -ErrorAction SilentlyContinue

# Start the GUI without waiting
$proc = Start-Process -FilePath "F:\rawrxd\build\bin\Release\RawrXD-Win32IDE-Native.exe" -ArgumentList @() -PassThru
"Started process PID: $($proc.Id)"

# Wait for window to appear
$maxWait = 30
$elapsed = 0
while ($elapsed -lt $maxWait) {
    Start-Sleep -Seconds 2
    $elapsed += 2
    try {
        $proc.Refresh()
        $hwnd = $proc.MainWindowHandle
        if ($hwnd -and $hwnd -ne 0) {
            "Window found after $elapsed seconds: $hwnd"
            break
        }
    } catch {
        "Process not running yet or error: $($_.Exception.Message)"
    }
}

# Define Win32 API using Add-Type with correct syntax
Add-Type @"
using System;
using System.Runtime.InteropServices;

public static class Win32Api {
    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern bool PostMessage(IntPtr hWnd, uint msg, IntPtr wParam, IntPtr lParam);
    
    [DllImport("user32.dll", CharSet = CharSet.Auto)]
    public static extern IntPtr FindWindow(string lpClassName, string lpWindowName);
}
"@

# Try to find the window by class name
$hwnd = [Win32Api]::FindWindow("RawrXD_IDE_Window", $null)
if ($hwnd -ne [IntPtr]::Zero) {
    "Found window by class name: $hwnd"
    $result = [Win32Api]::PostMessage($hwnd, 0x0111, [IntPtr]9614, [IntPtr]0)
    "Sent WM_COMMAND 9614, result=$result"
} else {
    "Window not found by class name, trying process main window"
    $hwnd = $proc.MainWindowHandle
    if ($hwnd -and $hwnd -ne 0) {
        "Using process main window: $hwnd"
        $result = [Win32Api]::PostMessage($hwnd, 0x0111, [IntPtr]9614, [IntPtr]0)
        "Sent WM_COMMAND 9614, result=$result"
    } else {
        "No window found"
    }
}

# Wait for the probe to complete (it does a model load + generate)
"Waiting 30 seconds for probe to complete..."
Start-Sleep -Seconds 30

# Check for LOAD_TIME log
$loadTimeLog = "F:\rawrxd\evidence\LOAD_TIME.log"
if (Test-Path $loadTimeLog) {
    "=== LOAD_TIME LOG ==="
    Get-Content $loadTimeLog
} else {
    "LOAD_TIME log not found at $loadTimeLog"
}

# Check for probe log
$probeLog = "F:\rawrxd\evidence\TOP25_C08_C09_DEEP2.log"
if (Test-Path $probeLog) {
    "=== PROBE LOG ==="
    Get-Content $probeLog
} else {
    "Probe log not found at $probeLog"
}

# Check for snapshots
$snapshotPath = "F:\rawrxd\evidence\TOP25_C08_C09_DEEP2_SNAPSHOTS.txt"
if (Test-Path $snapshotPath) {
    "=== SNAPSHOTS ==="
    Get-Content $snapshotPath
}

# Check for response
$responsePath = "F:\rawrxd\evidence\TOP25_C08_C09_DEEP2_RESPONSE.txt"
if (Test-Path $responsePath) {
    "=== RESPONSE ==="
    Get-Content $responsePath
}

# Stop the process
Stop-Process -Id $proc.Id -Force
"Process stopped"
