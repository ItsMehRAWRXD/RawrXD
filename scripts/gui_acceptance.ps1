# RawrXD native GUI acceptance harness (P0-GUI-03)
#
# Drives the ACTUAL production IDE exe through observable Win32 state (child
# windows, process lifetime, window title). It never converts unavailable GUI
# access into a synthetic PASS: assertions that cannot be evaluated headless are
# reported NOT_IMPLEMENTED with a reason, not PASS.
#
# Usage:
#   pwsh -File scripts/gui_acceptance.ps1 -Exe <path-to-RawrXD-Win32IDE-Native.exe>
#
# Exit 0 only when all required assertions pass and none are NOT_IMPLEMENTED.
# Incomplete interactive coverage is held (exit 3), never promoted.

[CmdletBinding()]
param(
    [Parameter(Mandatory=$true)][string]$Exe,
    [string]$Commit
)
$ErrorActionPreference = "Stop"

$root = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
if ($env:OS -ne 'Windows_NT') { throw 'Native GUI acceptance requires interactive Windows' }
# An operator-provided commit label must never certify a different tree.
# Git HEAD describes the checkout used for the smoke, not proof of executable provenance.
$checkoutCommit = (& git -C $root rev-parse --verify HEAD 2>$null)
if ($LASTEXITCODE -ne 0 -or ([string]$checkoutCommit).Trim() -cnotmatch '^[0-9a-fA-F]{40}$') {
    throw 'GUI acceptance cannot identify the checkout source commit SHA'
}
$checkoutCommit = ([string]$checkoutCommit).Trim().ToLowerInvariant()
if (-not $PSBoundParameters.ContainsKey('Commit')) { $Commit = $checkoutCommit }
$Commit = ([string]$Commit).Trim().ToLowerInvariant()
if ($Commit -cnotmatch '^[0-9a-f]{40}$') {
    throw 'GUI acceptance requires a full source commit SHA'
}
if ($Commit -cne $checkoutCommit) {
    throw 'GUI acceptance source commit does not match checkout HEAD'
}
# The source SHA is not an acceptance identity when tracked files have been
# edited since checkout. Build artifacts may be untracked; tracked source must
# match HEAD exactly before the GUI can issue a source-bound receipt.
& git -C $root diff --quiet HEAD --
if ($LASTEXITCODE -ne 0) {
    throw 'GUI acceptance requires clean tracked source at checkout HEAD'
}
if (-not (Test-Path -LiteralPath $Exe -PathType Leaf)) { throw "exe not found: $Exe" }
$sha = (Get-FileHash -Algorithm SHA256 -LiteralPath $Exe).Hash
$results = New-Object System.Collections.Generic.List[object]
function Rec($suite,$name,$status,$detail){ $results.Add([pscustomobject]@{suite=$suite;name=$name;status=$status;detail=$detail}) }

Add-Type @"
using System;using System.Text;using System.Collections.Generic;using System.Runtime.InteropServices;
public class GA {
 public delegate bool EnumProc(IntPtr h,IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumChildWindows(IntPtr p,EnumProc cb,IntPtr l);
 [DllImport("user32.dll")] public static extern int GetDlgCtrlID(IntPtr h);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern int GetClassName(IntPtr h,StringBuilder s,int m);
 public static List<string> Children(IntPtr root){ var r=new List<string>(); EnumChildWindows(root,(h,l)=>{ var sb=new StringBuilder(128); GetClassName(h,sb,128); r.Add(GetDlgCtrlID(h)+"|"+sb.ToString()+"|"+IsWindowVisible(h)); return true;},IntPtr.Zero); return r; }
}
"@

# ---- GUI-EDIT: startup + gutter 5501 present & visible ----
# Keep the actual process handle before delaying or inspecting the GUI.
# Never leave an orphan IDE if any acceptance assertion throws.
$p = $null
try {
  $p = Start-Process -FilePath $Exe -WorkingDirectory $root -PassThru -ErrorAction Stop
  Start-Sleep -Seconds 8
  $p.Refresh()
  if ($p.HasExited) { Rec "GUI-EDIT" "startup" "FAIL" "exited early code=$($p.ExitCode)" }
  elseif ($p.MainWindowHandle -eq [IntPtr]::Zero) {
    Rec "GUI-EDIT" "startup" "FAIL" "process alive but no top-level GUI window"
  }
  else {
    Rec "GUI-EDIT" "startup" "PASS" "title=$($p.MainWindowTitle)"
    $kids = [GA]::Children($p.MainWindowHandle)
    $gutter = $kids | Where-Object { $_ -match '^5501\|' }
    if ($gutter -and $gutter -match '\|True$') { Rec "GUI-EDIT" "gutter_5501_visible" "PASS" "$gutter" }
    else { Rec "GUI-EDIT" "gutter_5501_visible" "FAIL" "gutter missing/not visible" }
    Rec "GUI-EDIT" "gutter_rendering_numbers" "NOT_IMPLEMENTED" "requires pixel sampling / document open via UI"
    Rec "GUI-EDIT" "scroll_resize_edit" "NOT_IMPLEMENTED" "requires interactive message injection + content compare"
  }
} finally {
  if ($null -ne $p) {
    try {
      $p.Refresh()
      if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction Stop }
    } catch {
      Rec "GUI-EDIT" "process_cleanup" "FAIL" "unable to terminate process $($p.Id): $_"
    } finally {
      $p.Dispose()
    }
  }
}

# ---- GUI-RUN / GUI-DBG / GUI-VT: require fixtures + command injection ----
Rec "GUI-RUN" "launch_artifact_no_rebuild" "NOT_IMPLEMENTED" "needs IDM_BUILD_RUN injection + configured target + artifact hash/mtime compare"
Rec "GUI-DBG" "pdb_break_step_inspect" "NOT_IMPLEMENTED" "needs compiled PDB fixture + debug session drive"
Rec "GUI-VT" "ansi_vt_render" "NOT_IMPLEMENTED" "needs terminal fixture + visible-state capture (baseline for B08)"

$pass = ($results | Where-Object status -eq 'PASS').Count
$fail = ($results | Where-Object status -eq 'FAIL').Count
$ni   = ($results | Where-Object status -eq 'NOT_IMPLEMENTED').Count
$results | Format-Table -Auto
"EXE_SHA256=$sha"; "SOURCE_COMMIT=$Commit"; "PASS=$pass FAIL=$fail NOT_IMPLEMENTED=$ni"
if ($fail -gt 0) {
  "RAWRXD_GUI_ACCEPTANCE=FAIL"
  exit 1
}
if ($ni -gt 0 -or $pass -eq 0) {
  "RAWRXD_GUI_ACCEPTANCE=HELD"
  exit 3
}
"RAWRXD_GUI_ACCEPTANCE=PASS"
exit 0