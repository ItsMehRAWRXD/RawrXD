param(
    [string]$Build = "$PSScriptRoot\..\build",
    [int]$DebugRuns = 10,
    [int]$RepairRuns = 3,
    [Parameter(Mandatory)][string]$Out,
    [switch]$Visible
)
# Runs ide_source_debug and ide_repair consecutively with no interaction.
# By default each run happens on a private desktop, so keyboard and mouse
# input on the user's desktop cannot reach the IDE under test.

Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
public static class IdeDesktop {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
  struct SI { public int cb; public string r, desk, title; public int x, y, w, h, cx, cy, fill, flags; public short show, cb2; public IntPtr r2, i, o, e; }
  [StructLayout(LayoutKind.Sequential)] struct PI { public IntPtr p, t; public int pid, tid; }
  [DllImport("user32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern IntPtr CreateDesktopW(string n, IntPtr d, IntPtr m, int f, uint a, IntPtr s);
  [DllImport("user32.dll")] static extern bool CloseDesktop(IntPtr d);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CreateProcessW(string app, StringBuilder cmd, IntPtr pa, IntPtr ta, bool inh, uint fl, IntPtr env, string cwd, ref SI si, out PI pi);
  [DllImport("kernel32.dll")] static extern uint WaitForSingleObject(IntPtr h, uint ms);
  [DllImport("kernel32.dll")] static extern bool GetExitCodeProcess(IntPtr h, out int c);
  [DllImport("kernel32.dll")] static extern bool TerminateProcess(IntPtr h, int c);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr a, string n);
  [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr j, int c, byte[] info, int n);
  [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);
  [DllImport("kernel32.dll")] static extern uint ResumeThread(IntPtr t);

  public static int Run(string cmd, string cwd, string desk, int timeoutMs) {
    IntPtr d = IntPtr.Zero;
    var si = new SI(); si.cb = Marshal.SizeOf(typeof(SI));
    if (!string.IsNullOrEmpty(desk)) {
      d = CreateDesktopW(desk, IntPtr.Zero, IntPtr.Zero, 0, 0x10000000, IntPtr.Zero);
      if (d == IntPtr.Zero) throw new Exception("CreateDesktop failed: " + Marshal.GetLastWin32Error());
      si.desk = desk;
    }
    IntPtr job = CreateJobObjectW(IntPtr.Zero, null);
    var info = new byte[144];
    BitConverter.GetBytes(0x2000).CopyTo(info, 16);
    SetInformationJobObject(job, 9, info, info.Length);
    try {
      PI pi;
      // CREATE_SUSPENDED | CREATE_NO_WINDOW
      if (!CreateProcessW(null, new StringBuilder(cmd), IntPtr.Zero, IntPtr.Zero, false, 0x08000004, IntPtr.Zero, cwd, ref si, out pi))
        throw new Exception("CreateProcess failed: " + Marshal.GetLastWin32Error());
      AssignProcessToJobObject(job, pi.p);
      ResumeThread(pi.t);
      int code = -1;
      if (WaitForSingleObject(pi.p, (uint)timeoutMs) == 0) GetExitCodeProcess(pi.p, out code);
      else TerminateProcess(pi.p, -1);
      CloseHandle(pi.t); CloseHandle(pi.p);
      return code;
    } finally {
      CloseHandle(job);
      if (d != IntPtr.Zero) CloseDesktop(d);
    }
  }
}
"@

$ErrorActionPreference = 'Stop'
$Build = (Resolve-Path $Build).Path
$Out = [IO.Path]::GetFullPath($Out)
if (Test-Path -LiteralPath $Out) { throw "$Out already exists" }
New-Item -ItemType Directory $Out | Out-Null

$tests = @{}
foreach ($t in (& ctest --test-dir $Build -C Release -N -V --show-only=json-v1 -R '^ide_(source_debug|repair)$' | ConvertFrom-Json).tests) { $tests[$t.name] = $t }

$summary = "$Out\summary.txt"
"COMMIT=$(git -C $PSScriptRoot rev-parse HEAD)" | Tee-Object -Append $summary
$root = (Resolve-Path "$PSScriptRoot\..").Path
$sources = 'tests/ide_diag.ps1', 'tests/ide_source_debug.ps1', 'tests/ide_repair.ps1', 'tests/debugger/source_debuggee.cpp',
    'src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32IDE_SourceDebug.cpp', 'acceptance/run_ide_repeat.ps1'
"DIRTY=$(@(git -C $root status --porcelain --untracked-files=all -- $sources).Count)" | Tee-Object -Append $summary
foreach ($s in $sources) { "SOURCE_SHA256[$s]=$((Get-FileHash -LiteralPath (Join-Path $root $s)).Hash)" | Add-Content $summary }
"DESKTOP=$(if ($Visible) { 'interactive' } else { 'private' })" | Tee-Object -Append $summary
"STARTED=$((Get-Date).ToString('o'))" | Tee-Object -Append $summary

$bad = 0
foreach ($plan in @(@('ide_source_debug', $DebugRuns, 300), @('ide_repair', $RepairRuns, 900))) {
    $name, $runs, $limit = $plan
    if ($runs -le 0) { continue }
    if (-not $tests[$name]) { throw "$name is not registered in $Build" }
    $argv = [string[]]$tests[$name].command
    $argv[[array]::IndexOf($argv, '-WorkDir') + 1] = $Out
    $quoted = ($argv | ForEach-Object { "`"$_`"" }) -join ' '
    $passed = 0
    for ($i = 1; $i -le $runs; $i++) {
        $log = "$Out\${name}_$('{0:d2}' -f $i).log"
        $desk = if ($Visible) { '' } else { "RawrXDTest_${PID}_${name}_$i" }
        $env:IDE_DIAG_DESKTOP = if ($desk) { $desk } else { 'interactive' }
        $sw = [Diagnostics.Stopwatch]::StartNew()
        $code = [IdeDesktop]::Run("cmd.exe /s /c `"$quoted > `"$log`" 2>&1`"", $Build, $desk, $limit * 1000)
        $text = if (Test-Path $log) { Get-Content $log } else { @() }
        $where = ($text | Where-Object { $_ -like 'IDE_DIAG_DIR=*' } | Select-Object -First 1) -replace '^IDE_DIAG_DIR=', ''
        $fails = @($text | Where-Object { $_ -match '^\w+=FAIL' } | ForEach-Object { ($_ -split '=')[0] }) -join ','
        $ok = $code -eq 0 -and $where -and (Get-Content "$where\run_status.txt" -ErrorAction SilentlyContinue) -contains 'RESULT=PASS'
        if ($ok) { $passed++ } else { $bad++ }
        "$name run=$i exit=$code seconds=$([int]$sw.Elapsed.TotalSeconds) result=$(if ($ok) { 'PASS' } else { 'FAIL' }) failed=$fails dir=$(if ($where) { Split-Path $where -Leaf })" | Tee-Object -Append $summary
        & { if ($where -and (Test-Path -LiteralPath $where)) {
            foreach ($f in Get-ChildItem -LiteralPath $where -Recurse -File -Force | Sort-Object FullName) {
                "DIAG_SHA256[$($f.FullName.Substring($Out.Length + 1) -replace '\\', '/')]=$((Get-FileHash -LiteralPath $f.FullName).Hash)"
            }
        } } | Add-Content "$Out\manifest.txt"
    }
    "$name passed=$passed/$runs" | Tee-Object -Append $summary
}
"FINISHED=$((Get-Date).ToString('o'))" | Tee-Object -Append $summary
if ($bad) { exit 1 } else { exit 0 }
