# Shared diagnostics for the IDE acceptance scripts. Dot-source this file and
# pass the script's own helper class to Add-DiagType so it can call IdeDiag.
#
# Every run gets its own directory under <WorkDir>\runs and is never deleted:
#   input.json        arguments, binary hashes and environment
#   inputs\           copies of the files the run started from
#   trace.log         each input sent to the IDE and the window state around it
#   failures\         editor text, output and window state at each failed check
#   exit_status.txt   how each IDE process ended
#   run_status.txt    result of the whole run

$DiagSource = @"
using System; using System.IO; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class IdeDiag {
  delegate bool EP(IntPtr h, IntPtr l);
  [StructLayout(LayoutKind.Sequential)] struct RECT { public int l, t, r, b; }
  [StructLayout(LayoutKind.Sequential)] struct GTI { public int cb, flags; public IntPtr active, focus, capture, menu, move, caret; public RECT rc; }
  [StructLayout(LayoutKind.Sequential)] struct LII { public uint cb, time; }
  [DllImport("user32.dll")] static extern bool EnumWindows(EP f, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EP f, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindow(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsWindowEnabled(IntPtr h);
  [DllImport("user32.dll")] static extern bool IsHungAppWindow(IntPtr h);
  [DllImport("user32.dll")] static extern IntPtr GetForegroundWindow();
  [DllImport("user32.dll")] static extern IntPtr GetAncestor(IntPtr h, uint f);
  [DllImport("user32.dll")] static extern bool GetGUIThreadInfo(uint t, ref GTI g);
  [DllImport("user32.dll")] static extern bool GetLastInputInfo(ref LII i);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, StringBuilder l, uint f, uint t, out IntPtr r);
  [DllImport("user32.dll")] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, IntPtr l, uint f, uint t, out IntPtr r);
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, uint pid);
  [DllImport("kernel32.dll")] static extern IntPtr VirtualAllocEx(IntPtr p, IntPtr a, UIntPtr n, uint t, uint prot);
  [DllImport("kernel32.dll")] static extern bool VirtualFreeEx(IntPtr p, IntPtr a, UIntPtr n, uint t);
  [DllImport("kernel32.dll")] static extern bool WriteProcessMemory(IntPtr p, IntPtr a, byte[] b, UIntPtr n, out UIntPtr w);
  [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr p, IntPtr a, byte[] b, UIntPtr n, out UIntPtr w);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  [DllImport("kernel32.dll", CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObjectW(IntPtr a, string n);
  [DllImport("kernel32.dll")] static extern bool SetInformationJobObject(IntPtr j, int c, byte[] info, int n);
  [DllImport("kernel32.dll")] static extern bool AssignProcessToJobObject(IntPtr j, IntPtr p);

  static string dir; static uint pid; static IntPtr main; static IntPtr job; static int failures;
  static readonly object gate = new object();

  public static void Init(string d) { dir = d; }
  public static void Bind(int p, IntPtr m) { pid = (uint)p; main = m; }

  // Processes in the job end when this script ends, even if it is killed.
  public static bool Contain(IntPtr process) {
    if (job == IntPtr.Zero) {
      job = CreateJobObjectW(IntPtr.Zero, null);
      var info = new byte[144];  // JOBOBJECT_EXTENDED_LIMIT_INFORMATION, x64
      BitConverter.GetBytes(0x2000).CopyTo(info, 16);  // KILL_ON_JOB_CLOSE
      SetInformationJobObject(job, 9, info, info.Length);
    }
    return AssignProcessToJobObject(job, process);
  }

  public static void Log(string s) {
    if (dir == null) return;
    lock (gate) {
      try { File.AppendAllText(Path.Combine(dir, "trace.log"), DateTime.Now.ToString("HH:mm:ss.fff") + " " + s + "\r\n"); } catch (IOException) {}
    }
  }
  static string Cls(IntPtr h) { var s = new StringBuilder(128); GetClassName(h, s, 128); return s.ToString(); }
  static long Msg(IntPtr h, uint m, long w, long l) { IntPtr r; SendMessageTimeoutW(h, m, (IntPtr)w, (IntPtr)l, 2, 2000, out r); return (long)r; }
  static string Text(IntPtr h) {
    if (h == IntPtr.Zero) return "";
    int n = (int)Msg(h, 0xE, 0, 0); if (n <= 0) return "";
    var s = new StringBuilder(n + 2); IntPtr r; SendMessageTimeoutW(h, 0xD, (IntPtr)(n + 1), s, 2, 2000, out r); return s.ToString();
  }
  static string Q(string s) { return Quote(s != null && s.Length > 300 ? s.Substring(0, 300) + "..." : s); }
  public static string Quote(string s) {
    if (s == null) return "\"\"";
    return "\"" + s.Replace("\\", "\\\\").Replace("\"", "\\\"").Replace("\r", "\\r").Replace("\n", "\\n") + "\"";
  }
  static string W(IntPtr h) {
    if (h == IntPtr.Zero) return "none";
    if (!IsWindow(h)) return "0x" + h.ToString("X") + "(gone)";
    return "0x" + h.ToString("X") + "[" + Cls(h) + "#" + GetDlgCtrlID(h) + "]";
  }
  static List<IntPtr> Tops() {
    var o = new List<IntPtr>();
    EnumWindows((h, l) => { uint p; GetWindowThreadProcessId(h, out p); if (p == pid && IsWindowVisible(h)) o.Add(h); return true; }, IntPtr.Zero);
    return o;
  }
  static IntPtr Find(IntPtr root, Func<IntPtr, bool> f) {
    IntPtr hit = IntPtr.Zero;
    EnumChildWindows(root, (h, l) => { if (f(h)) { hit = h; return false; } return true; }, IntPtr.Zero);
    return hit;
  }
  static IntPtr Kid(IntPtr root, int id) { return Find(root, h => GetDlgCtrlID(h) == id); }

  // Works on any desktop, unlike Process.MainWindowHandle.
  public static IntPtr MainWindow(int p) {
    IntPtr best = IntPtr.Zero;
    EnumWindows((h, l) => {
      uint o; GetWindowThreadProcessId(h, out o);
      if (o == (uint)p && IsWindowVisible(h) && Cls(h) == "RawrXD_IDE_Window") { best = h; return false; }
      return true; }, IntPtr.Zero);
    return best;
  }

  // Tab captions live in the IDE's address space.
  static string Tabs(IntPtr tab) {
    if (tab == IntPtr.Zero) return "none";
    int n = (int)Msg(tab, 0x1304, 0, 0), cur = (int)Msg(tab, 0x130B, 0, 0);
    var sb = new StringBuilder("count=" + n + " active=" + cur);
    IntPtr proc = OpenProcess(0x38, false, pid);
    if (proc == IntPtr.Zero) return sb.ToString();
    IntPtr mem = VirtualAllocEx(proc, IntPtr.Zero, (UIntPtr)1024, 0x3000, 4);
    if (mem != IntPtr.Zero) {
      for (int i = 0; i < n && i < 20; i++) {
        var item = new byte[1024]; UIntPtr k;
        BitConverter.GetBytes(1).CopyTo(item, 0);  // TCIF_TEXT
        BitConverter.GetBytes((long)mem + 64).CopyTo(item, 16);
        BitConverter.GetBytes(400).CopyTo(item, 24);
        WriteProcessMemory(proc, mem, item, (UIntPtr)1024, out k);
        Msg(tab, 0x133C, i, (long)mem);
        ReadProcessMemory(proc, mem, item, (UIntPtr)1024, out k);
        string t = Encoding.Unicode.GetString(item, 64, 800); int z = t.IndexOf('\0'); if (z >= 0) t = t.Substring(0, z);
        sb.Append(" " + (i == cur ? "*" : "") + Q(t));
      }
      VirtualFreeEx(proc, mem, UIntPtr.Zero, 0x8000);
    }
    CloseHandle(proc);
    return sb.ToString();
  }

  public static string State() {
    if (main == IntPtr.Zero) return "no IDE window";
    var sb = new StringBuilder();
    var li = new LII(); li.cb = 8; GetLastInputInfo(ref li);
    sb.Append("user_idle_ms=" + unchecked((uint)Environment.TickCount - li.time));
    IntPtr fg = GetForegroundWindow(); uint fp = 0; if (fg != IntPtr.Zero) GetWindowThreadProcessId(fg, out fp);
    sb.Append(" foreground=" + (fg == IntPtr.Zero ? "none" : fp == pid ? W(fg) : "other(pid=" + fp + "," + Cls(fg) + ")"));
    if (!IsWindow(main)) return sb.Append(" main=gone").ToString();
    if (IsHungAppWindow(main)) return sb.Append(" main=hung").ToString();
    uint o; uint t = GetWindowThreadProcessId(main, out o);
    var g = new GTI(); g.cb = Marshal.SizeOf(typeof(GTI)); GetGUIThreadInfo(t, ref g);
    sb.Append(" active=" + W(g.active) + " focus=" + W(g.focus) + " gui_flags=0x" + g.flags.ToString("X"));
    sb.Append(" title=" + Q(Text(main)) + " enabled=" + IsWindowEnabled(main));
    sb.Append(" tabs={" + Tabs(Find(main, h => Cls(h) == "SysTabControl32")) + "}");
    IntPtr ed = Kid(main, 1001);
    if (ed != IntPtr.Zero) {
      long sel = Msg(ed, 0xB0, 0, 0); int a = (int)(sel & 0xFFFF), b = (int)((sel >> 16) & 0xFFFF);
      string e = Text(ed).Replace("\r\n", "\r");
      int line = 1; for (int i = 0; i < a && i < e.Length; i++) if (e[i] == '\r') line++;
      sb.Append(" editor={len=" + e.Length + " sel=" + a + "-" + b + " line=" + line + " modified=" + Msg(ed, 0xB8, 0, 0));
      if (b > a && b <= e.Length) sb.Append(" text=" + Q(e.Substring(a, b - a)));
      sb.Append("}");
    }
    IntPtr st = Find(main, h => Cls(h) == "msctls_statusbar32");
    if (st != IntPtr.Zero) sb.Append(" status=" + Q(Text(st)));
    foreach (var h in Tops()) {
      if (h == main || Cls(h).Contains("InputIndicator") || Cls(h).Contains("Input Indicator")) continue;
      sb.Append(" window={" + W(h) + " " + Q(Text(h)));
      IntPtr list = Find(h, c => Cls(c) == "ListBox" && IsWindowVisible(c));
      if (list != IntPtr.Zero) {
        int n = (int)Msg(list, 0x18B, 0, 0), c = (int)Msg(list, 0x188, 0, 0);
        sb.Append(" list=" + n + " sel=" + c);
        if (c >= 0) { var s = new StringBuilder(1024); IntPtr r; SendMessageTimeoutW(list, 0x189, (IntPtr)c, s, 2, 2000, out r); sb.Append(" " + Q(s.ToString())); }
      }
      IntPtr input = Find(h, c => Cls(c) == "Edit" && IsWindowVisible(c));
      if (input != IntPtr.Zero) sb.Append(" input=" + Q(Text(input)));
      sb.Append("}");
    }
    return sb.ToString();
  }

  public static void Input(IntPtr h, string what) {
    if (dir == null) return;
    IntPtr root = h == IntPtr.Zero ? h : GetAncestor(h, 2);
    Log("INPUT " + what + " -> " + W(h) + (root != h && root != IntPtr.Zero ? " in " + Cls(root) : "") + " | " + State());
  }
  public static void Sent(IntPtr h, bool ok) { if (!ok) Log("INPUT NOT DELIVERED to " + W(h)); }
  public static void Check(string name, bool ok, string detail) {
    if (dir == null) return;
    string s = State();
    Log((ok ? "PASS " : "FAIL ") + name + " | " + s);
    if (!ok) Snapshot(name, detail, s);
  }
  public static void Snapshot(string name, string detail, string s) {
    if (dir == null) return;
    try {
      string d = Path.Combine(dir, "failures"); Directory.CreateDirectory(d);
      string f = Path.Combine(d, (++failures).ToString("00") + "_" + name);
      File.WriteAllText(f + ".state.txt", s + "\r\n\r\n" + detail);
      if (main != IntPtr.Zero && IsWindow(main)) {
        File.WriteAllText(f + ".editor.txt", Text(Kid(main, 1001)));
        File.WriteAllText(f + ".output.txt", Text(Kid(main, 1303)));
      }
    } catch (IOException) {}
  }
}
"@

function Add-DiagType($source) {
    $code = $source -replace '^using System;.*Runtime.InteropServices;', ''
    Add-Type -TypeDefinition ($DiagSource + "`n" + $code) -ErrorAction Stop
}

function Get-DiagHash($path) { if ($path -and (Test-Path -LiteralPath $path -PathType Leaf)) { (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash } else { $null } }

# Ends IDE processes left behind by an interrupted earlier run. Only processes
# recorded by these scripts, with the same start time, are touched.
function Clear-DiagLeftovers($runs) {
    $ended = @()
    foreach ($f in Get-ChildItem -LiteralPath $runs -Recurse -Depth 1 -Filter 'ide_process.json' -ErrorAction SilentlyContinue) {
        $r = Get-Content -LiteralPath $f.FullName -Raw | ConvertFrom-Json
        $owner = Get-Process -Id $r.owner -ErrorAction SilentlyContinue
        if ($owner -and $owner.StartTime.ToUniversalTime().Ticks -eq [long]$r.ownerStart) { throw "another run is active: $($f.DirectoryName)" }
        $old = Get-Process -Id $r.pid -ErrorAction SilentlyContinue
        if ($old -and $old.StartTime.ToUniversalTime().Ticks -eq [long]$r.start) {
            Stop-Process -Id $old.Id -Force -ErrorAction SilentlyContinue
            $null = $old.WaitForExit(10000)
            $ended += "$($r.pid) from $($f.DirectoryName)"
        }
        Remove-Item -LiteralPath $f.FullName -Force
    }
    , $ended
}

function New-DiagRun($workDir, $name, $inputs, $binaries) {
    $workDir = [IO.Path]::GetFullPath($workDir)
    $runs = Join-Path $workDir 'runs'
    New-Item -ItemType Directory -Force $runs | Out-Null
    $ended = Clear-DiagLeftovers $runs
    # Keep the output of the older fixed-location layout.
    $legacy = Join-Path $workDir $name
    if (Test-Path -LiteralPath $legacy) {
        Move-Item -LiteralPath $legacy -Destination (Join-Path $runs "$((Get-Item -LiteralPath $legacy).LastWriteTime.ToString('yyyyMMdd-HHmmss-fff'))_${name}_legacy")
    }
    $id = "$((Get-Date).ToString('yyyyMMdd-HHmmss-fff'))_${name}_$PID"
    $d = Join-Path $runs $id
    if (Test-Path -LiteralPath $d) { throw "run directory $d already exists" }
    New-Item -ItemType Directory "$d\inputs" | Out-Null
    [IdeDiag]::Init($d)
    $hashes = [ordered]@{}
    foreach ($b in $binaries) { $hashes[[IO.Path]::GetFullPath($b)] = Get-DiagHash $b }
    $vars = [ordered]@{}
    Get-ChildItem Env: | Where-Object { $_.Name -like 'RAWRXD_*' -and $_.Name -notmatch 'KEY|TOKEN|SECRET|PASS' } | Sort-Object Name | ForEach-Object { $vars[$_.Name] = $_.Value }
    $commit = try { (& git -C $PSScriptRoot rev-parse HEAD 2>$null) } catch { $null }
    [ordered]@{ run = $id; started = (Get-Date).ToString('o'); commit = $commit; arguments = $inputs; sha256 = $hashes; environment = $vars
        desktop = $env:IDE_DIAG_DESKTOP; ended_leftovers = @($ended) } | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath "$d\input.json" -Encoding UTF8
    Set-Content -LiteralPath "$d\run_status.txt" 'RESULT=INCOMPLETE' -Encoding ASCII
    Write-Host "IDE_DIAG_DIR=$d"
    $d
}

function Save-DiagInput($d, $path, $label) {
    $to = "$d\inputs\$label"
    Copy-Item -LiteralPath $path -Destination $to -Force
    [IdeDiag]::Log("FILE $path -> inputs\$label sha256=$(Get-DiagHash $path)")
}

function Start-DiagIde($d, $exe, $file, $cwd, $tag) {
    [IdeDiag]::Log("START $tag exe=$exe file=$file cwd=$cwd")
    $proc = Start-Process -FilePath $exe -ArgumentList "`"$file`"" -WorkingDirectory $cwd -PassThru `
        -RedirectStandardOutput "$d\$tag.out" -RedirectStandardError "$d\$tag.err"
    $contained = [IdeDiag]::Contain($proc.Handle)
    @{ pid = $proc.Id; start = "$($proc.StartTime.ToUniversalTime().Ticks)"; owner = $PID
       ownerStart = "$((Get-Process -Id $PID).StartTime.ToUniversalTime().Ticks)" } |
        ConvertTo-Json | Set-Content -LiteralPath "$d\ide_process.json" -Encoding ASCII
    [IdeDiag]::Bind($proc.Id, [IntPtr]::Zero)
    [IdeDiag]::Log("STARTED $tag pid=$($proc.Id) contained=$contained")
    Add-Content -LiteralPath "$d\exit_status.txt" "$tag pid=$($proc.Id) started=$((Get-Date).ToString('o'))" -Encoding ASCII
    $proc
}

function Find-DiagMain($proc, $sec = 60) {
    $end = (Get-Date).AddSeconds($sec)
    do {
        if ($proc.HasExited) { break }
        $h = [IdeDiag]::MainWindow($proc.Id)
        if ($h -ne [IntPtr]::Zero) { [IdeDiag]::Bind($proc.Id, $h); [IdeDiag]::Log("WINDOW $([IdeDiag]::State())"); return $h }
        Start-Sleep -Milliseconds 150
    } while ((Get-Date) -lt $end)
    [IdeDiag]::Log('WINDOW did not open')
    [IntPtr]::Zero
}

# Waits for the IDE to exit after the close request and records the outcome.
function Wait-DiagExit($d, $proc, $tag, $sec, $early) {
    $sw = [Diagnostics.Stopwatch]::StartNew()
    $exited = $proc.WaitForExit($sec * 1000)
    if (-not $exited) {
        $s = [IdeDiag]::State()
        [IdeDiag]::Log("EXIT TIMEOUT $tag | $s")
        [IdeDiag]::Snapshot("${tag}_EXIT_TIMEOUT", "IDE still running $sec s after the close request", $s)
        Stop-Process -Id $proc.Id -Force -ErrorAction SilentlyContinue
        $null = $proc.WaitForExit(10000)
    }
    $code = if ($proc.HasExited) { '0x{0:X8}' -f $proc.ExitCode } else { 'unknown' }
    $line = "$tag pid=$($proc.Id) exit_code=$code exited_before_request=$early killed=$(-not $exited) wait_ms=$($sw.ElapsedMilliseconds)"
    Add-Content -LiteralPath "$d\exit_status.txt" $line -Encoding ASCII
    [IdeDiag]::Log("EXIT $line")
    Remove-Item -LiteralPath "$d\ide_process.json" -Force -ErrorAction SilentlyContinue
    $exited
}

function Complete-DiagRun($d, $failed) {
    Set-Content -LiteralPath "$d\run_status.txt" "RESULT=$(if ($failed) { 'FAIL' } else { 'PASS' })", "FAILURES=$failed", "FINISHED=$((Get-Date).ToString('o'))" -Encoding ASCII
    [IdeDiag]::Log("DONE failures=$failed")
}
