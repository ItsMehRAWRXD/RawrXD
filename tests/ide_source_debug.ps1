param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$Debuggee,
    [Parameter(Mandatory)][string]$Source
)
# Drives the source-level debugger in the real IDE window (FG094-FG100).
. "$PSScriptRoot\ide_diag.ps1"
Add-DiagType @"
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class GIde {
  delegate bool EP(IntPtr h, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumWindows(EP f, IntPtr l);
  [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr p, EP f, IntPtr l);
  [DllImport("user32.dll")] static extern uint GetWindowThreadProcessId(IntPtr h, out uint pid);
  [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
  [DllImport("user32.dll")] static extern bool AttachThreadInput(uint a, uint b, bool f);
  [DllImport("user32.dll")] static extern bool GetKeyboardState(byte[] s);
  [DllImport("user32.dll")] static extern bool SetKeyboardState(byte[] s);
  [DllImport("user32.dll")] static extern IntPtr SetFocus(IntPtr h);
  [DllImport("user32.dll")] static extern IntPtr GetFocus();
  [DllImport("user32.dll")] static extern int GetDlgCtrlID(IntPtr h);
  [DllImport("user32.dll")] public static extern IntPtr GetParent(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindow(IntPtr h);
  [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
  [DllImport("user32.dll")] static extern bool PostMessageW(IntPtr h, uint m, IntPtr w, IntPtr l);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, StringBuilder l, uint f, uint t, out IntPtr r);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, string l, uint f, uint t, out IntPtr r);
  [DllImport("user32.dll")] static extern IntPtr SendMessageTimeoutW(IntPtr h, uint m, IntPtr w, IntPtr l, uint f, uint t, out IntPtr r);
  public static string Cls(IntPtr h){ var s=new StringBuilder(128); GetClassName(h,s,128); return s.ToString(); }
  public static long Msg(IntPtr h,uint m,long w,long l){ IntPtr r; SendMessageTimeoutW(h,m,(IntPtr)w,(IntPtr)l,2,5000,out r); return (long)r; }
  public static void Str(IntPtr h,uint m,long w,string s){ IdeDiag.Input(h,"TEXT msg=0x"+m.ToString("X")+" w="+w+" "+IdeDiag.Quote(s)); IntPtr r; IdeDiag.Sent(h,SendMessageTimeoutW(h,m,(IntPtr)w,s,2,5000,out r)!=IntPtr.Zero); }
  public static void Post(IntPtr h,uint m,int w){ IdeDiag.Input(h,"POST msg=0x"+m.ToString("X")+" w="+w); IdeDiag.Sent(h,PostMessageW(h,m,(IntPtr)w,IntPtr.Zero)); }
  public static string Text(IntPtr h){ int n=(int)Msg(h,0xE,0,0); var s=new StringBuilder(n+2); IntPtr r; SendMessageTimeoutW(h,0xD,(IntPtr)(n+1),s,2,5000,out r); return s.ToString(); }
  public static string Item(IntPtr h,int i){ var s=new StringBuilder(1024); IntPtr r; SendMessageTimeoutW(h,0x189,(IntPtr)i,s,2,5000,out r); return s.ToString(); }
  public static void Set(IntPtr h,string t){ Str(h,0xC,0,t); }
  public static List<IntPtr> Tops(uint pid){ var o=new List<IntPtr>(); EnumWindows((h,l)=>{uint p; GetWindowThreadProcessId(h,out p); if(p==pid&&IsWindowVisible(h)) o.Add(h); return true;},IntPtr.Zero); return o; }
  public static List<IntPtr> Kids(IntPtr p){ var o=new List<IntPtr>(); EnumChildWindows(p,(h,l)=>{o.Add(h);return true;},IntPtr.Zero); return o; }
  public static IntPtr Kid(IntPtr p,int id){ foreach(var h in Kids(p)) if(GetDlgCtrlID(h)==id) return h; return IntPtr.Zero; }
  public static IntPtr KidCls(IntPtr p,string c){ foreach(var h in Kids(p)) if(Cls(h)==c && IsWindowVisible(h)) return h; return IntPtr.Zero; }
  public static int SelStart(IntPtr h){ return (int)(Msg(h,0xB0,0,0)&0xFFFF); }
  public static int SelEnd(IntPtr h){ return (int)((Msg(h,0xB0,0,0)>>16)&0xFFFF); }
  public static void Sel(IntPtr h,int a,int b){ IdeDiag.Input(h,"SELECT "+a+"-"+b); Msg(h,0xB1,a,b); }
  public static void Key(IntPtr h,int vk,bool ctrl,bool shift){
    IdeDiag.Input(h,"KEY "+(ctrl?"Ctrl+":"")+(shift?"Shift+":"")+"0x"+vk.ToString("X2"));
    uint t=Attach(h); var old=new byte[256]; GetKeyboardState(old); var s=new byte[256];
    if(ctrl){s[0x11]=0x80;s[0xA2]=0x80;} if(shift){s[0x10]=0x80;s[0xA0]=0x80;}
    SetKeyboardState(s); IdeDiag.Sent(h,PostMessageW(h,0x100,(IntPtr)vk,(IntPtr)1)); System.Threading.Thread.Sleep(300);
    PostMessageW(h,0x101,(IntPtr)vk,(IntPtr)unchecked((int)0xC0000001)); System.Threading.Thread.Sleep(100);
    SetKeyboardState(old); Detach(t); }
  static uint Attach(IntPtr h){ uint p; uint t=GetWindowThreadProcessId(h,out p); AttachThreadInput(GetCurrentThreadId(),t,true); return t; }
  static void Detach(uint t){ AttachThreadInput(GetCurrentThreadId(),t,false); }
  public static IntPtr Focus(IntPtr h){ uint t=Attach(h); IntPtr f=GetFocus(); Detach(t); return f; }
  public static void FocusOn(IntPtr h){ IdeDiag.Input(h,"FOCUS"); uint t=Attach(h); SetFocus(h); Detach(t); }
  [DllImport("user32.dll")] static extern IntPtr GetMenu(IntPtr h);
  [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetMenuStringW(IntPtr m, uint i, StringBuilder s, int n, uint f);
  public static bool HasMenu(IntPtr h,string t){ IntPtr m=GetMenu(h); for(int i=0;i<GetMenuItemCount(m);i++){ var s=new StringBuilder(128); GetMenuStringW(m,(uint)i,s,128,0x400); if(s.ToString()==t) return true; } return false; }
  public static void Type(IntPtr h,string s){ IdeDiag.Input(h,"TYPE "+IdeDiag.Quote(s)); foreach(char c in s){ PostMessageW(h,0x102,(IntPtr)c,(IntPtr)1); System.Threading.Thread.Sleep(15);} System.Threading.Thread.Sleep(300); }
}
"@

$Source = [IO.Path]::GetFullPath($Source)
$Debuggee = [IO.Path]::GetFullPath($Debuggee)
$Exe = [IO.Path]::GetFullPath($Exe)
foreach ($v in 'RAWRXD_FABRIC_BUDGET_MB', 'RAWRXD_CHAT_BACKEND', 'RAWRXD_MODEL_PATH', 'RAWRXD_WORKSPACE', 'RAWRXD_SMOKE_DISCARD_UNSAVED', 'RAWRXD_DEBUGGEE', 'RAWRXD_DEBUG_TARGET', 'RAWRXD_DEBUG_ARGS', 'RAWRXD_DEBUG_SOURCE_MAP') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
$pdb = [IO.Path]::ChangeExtension($Debuggee, '.pdb')
$dir = New-DiagRun $WorkDir 'source_debug' ([ordered]@{ Exe = $Exe; WorkDir = $WorkDir; Debuggee = $Debuggee; Source = $Source }) @($Exe, $Debuggee, $pdb, $Source, $PSCommandPath, "$PSScriptRoot\ide_diag.ps1")
$logs = "$dir\logs"; $profileDir = "$dir\profile"; $ws = "$dir\workspace"; $bin = "$dir\bin"
New-Item -ItemType Directory -Force $logs, $profileDir, $ws, $bin | Out-Null
$env:RAWRXD_LOG_DIR = $logs
$env:RAWRXD_USER_DATA_DIR = $profileDir
$env:RAWRXD_IDE_LOG = "$logs\ide.log"
$leaf = Split-Path $Source -Leaf
$exeName = Split-Path $Debuggee -Leaf
# The run works on private copies of the source and the program.
Save-DiagInput $dir $Source $leaf
$env:RAWRXD_DEBUG_SOURCE_MAP = "$(Split-Path $Source)|$ws"
$env:RAWRXD_WORKSPACE = $ws
Copy-Item -LiteralPath $Source "$ws\$leaf"
$Source = "$ws\$leaf"
Copy-Item -LiteralPath $Debuggee "$bin\$exeName"
if (Test-Path -LiteralPath $pdb) { Copy-Item -LiteralPath $pdb $bin }
$Debuggee = "$bin\$exeName"
[IdeDiag]::Log("ENV RAWRXD_WORKSPACE=$ws RAWRXD_DEBUG_SOURCE_MAP=$env:RAWRXD_DEBUG_SOURCE_MAP RAWRXD_USER_DATA_DIR=$profileDir")
$mark = @{}
$n = 0
foreach ($l in [IO.File]::ReadAllLines($Source)) { $n++; if ($l -match '// @(\w+)') { $mark[$Matches[1]] = $n } }
function At($m) { "${leaf}:$($mark[$m])" }

$script:failed = 0
function Check($name, $ok, $detail = '') {
    if (-not $ok) { $script:failed++ }
    [IdeDiag]::Check($name, [bool]$ok, "$detail")
    "$name=$(if ($ok) { 'PASS' } else { 'FAIL' }) $detail" | Tee-Object -Append "$dir\result.txt"
}
function Wait-For([scriptblock]$cond, $sec = 8) {
    $end = (Get-Date).AddSeconds($sec)
    do { if (& $cond) { return $true }; Start-Sleep -Milliseconds 150 } while ((Get-Date) -lt $end)
    $met = [bool](& $cond)
    if (-not $met) { [IdeDiag]::Log("WAIT TIMEOUT ${sec}s: $($cond.ToString().Trim()) | $([IdeDiag]::State())") }
    return $met
}
function Ed { [GIde]::Kid($main, 1001) }
function EdText { [GIde]::Text((Ed)) -replace "`r`n", "`r" }
function Selected { $e = Ed; $t = EdText; $a = [GIde]::SelStart($e); $b = [Math]::Min([GIde]::SelEnd($e), $t.Length); if ($b -le $a) { '' } else { $t.Substring($a, $b - $a) } }
function Shown($m) { Wait-For { (Selected).TrimEnd() -like "*// @$m" } }
function CaretAt($word) { $at = (EdText).IndexOf($word); if ($at -lt 0) { throw "'$word' is not in the editor" }; [GIde]::Sel((Ed), $at + 1, $at + 1) }
function Key($k, $shift = $false) { [GIde]::Key((Ed), $k, $false, $shift) }
function Cmd($id) { [GIde]::Post($main, 0x111, $id) }
function Find-Top($cls) { foreach ($h in [GIde]::Tops($p.Id)) { if ($h -ne $main -and [GIde]::Cls($h) -eq $cls) { return $h } }; [IntPtr]::Zero }
function Top($cls) {
    $null = Wait-For { (Find-Top $cls) -ne [IntPtr]::Zero }
    $h = Find-Top $cls
    if ($h -eq [IntPtr]::Zero) { throw "window '$cls' did not open" }
    Start-Sleep -Milliseconds 400
    $h
}
function Answer($v) { $d = Top 'RawrXD.InputDialog'; $e = [GIde]::Kid($d, 1001); [GIde]::Set($e, $v); [GIde]::Post($e, 0x100, 0x0D); $null = Wait-For { -not [GIde]::IsWindow($d) } }
function Ask($id, $v) { Cmd $id; Answer $v }
function Out { [GIde]::Text([GIde]::Kid($main, 1303)) }
# Only output written after Mark counts.
$script:seen = 0
function Mark { $script:seen = (Out).Length }
function New { $o = Out; if ($o.Length -ge $script:seen) { $o.Substring($script:seen) } else { $o } }
function Expect($name, $text) {
    $ok = Wait-For { (New).Contains($text) } 20
    Check $name $ok $(if ($ok) { '' } else { $o = New; $o.Substring([Math]::Max(0, $o.Length - 800)) })
}
function Run($id) { Mark; Cmd $id }
function Press($k, $shift = $false) { Mark; Key $k $shift }
function Items($q) { $l = [GIde]::Kid($q, 9904); $c = [GIde]::Msg($l, 0x18B, 0, 0); @(0..($c - 1) | Where-Object { $_ -lt $c } | ForEach-Object { [GIde]::Item($l, $_) }) }
function Child { Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='$exeName'" | Select-Object -First 1 }
function Gone($id) { Wait-For { -not (Get-Process -Id $id -ErrorAction SilentlyContinue) } 10 }
function Target($a) { Ask $TARGET "`"$Debuggee`" $a"; Expect "TARGET_$(if ($a) { $a.ToUpper() } else { 'DEFAULT' })" "target set to $Debuggee" }
function Toggle($m) { CaretAt "// @$m"; Press $F9; Expect "BP_SET_$($m.ToUpper())" "breakpoint set at $(At $m)" }

$START = 9400; $STOP = 9401; $PAUSE = 9402; $TARGET = 9403; $OVER = 9404; $INTO = 9405; $OUT = 9406
$TOGGLE = 9407; $LIST = 9408; $CLEAR = 9409; $STACK = 9410; $LOCALS = 9411; $WATCH = 9412; $UNWATCH = 9413; $REGS = 9414; $MEMORY = 9415
$F5 = 0x74; $F9 = 0x78; $F10 = 0x79; $F11 = 0x7A

$p = Start-DiagIde $dir $Exe $Source $ws 'ide'
$main = [IntPtr]::Zero
$last = $null
try {
    $main = Find-DiagMain $p
    if ($main -eq [IntPtr]::Zero) { throw 'IDE window did not open' }
    Check 'OPEN' (Wait-For { [GIde]::Text($main) -like "*$leaf*" })
    Start-Sleep -Seconds 3
    Check 'MENU' ([GIde]::HasMenu($main, '&Debug'))

    Run $OVER; Expect 'NO_SESSION' 'no debug session is running'
    Ask $TARGET "$dir\missing.exe"; Expect 'MISSING_TARGET' 'missing.exe was not found'

    # FG094: breakpoint on line 42.
    Check 'FG094_LINE_42' ($mark['crash'] -eq 42)
    Toggle 'crash'
    Press $F5; Answer "`"$Debuggee`" crash"
    Expect 'FG094_HIT' "breakpoint hit at ${leaf}:42 in crash"
    Check 'FG094_SHOWN' (Shown 'crash') (Selected)
    Run $LIST; Expect 'FG094_LISTED' "${leaf}:42  hits: 1"
    $q = Top 'RawrXD.QuickOpen'
    [GIde]::Key([GIde]::Kid($q, 9903), 0x1B, $false, $false)
    $null = Wait-For { -not [GIde]::IsWindow($q) }

    # FG099: exception.
    Press $F5; Expect 'FG099_BREAK' "exception 0xC0000005 (Access violation, writing address 0x10) at ${leaf}:42 in crash"
    Check 'FG099_SHOWN' (Shown 'crash')
    Press $F5; Expect 'FG099_UNHANDLED' 'unhandled exception 0xC0000005'
    Press $F5; Expect 'FG099_EXIT' 'program exited with code 0xC0000005'
    Run $CLEAR; Expect 'BP_CLEARED' 'all breakpoints cleared'

    # FG098 and FG095.
    Target ''
    Toggle 'main_call'
    Press $F5; Expect 'HIT_MAIN' "breakpoint hit at $(At 'main_call') in main"
    Expect 'FG098_LOCALS' 'x = 50'
    CaretAt 'x);'
    Cmd $WATCH; $d = Top 'RawrXD.InputDialog'
    Check 'FG098_PREFILLED' ([GIde]::Text([GIde]::Kid($d, 1001)) -ceq 'x')
    Mark; Answer 'x'; Expect 'FG098_WATCH' 'watch x = 50'
    Mark; Ask $WATCH 'g_total'; Expect 'FG098_GLOBAL' 'watch g_total = 5'
    Mark; Ask $WATCH 'pt.y * 2'; Expect 'FG098_EXPRESSION' 'watch pt.y * 2 = 18'
    Mark; Ask $WATCH 'absent_name'; Expect 'FG098_UNKNOWN' 'watch absent_name = <cannot evaluate>'
    Run $LOCALS; Expect 'FG098_VARIABLES' 'items = [10, 20, 30]'
    Run $REGS; Expect 'FG095_REGISTERS' 'eflags = 0x'
    $o = New
    Check 'FG095_ALL_REGISTERS' (([regex]::Matches($o, '\b(r[a-z0-9]+|eflags)\s+= 0x[0-9A-F]{16}')).Count -eq 18)
    Check 'FG095_RIP_SET' ($o -match 'rip\s+= 0x(?!0{16})[0-9A-F]{16}')
    Mark; Ask $MEMORY 'g_bytes'; Expect 'FG095_MEMORY' 'DE AD BE EF 01 02 03 04'
    Mark; Ask $MEMORY '0x10'; Expect 'FG095_UNMAPPED' 'memory at 0x10 is not readable'

    # FG096: stepping.
    Press $F11; Expect 'FG096_INTO' "stepped at $(At 'middle_first') in middle"
    Check 'FG096_INTO_SHOWN' (Shown 'middle_first')
    Press $F10; Expect 'FG096_OVER' "stepped at $(At 'middle_call') in middle"
    Check 'FG096_OVER_SHOWN' (Shown 'middle_call')
    Press $F10; Expect 'FG096_OVER_CALL' "stepped at $(At 'middle_after') in middle"
    Expect 'FG098_WATCH_UPDATES' 'g_total = 107'
    Press $F11 $true; Expect 'FG096_OUT' "stepped at $(At 'main_call') in main"
    Run $OVER; Expect 'FG096_OVER_MENU' "stepped at $(At 'main_after') in main"
    Run $UNWATCH; Expect 'WATCHES_CLEARED' 'all watches cleared'

    # FG097: call stack.
    Toggle 'recurse_body'
    Press $F5; Expect 'HIT_RECURSE' "breakpoint hit at $(At 'recurse_body') in recurse"
    Run $STACK; Expect 'FG097_STACK' "#1 main at $(At 'main_after')"
    Check 'FG097_TOP' ((New).Contains("#0 recurse at $(At 'recurse_body')"))
    $q = Top 'RawrXD.QuickOpen'
    $items = Items $q
    Check 'FG097_PICKER' ($items.Count -ge 2 -and $items[0] -like '#0 recurse*') ($items -join ' | ')
    [GIde]::Key([GIde]::Kid($q, 9903), 0x28, $false, $false)
    [GIde]::Key([GIde]::Kid($q, 9903), 0x0D, $false, $false)
    Check 'FG097_NAVIGATES' (Shown 'main_after') (Selected)
    Run $CLEAR; Expect 'BP_CLEARED_LIVE' 'all breakpoints cleared'
    Press $F5; Expect 'EXIT_CODE' 'program exited with code 42'
    Expect 'PROGRAM_OUTPUT' 'SOURCE_DEBUGGEE_DONE'

    # FG100: termination.
    Run $START; Expect 'ENTRY' "stopped on entry at $(At 'main_first') in main"
    $c = Child
    Check 'FG100_RUNNING' ([bool]$c)
    Press $F5 $true; Expect 'FG100_STOPPED' "stopped $exeName (pid $($c.ProcessId))"
    Check 'FG100_GONE' (Gone $c.ProcessId)
    Run $REGS; Expect 'FG100_CLOSED' 'no debug session is running'

    Target 'spin'
    Toggle 'main_after'  # never reached, so the program runs freely
    Run $START; Expect 'SPIN_STARTED' "started $exeName"
    Start-Sleep -Milliseconds 500
    Run $PAUSE; Expect 'PAUSED' "paused at $(At 'spin') in main"
    Run $START; Start-Sleep -Milliseconds 400
    $c = Child
    Run $STOP; Expect 'FG100_STOPPED_RUNNING' "stopped $exeName"
    Check 'FG100_GONE_RUNNING' ($c -and (Gone $c.ProcessId))

    # The Run and Debug sidebar drives the same session.
    Cmd 1104
    $null = Wait-For { [GIde]::IsWindowVisible([GIde]::Kid($main, 10963)) }
    Mark; [GIde]::Post([GIde]::Kid($main, 10963), 0xF5, 0)
    Expect 'SIDEBAR_START' "started $exeName"
    $last = Child
    Check 'CHILD_RUNNING' ([bool]$last)
} catch {
    [IdeDiag]::Log("EXCEPTION $($_.ScriptStackTrace)")
    Check 'UNEXPECTED' $false $_.Exception.Message
} finally {
    $early = $p.HasExited
    if ($main -ne [IntPtr]::Zero) {
        try { [IO.File]::WriteAllText("$dir\output.txt", (Out)) } catch {}
        Cmd 2005
    }
    $exited = Wait-DiagExit $dir $p 'ide' 20 $early
    Check 'IDE_EXIT' ($exited -and $p.ExitCode -eq 0)
}
if ($last) {
    $gone = Gone $last.ProcessId
    Check 'FG100_IDE_EXIT_ENDS_CHILD' $gone
    if (-not $gone) { Stop-Process -Id $last.ProcessId -Force -ErrorAction SilentlyContinue }
}
"IDE_SOURCE_DEBUG failures=$script:failed"
Complete-DiagRun $dir $script:failed
if ($script:failed) { exit 1 } else { exit 0 }
