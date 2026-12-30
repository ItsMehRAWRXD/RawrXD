param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$HostExe,
    [Parameter(Mandatory)][string]$Genesis,
    [Parameter(Mandatory)][string]$Assembler,
    [Parameter(Mandatory)][string]$Python
)
# GA10: the CLI and the real IDE window produce identical Genesis autonomy receipts.
. "$PSScriptRoot\ide_diag.ps1"
Add-DiagType @"
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class RIde {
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
  [DllImport("user32.dll")] static extern uint GetMenuState(IntPtr m, uint i, uint f);
  public static bool MenuHas(IntPtr h,int id){ IntPtr m=GetMenu(h); return m!=IntPtr.Zero && GetMenuState(m,(uint)id,0)!=0xFFFFFFFF; }
  public static void Type(IntPtr h,string s){ IdeDiag.Input(h,"TYPE "+IdeDiag.Quote(s)); foreach(char c in s){ PostMessageW(h,0x102,(IntPtr)c,(IntPtr)1); System.Threading.Thread.Sleep(15);} System.Threading.Thread.Sleep(300); }
}
"@

$Exe = [IO.Path]::GetFullPath($Exe)
$gates = "$PSScriptRoot\agentic\genesis_autonomy_gates.py"
foreach ($v in 'RAWRXD_FABRIC_BUDGET_MB', 'RAWRXD_CHAT_BACKEND', 'RAWRXD_MODEL_PATH', 'RAWRXD_WORKSPACE', 'RAWRXD_SMOKE_DISCARD_UNSAVED', 'RAWRXD_REPAIR_EXE', 'RAWRXD_REPAIR_SPEC') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
# Model settings in the environment must not reach the Genesis path.
$env:RAWRXD_REPAIR_ENDPOINT = 'http://127.0.0.1:9'
$env:RAWRXD_REPAIR_MODEL = 'unused:0b'
$dir = New-DiagRun $WorkDir 'autonomy' ([ordered]@{ Exe = $Exe; WorkDir = $WorkDir }) @($Exe, $HostExe, $Genesis, $PSCommandPath, "$PSScriptRoot\ide_diag.ps1")
$logs = "$dir\logs"; $profileDir = "$dir\profile"
New-Item -ItemType Directory -Force $logs, $profileDir | Out-Null
$env:RAWRXD_LOG_DIR = $logs
$env:RAWRXD_USER_DATA_DIR = $profileDir
$env:RAWRXD_IDE_LOG = "$logs\ide.log"

$goal = 'implement smaller in src/smaller.asm'
$cliSpec = (& $Python $gates --fixture $Genesis $Assembler "$dir\cli" $goal | Select-Object -Last 1)
$spec = (& $Python $gates --fixture $Genesis $Assembler "$dir\ide" $goal | Select-Object -Last 1)
if (-not (Test-Path -LiteralPath $spec)) { throw 'fixture was not created' }
$ws = Split-Path $spec
$target = "$ws\src\smaller.asm"
$cliTarget = "$(Split-Path $cliSpec)\src\smaller.asm"
Save-DiagInput $dir $spec 'spec.json'

function Set-Goal($text) {
    foreach ($f in $cliSpec, $spec) {
        $o = [IO.File]::ReadAllText($f) | ConvertFrom-Json
        $o.goal = $text
        [IO.File]::WriteAllText($f, ($o | ConvertTo-Json -Depth 8))
    }
}
function Invoke-Cli($mode, $tag) {
    $o = "$dir\cli\$tag"
    & $HostExe $mode $cliSpec $o | Out-File "$dir\cli\$tag.log"
    "$o\receipt.json"
}
function IdeReceipt {
    $f = Get-ChildItem "$profileDir\repair" -Recurse -Filter 'receipt.json' -ErrorAction SilentlyContinue | Sort-Object { $_.Directory.Name } | Select-Object -Last 1
    if ($f) { $f.FullName } else { "$dir\missing.json" }
}
function Same($name, $cli) {
    $r = & $Python $gates --compare $cli (IdeReceipt) 2>&1
    Check $name ($LASTEXITCODE -eq 0) "$r"
}

$script:failed = 0; $script:count = 0
function Check($name, $ok, $detail = '') {
    $script:count++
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
function Ed { [RIde]::Kid($main, 1001) }
function EdText { [RIde]::Text((Ed)) -replace "`r`n", "`r" }
function Title($name) { Wait-For { [RIde]::Text($main) -like "*$name*" } }
function Key($h, $k, $ctrl = $false, $shift = $false) { if ($k -is [string]) { $k = [int][char]$k }; [RIde]::Key($h, $k, $ctrl, $shift) }
function Cmd($id) { [RIde]::Post($main, 0x111, $id) }
function Find-Top($title, $cls) {
    foreach ($h in [RIde]::Tops($p.Id)) {
        if ($h -ne $main -and (($title -and [RIde]::Text($h) -eq $title) -or ($cls -and [RIde]::Cls($h) -eq $cls))) { return $h }
    }
    [IntPtr]::Zero
}
function Top($title, $cls) {
    $null = Wait-For { (Find-Top $title $cls) -ne [IntPtr]::Zero }
    $h = Find-Top $title $cls
    if ($h -eq [IntPtr]::Zero) { throw "window '$title$cls' did not open. Output: $(Tail)" }
    Start-Sleep -Milliseconds 400
    $h
}
function Answer($v) { $d = Top '' 'RawrXD.InputDialog'; $e = [RIde]::Kid($d, 1001); [RIde]::Set($e, $v); [RIde]::Post($e, 0x100, 0x0D); $null = Wait-For { -not [RIde]::IsWindow($d) } }
function Out { [RIde]::Text([RIde]::Kid($main, 1303)) }
function Tail { $o = Out; $o.Substring([Math]::Max(0, $o.Length - 900)) }
# Only output written after Mark counts.
$script:mark = 0
function Mark { $script:mark = (Out).Length }
function Fresh { $o = Out; if ($o.Length -ge $script:mark) { $o.Substring($script:mark) } else { $o } }
function Expect($name, $text, $sec = 20) { $ok = Wait-For { (Fresh).Contains($text) } $sec; Check $name $ok $(if ($ok) { '' } else { Tail }) }
function Send($id) { Mark; Cmd $id }
$PLAN = 9251; $RUN = 9252; $CANCEL = 9253
$finals = 'plan ready', 'more information is needed', 'planning failed', 'planning cancelled', 'repair succeeded', 'no repair needed',
          'repair cancelled', 'repair failed', 'repair was rejected', 'model unavailable', 'repair error', 'stopped unexpectedly', 'Genesis abstained'
function Finish($name, $text, $sec = 120) {
    $null = Wait-For { $o = Fresh; @($finals | Where-Object { $o.Contains($_) }).Count -gt 0 } $sec
    $ok = (Fresh).Contains($text)
    Check $name $ok $(if ($ok) { '' } else { Tail })
    Start-Sleep -Milliseconds 300
}
function Confirm-Run {
    Send $RUN
    $q = Top '' 'RawrXD.QuickOpen'
    $first = [RIde]::Item([RIde]::Kid($q, 9904), 0)
    if ($first -notlike 'Run repair*') { throw "unexpected confirmation '$first'" }
    Key ([RIde]::Kid($q, 9903)) 0x0D
}
function Report($kind) {
    $f = Get-ChildItem "$profileDir\repair" -Recurse -Filter "$kind.json" -ErrorAction SilentlyContinue | Sort-Object { $_.Directory.Name } | Select-Object -Last 1
    if ($f) { [IO.File]::ReadAllText($f.FullName) | ConvertFrom-Json } else { $null }
}

$script:p = $null; $script:main = [IntPtr]::Zero
try {
    $script:p = Start-DiagIde $dir $Exe $target $ws 'IDE'
    $script:main = Find-DiagMain $p
    if ($main -eq [IntPtr]::Zero) { throw 'IDE window did not open' }
    Check 'IDE_OPEN' (Title 'smaller.asm')
    Start-Sleep -Seconds 3

    $c = Invoke-Cli plan 'plan'
    Send $PLAN
    Finish 'PLAN' 'plan ready'
    Check 'PLAN_SHOWN' ((Fresh).Contains('write_file') -and (Fresh).Contains('Skill: smaller'))
    Same 'PLAN_RECEIPT_IDENTICAL' $c

    $c = Invoke-Cli repair 'run'
    Confirm-Run
    Finish 'RUN' 'repair succeeded'
    $o = Fresh
    $shown = $o.Contains('(revise)') -and $o.Contains('Knowledge revised') -and $o.Contains('Receipt:')
    Check 'RUN_SHOWN' $shown $(if ($shown) { '' } else { Tail })
    Same 'RUN_RECEIPT_IDENTICAL' $c
    Check 'STORED_RECEIPT_IDENTICAL' ((Get-FileHash "$dir\ide\state\receipts\session-1.json").Hash -eq (Get-FileHash "$dir\cli\state\receipts\session-1.json").Hash)
    Check 'SAME_CODE' ((Get-FileHash $target).Hash -eq (Get-FileHash $cliTarget).Hash)
    Check 'EDITOR_REFRESHED' (Wait-For { (EdText).Contains('genesis_generated') })

    Set-Goal 'bake a chocolate cake'
    $c = Invoke-Cli repair 'abstain'
    Confirm-Run
    Finish 'ABSTAIN' 'Genesis abstained'
    Same 'ABSTAIN_RECEIPT_IDENTICAL' $c

    Set-Goal 'implement smaller in ../outside.asm'
    $c = Invoke-Cli repair 'forbidden'
    Confirm-Run
    Finish 'FORBIDDEN' 'repair was rejected'
    Same 'FORBIDDEN_RECEIPT_IDENTICAL' $c
} catch {
    [IdeDiag]::Log("EXCEPTION $($_.ScriptStackTrace)")
    Check 'UNEXPECTED' $false $_.Exception.Message
} finally {
    try { [IO.File]::WriteAllText("$dir\output.txt", (Out)) } catch {}
    if ($p) {
        $early = $p.HasExited
        if ($main -ne [IntPtr]::Zero) { Cmd 2005 }
        $exited = Wait-DiagExit $dir $p 'IDE' 30 $early
        Check 'IDE_EXIT' ($exited -and $p.ExitCode -eq 0)
    }
}
"GA10 $(if ($script:failed) { 'FAIL' } else { 'PASS' }) CLI and IDE produce identical receipts (checks=$script:count failures=$script:failed)"
Complete-DiagRun $dir $script:failed
if ($script:failed) { exit 1 } else { exit 0 }
