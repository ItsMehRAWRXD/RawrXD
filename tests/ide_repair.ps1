param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$Endpoint,
    [Parameter(Mandatory)][string]$Model
)
# Drives planning and bounded repair in the real IDE window with a real model.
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

$Endpoint = $Endpoint.TrimEnd('/')
try {
    $names = @((Invoke-RestMethod -Uri "$Endpoint/api/tags" -TimeoutSec 10).models | ForEach-Object name)
} catch { "IDE_REPAIR SKIPPED: Ollama unavailable at $Endpoint"; exit 77 }
if ($names -notcontains $Model -and $names -notcontains "${Model}:latest") { "IDE_REPAIR SKIPPED: model $Model is not installed at $Endpoint"; exit 77 }
if (-not $env:RAWRXD_OLLAMA_KEEP_ALIVE) { $env:RAWRXD_OLLAMA_KEEP_ALIVE = '2m' }

$Exe = [IO.Path]::GetFullPath($Exe)
foreach ($v in 'RAWRXD_FABRIC_BUDGET_MB', 'RAWRXD_CHAT_BACKEND', 'RAWRXD_MODEL_PATH', 'RAWRXD_WORKSPACE', 'RAWRXD_SMOKE_DISCARD_UNSAVED', 'RAWRXD_REPAIR_EXE', 'RAWRXD_REPAIR_SPEC') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
$env:RAWRXD_REPAIR_ENDPOINT = $Endpoint
$env:RAWRXD_REPAIR_MODEL = $Model
$dir = New-DiagRun $WorkDir 'repair' ([ordered]@{ Exe = $Exe; WorkDir = $WorkDir; Endpoint = $Endpoint; Model = $Model }) @($Exe, "$(Split-Path $Exe)\rawrxd_repair.exe", $PSCommandPath, "$PSScriptRoot\ide_diag.ps1")
$ws = "$dir\work space"; $logs = "$dir\logs"; $profileDir = "$dir\profile"; $harness = "$dir\harness"
New-Item -ItemType Directory -Force $ws, $logs, $profileDir, $harness | Out-Null
$env:RAWRXD_LOG_DIR = $logs
$env:RAWRXD_USER_DATA_DIR = $profileDir
$env:RAWRXD_IDE_LOG = "$logs\ide.log"
[IdeDiag]::Log("ENV RAWRXD_USER_DATA_DIR=$profileDir")

$target = "$ws\server.ini"; $notes = "$ws\notes.txt"; $spec = "$ws\rawrxd-repair.json"
$buggy = "# Server settings`r`nhost=localhost`r`nport=80`r`n"
[IO.File]::WriteAllText($target, $buggy)
[IO.File]::WriteAllText($notes, "Project notes.`r`n")

# The judge lives outside the workspace and only parses the candidate.
$judge = "$harness\judge.ps1"
[IO.File]::WriteAllText($judge, @'
param($Mode, $File, $Harness)
[IO.File]::AppendAllText("$Harness\runs.log", "$Mode`n")
$v = @{}
foreach ($line in [IO.File]::ReadAllLines($File)) {
    $line = $line.Trim()
    if (-not $line -or $line.StartsWith('#')) { continue }
    $i = $line.IndexOf('=')
    if ($i -lt 0) { "FAIL: malformed line '$line', expected key=value"; exit 2 }
    $v[$line.Substring(0, $i).Trim()] = $line.Substring($i + 1).Trim()
}
$port = "$($v['port'])"
switch ($Mode) {
    'port' {
        if ($port -ne '8080') { "FAIL: port must be 8080, got '$port'"; exit 1 }
        if ($v['host'] -ne 'localhost') { "FAIL: host must stay localhost"; exit 1 }
        'PASS'; exit 0
    }
    'never' {
        $n = 0; [void][int]::TryParse($port, [ref]$n)
        "FAIL: port must be $($n + 1000), got '$port'"; exit 1
    }
    'hold' {
        if ($port -eq '80') { "FAIL: port must be 8080, got '$port'"; exit 1 }
        [IO.File]::WriteAllText("$Harness\held.tmp", "$PID")
        [IO.File]::Move("$Harness\held.tmp", "$Harness\held")
        Start-Sleep -Seconds 120
        exit 0
    }
}
exit 90
'@)
$ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"
function JudgeArgs($mode) { @($ps, '-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', $judge, $mode, $target, $harness) }
Save-DiagInput $dir $target 'server.ini'
Save-DiagInput $dir $notes 'notes.txt'
Save-DiagInput $dir $judge 'judge.ps1'
$script:specs = 0
function Set-Spec($mode, $attempts = 3, $file = $spec) {
    $o = [ordered]@{
        workspace = '.'
        objective = 'Fix the wrong port setting in server.ini so that port is 8080, then run the config check.'
        goal = 'Fix the configuration file server.ini so the tests pass. Keep the key=value format.'
        writable_files = @('server.ini')
        readable_files = @('notes.txt')
        checks = @(@{ name = 'config'; steps = @(@{ argv = @(JudgeArgs $mode); timeout_ms = 150000 }) })
        max_attempts = $attempts
        max_turns_per_attempt = 4
        total_timeout_ms = 240000
        # The environment overrides must win over these.
        endpoint = 'http://127.0.0.1:9'
        model = 'overridden-by-env:0b'
    }
    [IO.File]::WriteAllText($file, ($o | ConvertTo-Json -Depth 8))
    Save-DiagInput $dir $file "spec$(++$script:specs)_$mode.json"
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
          'repair cancelled', 'repair failed', 'repair was rejected', 'model unavailable', 'repair error', 'stopped unexpectedly'
function Finish($name, $text, $sec = 270) {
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
function Disk { [IO.File]::ReadAllText($target) }
function Hosts { @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='rawrxd_repair.exe'") }
function NoPrompt { (Find-Top 'External File Change') -eq [IntPtr]::Zero }

function Start-Ide($file, $tag) {
    $script:main = [IntPtr]::Zero
    $script:p = Start-DiagIde $dir $Exe $file $ws $tag
    $script:main = Find-DiagMain $p
    if ($main -eq [IntPtr]::Zero) { throw 'IDE window did not open' }
    Check "${tag}_OPEN" (Title (Split-Path $file -Leaf))
    Start-Sleep -Seconds 3
}
function Stop-Ide($tag, $sec = 20) {
    if (-not $p) { return }
    $early = $p.HasExited
    if ($main -ne [IntPtr]::Zero) { Cmd 2005 }
    $exited = Wait-DiagExit $dir $p $tag $sec $early
    Check "${tag}_EXIT" ($exited -and $p.ExitCode -eq 0)
    $script:p = $null
}
function OpenFile($name) {
    Cmd 2038; $q = Top '' 'RawrXD.QuickOpen'
    [RIde]::Set([RIde]::Kid($q, 9903), $name)
    $null = Wait-For { [RIde]::Item([RIde]::Kid($q, 9904), 0) -ceq $name }
    Key ([RIde]::Kid($q, 9903)) 0x0D
    if (-not (Title $name)) { throw "$name did not open" }
    Start-Sleep -Milliseconds 400
}
function Reset-Target {
    [IdeDiag]::Log("FILE reset $target to $([IdeDiag]::Quote($buggy))")
    [IO.File]::WriteAllText($target, $buggy)
    if ((Find-Top 'External File Change') -ne [IntPtr]::Zero -or (Wait-For { -not (NoPrompt) } 4)) {
        [RIde]::Post((Find-Top 'External File Change'), 0x111, 6)
        $null = Wait-For { (EdText) -match 'port=80\r' }
    }
}
function Wait-Held {
    $ok = Wait-For { (Test-Path "$harness\held") -or @($finals | Where-Object { (Fresh).Contains($_) }).Count -gt 0 } 240
    if (-not $ok -or -not (Test-Path "$harness\held")) { throw "the model made no edit to cancel. Output: $(Tail)" }
    $id = [int][IO.File]::ReadAllText("$harness\held")
    Remove-Item "$harness\held"
    $id
}

try {
    Start-Ide $target 'FIRST'
    Check 'MENU' ([RIde]::MenuHas($main, $PLAN) -and [RIde]::MenuHas($main, $RUN) -and [RIde]::MenuHas($main, $CANCEL))
    Send $CANCEL; Expect 'CANCEL_IDLE' 'nothing is running'

    # Without a spec the IDE explains the flow and offers a template.
    Send $RUN; Expect 'NO_SPEC_HELP' 'no repair spec found'
    $q = Top '' 'RawrXD.QuickOpen'
    Key ([RIde]::Kid($q, 9903)) 0x0D
    Check 'TEMPLATE_OPENED' ((Title 'rawrxd-repair.json') -and (Test-Path $spec))
    $t = $null; try { $t = [IO.File]::ReadAllText($spec) | ConvertFrom-Json } catch {}
    Check 'TEMPLATE_VALID' ($t -and $t.writable_files[0] -eq 'server.ini' -and $t.checks[0].steps[0].argv.Count -gt 0)
    Key (Ed) 'W' $true
    $null = Wait-For { [RIde]::Text($main) -notlike '*rawrxd-repair.json*' }
    Save-DiagInput $dir $spec 'spec0_template.json'
    [IdeDiag]::Log("FILE remove $spec")
    Remove-Item $spec
    if (-not (Title 'server.ini')) { OpenFile 'server.ini' }

    # Planning without a spec asks for the objective.
    Send $PLAN
    Answer 'Change the port setting in server.ini to 8080.'
    Finish 'PLAN_PROMPTED' 'plan ready'
    $r = Report plan
    Check 'PLAN_PROMPTED_REPORT' ($r.status -eq 'planned' -and @($r.steps | Where-Object { $_.args.path -eq 'server.ini' }).Count -gt 0)

    Set-Spec 'port'
    # The command palette reaches the same command.
    Mark
    $e = Ed; [RIde]::FocusOn($e); Key $e 'P' $true $true
    $null = Wait-For { [RIde]::Cls([RIde]::Focus($main)) -eq 'Edit' }
    [RIde]::Type([RIde]::Focus($main), 'plan task')
    Key ([RIde]::Focus($main)) 0x0D
    Finish 'PLAN' 'plan ready'
    $r = Report plan
    Check 'PLAN_REPORT' ($r.status -eq 'planned' -and $r.completion_tokens -gt 0 -and $r.host.model -like "$Model*" -and
        @($r.steps | Where-Object { $_.tool -eq 'edit_file' -and $_.args.path -eq 'server.ini' }).Count -gt 0)
    Check 'PLAN_SHOWN' ((Fresh) -match 'edit_file.*server\.ini' -and (Fresh).Contains('waiting for'))
    Check 'PLAN_READ_ONLY' ((Disk) -ceq $buggy)

    # Unsaved edits in the target block the run, also from a background tab.
    $e = Ed; [RIde]::Sel($e, 0, 0); [RIde]::Str($e, 0xC2, 1, '# edit ')
    Start-Sleep -Milliseconds 400
    Send $RUN; Expect 'UNSAVED_REFUSED' 'unsaved edits first'
    OpenFile 'notes.txt'
    Send $RUN; Expect 'UNSAVED_BACKGROUND_REFUSED' 'unsaved edits first'
    Check 'UNSAVED_NO_HOST' ((Hosts).Count -eq 0)
    OpenFile 'server.ini'
    Key (Ed) 'W' $true; $d = Top 'Unsaved Changes'; [RIde]::Post($d, 0x111, 7); Start-Sleep -Milliseconds 600
    OpenFile 'server.ini'

    # Declining the confirmation runs nothing.
    Send $RUN
    $q = Top '' 'RawrXD.QuickOpen'
    Expect 'CONFIRM_SHOWS_COMMAND' 'judge.ps1'
    Key ([RIde]::Kid($q, 9903)) 0x1B
    $null = Wait-For { -not [RIde]::IsWindow($q) }
    Check 'DECLINED' ((Hosts).Count -eq 0 -and -not (Test-Path "$harness\runs.log"))

    Confirm-Run
    Finish 'REPAIR' 'repair succeeded'
    $r = Report repair
    Check 'REPAIR_REPORT' ($r.outcome -eq 'repaired' -and $r.completion_tokens -gt 0 -and -not $r.blocker.escalated -and $r.host.exit_code -eq 0)
    Check 'REPAIR_PROGRESS' ((Fresh).Contains('Checking the current code') -and (Fresh).Contains('Running check config') -and (Fresh).Contains('Starting attempt 1'))
    Check 'CHECK_PROCESS_RAN' (@(Get-Content "$harness\runs.log").Count -ge 2)
    $a = JudgeArgs 'port'; & $a[0] $a[1..($a.Count - 1)] | Out-Null
    Check 'REPAIR_ON_DISK' ($LASTEXITCODE -eq 0)
    Check 'EDITOR_REFRESHED' (Wait-For { (EdText) -match 'port\s*=\s*8080' })
    Start-Sleep -Seconds 3
    Check 'NO_EXTERNAL_PROMPT' (NoPrompt)
    Check 'REFRESH_CLEAN' ([RIde]::Msg((Ed), 0xB8, 0, 0) -eq 0)

    Confirm-Run
    Finish 'NOT_NEEDED' 'no repair needed'

    # A background tab is refreshed too.
    Reset-Target
    OpenFile 'notes.txt'
    Confirm-Run
    Finish 'REPAIR_BACKGROUND' 'repair succeeded'
    OpenFile 'server.ini'
    Check 'BACKGROUND_REFRESHED' (Wait-For { (EdText) -match 'port\s*=\s*8080' })

    Reset-Target
    Set-Spec 'never' 2
    Confirm-Run
    Finish 'UNFIXABLE' 'repair failed and the original files were restored'
    $o = Fresh
    Check 'BLOCKER_SHOWN' ($o.Contains('REPAIR BLOCKED') -and $o -match 'Cause:\s+attempts_exhausted' -and $o -match 'Attempts:\s+2 of 2' -and $o.Contains('port must be'))
    $r = Report repair
    $writes = ($r.attempts | Measure-Object writes -Sum).Sum
    Check 'UNFIXABLE_REPORT' ($r.outcome -eq 'rolled_back' -and $r.blocker.escalated -and $r.blocker.kind -eq 'attempts_exhausted' -and $r.host.exit_code -eq 5 -and $writes -gt 0)
    Check 'UNFIXABLE_ROLLED_BACK' ((Disk) -ceq $buggy -and (EdText) -match 'port=80\r')

    Set-Spec 'hold'
    Confirm-Run
    $held = Wait-Held
    Check 'CANCEL_EDIT_PENDING' ((Disk) -cne $buggy)
    Cmd $RUN; Expect 'BUSY_RESPONSIVE' 'already running'
    Start-Sleep -Seconds 3
    Check 'NO_PROMPT_MID_REPAIR' (NoPrompt)
    Cmd $CANCEL
    Finish 'CANCEL' 'repair cancelled' 30
    $r = Report repair
    Check 'CANCEL_REPORT' ($r.outcome -eq 'rolled_back' -and $r.blocker.kind -eq 'cancelled' -and $r.host.exit_code -eq 8)
    Check 'CANCEL_ROLLED_BACK' ((Disk) -ceq $buggy)
    Check 'CANCEL_STOPS_CHECK' (Wait-For { -not (Get-Process -Id $held -ErrorAction SilentlyContinue) })

    # An invalid spec is reported by the host.
    [IO.File]::WriteAllText($spec, '{"goal":"x","writable_files":["server.ini"],"checks":[]}')
    Save-DiagInput $dir $spec "spec$(++$script:specs)_invalid.json"
    Confirm-Run
    Finish 'REJECTED' 'repair was rejected' 30

    # Closing the IDE mid-repair cancels and rolls back.
    Set-Spec 'hold'
    Confirm-Run
    $script:held2 = Wait-Held
    $script:child = (Hosts)[0]
    Check 'CLOSE_EDIT_PENDING' ((Disk) -cne $buggy -and [bool]$script:child)
} catch {
    [IdeDiag]::Log("EXCEPTION $($_.ScriptStackTrace)")
    Check 'UNEXPECTED' $false $_.Exception.Message
} finally {
    try { [IO.File]::WriteAllText("$dir\output.txt", (Out)) } catch {}
    Stop-Ide 'FIRST' 40
}
if ($script:child) {
    $r = Report repair
    Check 'CLOSE_ROLLED_BACK' ((Disk) -ceq $buggy -and $r.blocker.kind -eq 'cancelled' -and $r.host.exit_code -eq 8)
    Check 'CLOSE_STOPS_CHILDREN' (Wait-For { -not (Get-Process -Id $script:child.ProcessId, $script:held2 -ErrorAction SilentlyContinue) })
}

$env:RAWRXD_REPAIR_EXE = "$dir\missing.exe"
[IdeDiag]::Log("ENV RAWRXD_REPAIR_EXE=$env:RAWRXD_REPAIR_EXE")
try {
    Start-Ide $target 'SECOND'
    Send $RUN; Expect 'MISSING_HOST' 'rawrxd_repair.exe was not found'
} catch {
    [IdeDiag]::Log("EXCEPTION $($_.ScriptStackTrace)")
    Check 'SECOND_UNEXPECTED' $false $_.Exception.Message
} finally {
    try { [IO.File]::WriteAllText("$dir\output_second.txt", (Out)) } catch {}
    Stop-Ide 'SECOND'
}

$stray = @(Get-ChildItem -Recurse -Force $ws | Where-Object { $_.Name -notin 'server.ini', 'notes.txt', 'rawrxd-repair.json' } | ForEach-Object Name)
Check 'WORKSPACE_CLEAN' ($stray.Count -eq 0 -and [IO.File]::ReadAllText($notes) -ceq "Project notes.`r`n") ($stray -join ',')
"IDE_REPAIR checks=$script:count failures=$script:failed"
Complete-DiagRun $dir $script:failed
if ($script:failed) { exit 1 } else { exit 0 }
