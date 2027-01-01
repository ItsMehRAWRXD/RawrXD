param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir
)
# Drives the Genesis commands in the real IDE window against the real engine.
Add-Type @"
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
  public static void Str(IntPtr h,uint m,long w,string s){ IntPtr r; SendMessageTimeoutW(h,m,(IntPtr)w,s,2,5000,out r); }
  public static void Post(IntPtr h,uint m,int w){ PostMessageW(h,m,(IntPtr)w,IntPtr.Zero); }
  public static string Text(IntPtr h){ int n=(int)Msg(h,0xE,0,0); var s=new StringBuilder(n+2); IntPtr r; SendMessageTimeoutW(h,0xD,(IntPtr)(n+1),s,2,5000,out r); return s.ToString(); }
  public static string Item(IntPtr h,int i){ var s=new StringBuilder(1024); IntPtr r; SendMessageTimeoutW(h,0x189,(IntPtr)i,s,2,5000,out r); return s.ToString(); }
  public static void Set(IntPtr h,string t){ Str(h,0xC,0,t); }
  public static List<IntPtr> Tops(uint pid){ var o=new List<IntPtr>(); EnumWindows((h,l)=>{uint p; GetWindowThreadProcessId(h,out p); if(p==pid&&IsWindowVisible(h)) o.Add(h); return true;},IntPtr.Zero); return o; }
  public static List<IntPtr> Kids(IntPtr p){ var o=new List<IntPtr>(); EnumChildWindows(p,(h,l)=>{o.Add(h);return true;},IntPtr.Zero); return o; }
  public static IntPtr Kid(IntPtr p,int id){ foreach(var h in Kids(p)) if(GetDlgCtrlID(h)==id) return h; return IntPtr.Zero; }
  public static IntPtr KidCls(IntPtr p,string c){ foreach(var h in Kids(p)) if(Cls(h)==c && IsWindowVisible(h)) return h; return IntPtr.Zero; }
  public static int SelStart(IntPtr h){ return (int)(Msg(h,0xB0,0,0)&0xFFFF); }
  public static int SelEnd(IntPtr h){ return (int)((Msg(h,0xB0,0,0)>>16)&0xFFFF); }
  public static void Sel(IntPtr h,int a,int b){ Msg(h,0xB1,a,b); }
  public static void Key(IntPtr h,int vk,bool ctrl,bool shift){
    uint t=Attach(h); var old=new byte[256]; GetKeyboardState(old); var s=new byte[256];
    if(ctrl){s[0x11]=0x80;s[0xA2]=0x80;} if(shift){s[0x10]=0x80;s[0xA0]=0x80;}
    SetKeyboardState(s); PostMessageW(h,0x100,(IntPtr)vk,(IntPtr)1); System.Threading.Thread.Sleep(300);
    PostMessageW(h,0x101,(IntPtr)vk,(IntPtr)unchecked((int)0xC0000001)); System.Threading.Thread.Sleep(100);
    SetKeyboardState(old); Detach(t); }
  static uint Attach(IntPtr h){ uint p; uint t=GetWindowThreadProcessId(h,out p); AttachThreadInput(GetCurrentThreadId(),t,true); return t; }
  static void Detach(uint t){ AttachThreadInput(GetCurrentThreadId(),t,false); }
  public static IntPtr Focus(IntPtr h){ uint t=Attach(h); IntPtr f=GetFocus(); Detach(t); return f; }
  public static void FocusOn(IntPtr h){ uint t=Attach(h); SetFocus(h); Detach(t); }
  [DllImport("user32.dll")] static extern IntPtr GetMenu(IntPtr h);
  [DllImport("user32.dll")] static extern int GetMenuItemCount(IntPtr h);
  [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetMenuStringW(IntPtr m, uint i, StringBuilder s, int n, uint f);
  public static bool HasMenu(IntPtr h,string t){ IntPtr m=GetMenu(h); for(int i=0;i<GetMenuItemCount(m);i++){ var s=new StringBuilder(128); GetMenuStringW(m,(uint)i,s,128,0x400); if(s.ToString()==t) return true; } return false; }
  public static void Type(IntPtr h,string s){ foreach(char c in s){ PostMessageW(h,0x102,(IntPtr)c,(IntPtr)1); System.Threading.Thread.Sleep(15);} System.Threading.Thread.Sleep(300); }
}
"@

$dir = [IO.Path]::GetFullPath((Join-Path $WorkDir 'genesis'))
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
$ws = "$dir\work space"; $logs = "$dir\logs"; $profileDir = "$dir\profile"
New-Item -ItemType Directory -Force "$ws\lib dir", $logs, $profileDir | Out-Null
$env:RAWRXD_LOG_DIR = $logs
$env:RAWRXD_USER_DATA_DIR = $profileDir
$env:RAWRXD_IDE_LOG = "$logs\ide.log"
foreach ($v in 'RAWRXD_FABRIC_BUDGET_MB', 'RAWRXD_CHAT_BACKEND', 'RAWRXD_MODEL_PATH', 'RAWRXD_WORKSPACE', 'RAWRXD_SMOKE_DISCARD_UNSAVED', 'RAWRXD_GENESIS_EXE') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
[IO.File]::WriteAllText("$ws\main.cpp", "int main_loop(int v) {`r`n    return scale_value(v);`r`n}`r`n")
[IO.File]::WriteAllText("$ws\lib dir\scale.cpp", "// scale`r`n`r`nint scale_value(int v) {`r`n    return v * 2;`r`n}`r`n")
[IO.File]::WriteAllText("$ws\facts.txt", "A sparrow is a bird.`r`nA bird is an animal.`r`n")
[IO.File]::WriteAllText("$ws\train.txt", "skill fmul`r`ntrain 2 3 6`r`ntrain 9 4 36`r`ntrain 5 5 25`r`ntrain 0 7 0`r`ntest 7 9 63`r`n")
[IO.File]::WriteAllText("$dir\slow.txt", (("learn " + ('abcdefghij' * 6) + " 5000`n") * 200))

$script:failed = 0
function Check($name, $ok, $detail = '') {
    if (-not $ok) { $script:failed++ }
    "$name=$(if ($ok) { 'PASS' } else { 'FAIL' }) $detail" | Tee-Object -Append "$dir\result.txt"
}
function Wait-For([scriptblock]$cond, $sec = 8) {
    $end = (Get-Date).AddSeconds($sec)
    do { if (& $cond) { return $true }; Start-Sleep -Milliseconds 150 } while ((Get-Date) -lt $end)
    return [bool](& $cond)
}
function Ed { [GIde]::Kid($main, 1001) }
function EdText { [GIde]::Text((Ed)) -replace "`r`n", "`r" }
function Selected { $e = Ed; $t = EdText; $a = [GIde]::SelStart($e); $b = [Math]::Min([GIde]::SelEnd($e), $t.Length); if ($b -le $a) { '' } else { $t.Substring($a, $b - $a) } }
function Title($name) { Wait-For { [GIde]::Text($main) -like "*$name*" } }
function Key($h, $k, $ctrl = $false, $shift = $false) { if ($k -is [string]) { $k = [int][char]$k }; [GIde]::Key($h, $k, $ctrl, $shift) }
function Cmd($id) { [GIde]::Post($main, 0x111, $id) }
function Find-Top($title, $cls) {
    foreach ($h in [GIde]::Tops($p.Id)) {
        if ($h -ne $main -and (($title -and [GIde]::Text($h) -eq $title) -or ($cls -and [GIde]::Cls($h) -eq $cls))) { return $h }
    }
    [IntPtr]::Zero
}
function Top($title, $cls) {
    $null = Wait-For { (Find-Top $title $cls) -ne [IntPtr]::Zero }
    $h = Find-Top $title $cls
    if ($h -eq [IntPtr]::Zero) { throw "window '$title$cls' did not open" }
    Start-Sleep -Milliseconds 400
    $h
}
function Click($d, $id) { [GIde]::Post([GIde]::Kid($d, $id), 0xF5, 0); Start-Sleep -Milliseconds 400 }
function Answer($v) { $d = Top '' 'RawrXD.InputDialog'; $e = [GIde]::Kid($d, 1001); [GIde]::Set($e, $v); [GIde]::Post($e, 0x100, 0x0D); $null = Wait-For { -not [GIde]::IsWindow($d) } }
function Out { [GIde]::Text([GIde]::Kid($main, 1303)) }
function Seen($text) { Wait-For { (Out).Contains($text) } 20 }
function Expect($name, $text) { $ok = Seen $text; Check $name $ok $(if ($ok) { '' } else { $o = Out; $o.Substring([Math]::Max(0, $o.Length - 600)) }) }
function Ask($id, $v) { Cmd $id; Answer $v }
function Items($q) { $l = [GIde]::Kid($q, 9904); $n = [GIde]::Msg($l, 0x18B, 0, 0); @(0..($n - 1) | Where-Object { $_ -lt $n } | ForEach-Object { [GIde]::Item($l, $_) }) }
function CaretAt($word) { $at = (EdText).IndexOf($word) + 2; [GIde]::Sel((Ed), $at, $at) }
$FIND = 9101; $DEF = 9102; $INDEX = 9103; $EVAL = 9104; $LEARN = 9105; $ASK = 9106; $HIST = 9107; $RUN = 9108; $CANCEL = 9109
$TRAIN = 9110; $SKILLS = 9111; $SESSION = 9112; $CREATE = 9113; $RECOVER = 9114

function Start-Ide($file, $tag) {
    $script:p = Start-Process -FilePath $Exe -ArgumentList "`"$file`"" -WorkingDirectory $ws -PassThru `
        -RedirectStandardOutput "$dir\$tag.out" -RedirectStandardError "$dir\$tag.err"
    $null = $script:p.Handle
    $script:main = [IntPtr]::Zero
    $null = Wait-For { $p.Refresh(); $p.MainWindowHandle -ne [IntPtr]::Zero } 60
    $script:main = $p.MainWindowHandle
    if ($main -eq [IntPtr]::Zero) { throw 'IDE window did not open' }
    Check "${tag}_OPEN" (Title (Split-Path $file -Leaf))
    Start-Sleep -Seconds 3
}
function Stop-Ide($tag) {
    if ($main -ne [IntPtr]::Zero) { Cmd 2005 }
    $exited = $p.WaitForExit(45000)
    if (-not $exited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Check "${tag}_EXIT" ($exited -and $p.ExitCode -eq 0)
}

function OpenFile($name) {
    Cmd 2038; $q = Top '' 'RawrXD.QuickOpen'
    [GIde]::Set([GIde]::Kid($q, 9903), $name)
    $null = Wait-For { [GIde]::Item([GIde]::Kid($q, 9904), 0) -ceq $name }
    Key ([GIde]::Kid($q, 9903)) 0x0D
    if (-not (Title $name)) { throw "$name did not open" }
    Start-Sleep -Milliseconds 400
}

try {
    Start-Ide "$ws\main.cpp" 'FIRST'
    Check 'MENU' ([GIde]::HasMenu($main, '&Genesis'))
    Ask $ASK 'how many apples does Alice have?'
    Expect 'ASK_MIND_ABSTAINS' 'abstain'
    $askOut = Out
    Check 'ASK_USES_MIND_SESSION' ($askOut.Contains('session ide')) $(if ($askOut.Contains('session ide')) { '' } else { $askOut.Substring([Math]::Max(0, $askOut.Length - 600)) })
    Check 'ASK_OPEN_FILE_CONTEXT' ($askOut.Contains('file main.cpp') -and $askOut.Contains('loaded main.cpp')) $(if ($askOut.Contains('loaded main.cpp')) { '' } else { $askOut.Substring([Math]::Max(0, $askOut.Length - 600)) })
    Check 'ASK_NOT_CHAT' (-not $askOut.Contains('--chat'))
    $mindDir = @(Get-ChildItem "$profileDir\genesis" -Directory)[0].FullName
    $ctxText = if (Test-Path "$mindDir\mind\ctx_ide.txt") { [IO.File]::ReadAllText("$mindDir\mind\ctx_ide.txt") } else { '' }
    Check 'ASK_FILE_INGESTED' ($ctxText.Contains('main_loop') -and (Test-Path "$mindDir\mind\ide.session") -and ([IO.File]::ReadAllText("$mindDir\mind\ide.session").Trim() -eq 'ide')) $ctxText
    Ask $ASK 'tell Alice has 3 boxes.'
    Expect 'TELL_BOXES' 'accept'
    Ask $ASK 'tell each box has 16 apples.'
    Expect 'TELL_APPLES' 'accept'
    Ask $ASK 'how many apples does Alice have?'
    Expect 'MIND_APPLES' 'how many apples does Alice have?: 48'

    # The first lookup builds the index and offers the symbol under the caret.
    CaretAt 'scale_value'
    Cmd $FIND; $d = Top '' 'RawrXD.InputDialog'
    Check 'PREFILLED_SYMBOL' ([GIde]::Text([GIde]::Kid($d, 1001)) -ceq 'scale_value')
    Answer 'scale_value'
    Expect 'LOOKUP_SUMMARY' 'scale_value: 1 definitions, 1 calls'
    $q = Top '' 'RawrXD.QuickOpen'
    $items = Items $q
    Check 'LOOKUP_LIST' ($items.Count -eq 2 -and $items[0] -like 'lib dir\scale.cpp:3*definition' -and $items[1] -like 'main.cpp:2*called in main_loop') ($items -join ' | ')
    Key ([GIde]::Kid($q, 9903)) 0x0D
    Check 'LOOKUP_OPENS' ((Title 'scale.cpp') -and (Wait-For { (Selected) -ceq 'scale_value' -and [GIde]::SelStart((Ed)) -eq 14 }))
    Check 'INDEX_IN_PROFILE' (@(Get-ChildItem -Recurse "$profileDir\genesis" -Filter index.gix).Count -eq 1)

    Ask $FIND 'scale_value'; $q = Top '' 'RawrXD.QuickOpen'
    [GIde]::Set([GIde]::Kid($q, 9903), 'main_loop')
    Check 'LOOKUP_FILTER' (Wait-For { @(Items $q).Count -eq 1 })
    Key ([GIde]::Kid($q, 9903)) 0x0D
    Check 'LOOKUP_EXISTING_TAB' ((Title 'main.cpp') -and (Wait-For { (Selected) -ceq 'scale_value' -and [GIde]::SelStart((Ed)) -eq 34 }))
    CaretAt 'scale_value'; Cmd $DEF
    Check 'DEFINITION' ((Title 'scale.cpp') -and (Wait-For { (Selected) -ceq 'scale_value' }))
    Ask $FIND 'absent_symbol'; Expect 'LOOKUP_MISSING' "'absent_symbol' is not in the index"

    OpenFile 'main.cpp'
    $selAt = (EdText).IndexOf('scale_value')
    [GIde]::Sel((Ed), $selAt, $selAt + 11)
    Ask $ASK 'how much did Alice spend?'
    Expect 'ASK_SELECTION_APPENDED' 'selection appended'
    Check 'ASK_SELECTION_TEXT' ((Out).Contains('selection scale_value'))
    $ctxText = if (Test-Path "$mindDir\mind\ctx_ide.txt") { [IO.File]::ReadAllText("$mindDir\mind\ctx_ide.txt") } else { '' }
    Check 'ASK_SELECTION_INGESTED' ($ctxText.Contains('main_loop') -and $ctxText.Contains('scale_value')) $ctxText
    [GIde]::Sel((Ed), 0, 0)

    [IO.File]::WriteAllText("$ws\later.cpp", "int later_added(int v) {`r`n    return v;`r`n}`r`n")
    Ask $FIND 'later_added'; Expect 'REFRESH_FINDS_NEW' 'later_added: 1 definitions'
    $q = Top '' 'RawrXD.QuickOpen'; Key ([GIde]::Kid($q, 9903)) 0x1B
    $null = Wait-For { -not [GIde]::IsWindow($q) }

    Cmd $INDEX; Expect 'REINDEX' 'indexed 3 files'

    # The palette closes when it loses activation, so address it directly and retry.
    $ran = $false
    for ($try = 0; $try -lt 4 -and -not $ran; $try++) {
        $e = Ed; [GIde]::FocusOn($e)
        if ($try -eq 0) { Key $e 'P' $true $true } else { Cmd 2035 }
        if (-not (Wait-For { (Find-Top '' 'Static') -ne [IntPtr]::Zero } 4)) { continue }
        $pal = Find-Top '' 'Static'; $in = [GIde]::KidCls($pal, 'Edit'); $list = [GIde]::KidCls($pal, 'ListBox')
        [GIde]::Type($in, 'evaluate expression')
        if (-not (Wait-For { [GIde]::Item($list, 0) -ceq 'Genesis: Evaluate Expression' } 3)) { [GIde]::Post($in, 0x100, 0x1B); Start-Sleep -Milliseconds 400; continue }
        [GIde]::Post($in, 0x100, 0x0D)
        $ran = Wait-For { (Find-Top '' 'RawrXD.InputDialog') -ne [IntPtr]::Zero } 4
    }
    Check 'PALETTE' $ran
    Answer '(6 + 1) * 6'; Expect 'EVAL_FROM_PALETTE' '(6 + 1) * 6 = 42'
    Ask $EVAL '1 / 0'; Expect 'EVAL_ERROR' 'Evaluation failed'

    Cmd $SKILLS; Expect 'SKILLS_EMPTY' 'no skills trained yet'
    OpenFile 'facts.txt'
    Cmd $TRAIN; Expect 'TRAIN_REJECTS' 'Training failed'
    Cmd $LEARN; Expect 'LEARN' 'learned from facts.txt (knowledge version 1)'
    Ask $ASK 'is-a sparrow animal'; Expect 'PROVE' 'is-a sparrow animal: DERIVED (2 hops)'
    Ask $ASK 'how much did Alice spend?'; Expect 'MIND_SPEND_ABSTAINS' 'abstain'

    $e = Ed; [GIde]::Sel($e, 0, -1); [GIde]::Str($e, 0xC2, 1, "A trout is a fish.`rA fish is an animal.`r")
    Start-Sleep -Milliseconds 300
    Cmd $LEARN; Expect 'LEARN_UNSAVED' 'knowledge version 2'
    Ask $ASK 'is-a trout animal'; Expect 'PROVE_ACCUMULATES' 'is-a trout animal: DERIVED'
    Cmd $HIST; $q = Top '' 'RawrXD.QuickOpen'
    $items = Items $q
    Check 'HISTORY' ($items.Count -eq 2 -and $items[0] -like 'Version 2*facts.txt*(current)' -and $items[1] -like 'Version 1*') ($items -join ' | ')
    Key ([GIde]::Kid($q, 9903)) 0x28; Key ([GIde]::Kid($q, 9903)) 0x0D
    Expect 'ROLLBACK' 'restored knowledge version 1 as version 3'
    Ask $ASK 'is-a trout animal'; Expect 'ROLLBACK_EFFECT' 'is-a trout animal: ABSTAIN'

    Ask $RUN '--solve "fit 2,3,5 4,4,8 | 10,1,11"'; Expect 'RUN' 'PROGRAM=x y add'
    Check 'RUN_CLEAN_OUTPUT' (-not (Out).Contains('GENESIS_ENTRY'))
    Ask $RUN '--bogus'; Expect 'RUN_ERROR' 'Command failed'

    Ask $RUN "--engine `"$dir\slow.txt`""
    $null = Wait-For { @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='genesis.exe'").Count -eq 1 }
    Cmd $INDEX; Start-Sleep -Milliseconds 500
    Check 'BUSY_RESPONSIVE' ([GIde]::Text($main) -like '*facts.txt*')
    Cmd $CANCEL; Expect 'CANCEL' 'Command cancelled.'
    Check 'CANCEL_KILLS' (Wait-For { @(Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='genesis.exe'").Count -eq 0 })
    Key (Ed) 'W' $true; $d = Top 'Unsaved Changes'; [GIde]::Post($d, 0x111, 7); Start-Sleep -Milliseconds 600

    OpenFile 'train.txt'
    Cmd $TRAIN; Expect 'TRAIN' 'trained skills from train.txt (1 stored, knowledge version 4)'
    Ask $EVAL 'fmul(6, 7)'; Expect 'EVAL_SKILL' 'fmul(6, 7) = 42'
    Ask $SESSION 'know ann parent bob; know bob parent cid; derive parent parent grand; candidate fmul; probe 3,5'
    Expect 'SESSION' 'session holds 5 commands'
    Ask $SESSION 'know cid parent dan; nonsense'; Expect 'SESSION_ERROR' 'ENGINE_LINE=2'
    [GIde]::Sel((Ed), 0, 10)
    Cmd $SESSION; Expect 'SESSION_SELECTION' 'ENGINE_LINE=1'
    [GIde]::Sel((Ed), 0, 0)
} catch {
    Check 'UNEXPECTED' $false $_.Exception.Message
} finally { Stop-Ide 'FIRST' }

try {
    Start-Ide "$ws\main.cpp" 'SECOND'
    Ask $ASK 'how many apples does Alice have?'; Expect 'MIND_PERSISTS' 'how many apples does Alice have?: 48'
    Ask $ASK 'is-a sparrow animal'; Expect 'KNOWLEDGE_PERSISTS' 'is-a sparrow animal: DERIVED'
    Ask $EVAL 'fmul(3, 5)'; Expect 'SKILL_PERSISTS' 'fmul(3, 5) = 15'
    Ask $SESSION 'holds ann grand cid; predict 3,5'; Expect 'SESSION_PERSISTS' 'HOLDS=yes'
    Expect 'SESSION_SKILL' 'PREDICT=15'

    $store = (Get-ChildItem -Recurse "$profileDir\genesis" -Filter knowledge.ramf)[0].FullName
    Cmd $RECOVER; Expect 'RECOVER_INTACT' 'the knowledge store is intact'
    $bytes = [IO.File]::ReadAllBytes($store); $bytes[200] = $bytes[200] -bxor 1; [IO.File]::WriteAllBytes($store, $bytes)
    Ask $EVAL '1 + 1'; Expect 'CORRUPT_DETECTED' 'corrupt RAMF store'
    Cmd $RECOVER; Expect 'RECOVER' 'recovered knowledge version 4'
    Check 'CORRUPT_KEPT' (Test-Path "$store.corrupt")
    Ask $ASK 'is-a bird animal'; Expect 'RECOVERED_KNOWLEDGE' 'is-a bird animal: DIRECT'

    Cmd $SKILLS; Expect 'SKILLS_LIST' 'fmul(x, y) = x y mul'
    $q = Top '' 'RawrXD.QuickOpen'; Key ([GIde]::Kid($q, 9903)) 0x0D
    Check 'EMIT_OPENS' ((Title 'skill_fmul.asm') -and (Wait-For { (EdText).Contains('genesis_generated') }))
    Ask $EVAL 'fmul(2, 8)'; Expect 'WORKSPACE_KEPT' 'fmul(2, 8) = 16'
    Ask $CREATE 'qqqzzz'; Expect 'CREATE_UNKNOWN' "no known object in 'qqqzzz'"
    Ask $CREATE 'a flamingo riding a bicycle'; Expect 'CREATE' "created 'a flamingo riding a bicycle'"
    Check 'CREATE_OPENS' ((Title 'scene.html') -and (Wait-For { (EdText).Contains('<svg') }))
    Ask $RUN "--engine `"$dir\slow.txt`""
    $child = $null
    $null = Wait-For { $script:child = Get-CimInstance Win32_Process -Filter "ParentProcessId=$($p.Id) AND Name='genesis.exe'"; [bool]$script:child }
    Check 'CHILD_RUNNING' ([bool]$script:child)
} catch {
    Check 'SECOND_UNEXPECTED' $false $_.Exception.Message
} finally { Stop-Ide 'SECOND' }
if ($script:child) { Check 'EXIT_STOPS_CHILD' (Wait-For { -not (Get-Process -Id $script:child.ProcessId -ErrorAction SilentlyContinue) }) }

$env:RAWRXD_GENESIS_EXE = "$dir\missing.exe"
try {
    Start-Ide "$ws\main.cpp" 'THIRD'
    Cmd $INDEX; Expect 'MISSING_ENGINE' 'genesis.exe was not found'
} catch {
    Check 'THIRD_UNEXPECTED' $false $_.Exception.Message
} finally { Stop-Ide 'THIRD' }

$stray = @(Get-ChildItem -Recurse -Force $ws | Where-Object { $_.Name -notin 'main.cpp', 'lib dir', 'scale.cpp', 'facts.txt', 'train.txt', 'later_added', 'later.cpp' } | ForEach-Object Name)
Check 'WORKSPACE_CLEAN' ($stray.Count -eq 0) ($stray -join ',')
"IDE_GENESIS failures=$script:failed"
if ($script:failed) { exit 1 } else { exit 0 }
