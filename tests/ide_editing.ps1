param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir
)
# Drives everyday editing in the real IDE window: find, replace, save,
# go to line, the command palette, document tabs, code editing keys,
# syntax highlighting, quick open and line ending preservation.
$ErrorActionPreference = 'Stop'
Add-Type @"
using System; using System.Text; using System.Collections.Generic; using System.Runtime.InteropServices;
public static class Ide {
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
  static uint Attach(IntPtr h){ uint p; uint t=GetWindowThreadProcessId(h,out p); AttachThreadInput(GetCurrentThreadId(),t,true); return t; }
  static void Detach(uint t){ AttachThreadInput(GetCurrentThreadId(),t,false); }
  public static IntPtr Focus(IntPtr h){ uint t=Attach(h); IntPtr f=GetFocus(); Detach(t); return f; }
  public static void FocusOn(IntPtr h){ uint t=Attach(h); SetFocus(h); Detach(t); }
  // Posts a key with modifiers held in the target thread's keyboard state.
  public static void Key(IntPtr h,int vk,bool ctrl,bool shift){ Key(h,vk,ctrl,shift,false); }
  public static void Key(IntPtr h,int vk,bool ctrl,bool shift,bool alt){
    uint t=Attach(h);
    var old=new byte[256]; GetKeyboardState(old); var s=new byte[256];
    if(alt){s[0x12]=0x80;s[0xA4]=0x80;}
    if(ctrl){s[0x11]=0x80;s[0xA2]=0x80;} if(shift){s[0x10]=0x80;s[0xA0]=0x80;}
    SetKeyboardState(s);
    PostMessageW(h,alt?0x104u:0x100u,(IntPtr)vk,(IntPtr)(alt?0x20000001:1));
    System.Threading.Thread.Sleep(300);
    PostMessageW(h,alt?0x105u:0x101u,(IntPtr)vk,(IntPtr)unchecked((int)0xC0000001));
    System.Threading.Thread.Sleep(100);
    SetKeyboardState(old);
    Detach(t);
  }
  [DllImport("kernel32.dll")] static extern IntPtr OpenProcess(uint a, bool i, uint pid);
  [DllImport("kernel32.dll")] static extern IntPtr VirtualAllocEx(IntPtr p, IntPtr a, UIntPtr n, uint t, uint prot);
  [DllImport("kernel32.dll")] static extern bool VirtualFreeEx(IntPtr p, IntPtr a, UIntPtr n, uint t);
  [DllImport("kernel32.dll")] static extern bool WriteProcessMemory(IntPtr p, IntPtr a, byte[] b, UIntPtr n, out UIntPtr w);
  [DllImport("kernel32.dll")] static extern bool ReadProcessMemory(IntPtr p, IntPtr a, byte[] b, UIntPtr n, out UIntPtr r);
  [DllImport("kernel32.dll")] static extern bool CloseHandle(IntPtr h);
  // Text color of a range, or -1 when it is mixed or unset. EM_GETCHARFORMAT
  // is not marshalled across processes, so the struct lives in the IDE.
  public static int Color(IntPtr h,int a,int b){
    uint pid; GetWindowThreadProcessId(h,out pid);
    IntPtr p=OpenProcess(0x38,false,pid);
    if(p==IntPtr.Zero) return -1;
    var n=(UIntPtr)92; UIntPtr io; var cf=new byte[92]; cf[0]=92;
    IntPtr m=VirtualAllocEx(p,IntPtr.Zero,n,0x3000,4);
    int color=-1;
    if(m!=IntPtr.Zero){
      WriteProcessMemory(p,m,cf,n,out io);
      int s0=SelStart(h), s1=SelEnd(h);
      Sel(h,a,b); Msg(h,0x43A,1,(long)m); Sel(h,s0,s1);
      ReadProcessMemory(p,m,cf,n,out io);
      VirtualFreeEx(p,m,UIntPtr.Zero,0x8000);
      uint mask=BitConverter.ToUInt32(cf,4), fx=BitConverter.ToUInt32(cf,8);
      if((mask&0x40000000)!=0 && (fx&0x40000000)==0) color=BitConverter.ToInt32(cf,20);
    }
    CloseHandle(p);
    return color;
  }
  public static void Type(IntPtr h,string s){ foreach(char c in s){ PostMessageW(h,0x102,(IntPtr)c,(IntPtr)1); System.Threading.Thread.Sleep(15);} System.Threading.Thread.Sleep(300); }
}
"@

$dir = [IO.Path]::GetFullPath((Join-Path $WorkDir 'editing'))
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
$ws = "$dir\ws"; $logs = "$dir\logs"; $profileDir = "$dir\profile"
New-Item -ItemType Directory -Force $ws, $logs, $profileDir | Out-Null
$env:RAWRXD_LOG_DIR = $logs
$env:RAWRXD_USER_DATA_DIR = $profileDir
$env:RAWRXD_IDE_LOG = "$logs\ide.log"
foreach ($v in 'RAWRXD_FABRIC_BUDGET_MB', 'RAWRXD_CHAT_BACKEND', 'RAWRXD_MODEL_PATH', 'RAWRXD_WORKSPACE', 'RAWRXD_SMOKE_DISCARD_UNSAVED') {
    Remove-Item "env:$v" -ErrorAction SilentlyContinue
}
$src = "int alpha = 1;`r`nint beta = 2;`r`nint gamma = alpha + beta;`r`nreturn alpha;`r`n"
[IO.File]::WriteAllText("$ws\a.cpp", $src)
[IO.File]::WriteAllText("$ws\b.cpp", "// second`r`n")
# Accented, CJK and astral characters come before later tokens to expose offset drift.
$accent = "caf$([char]0xE9)"; $kanji = "$([char]0x65E5)$([char]0x672C)"; $astral = [char]::ConvertFromUtf32(0x1F600)
$hl = @(
    "// $accent $kanji $astral return"
    "// $([char]0x4F60) keeps the editor window"
    "/* open `"quote`""
    "   int inside */"
    "const char* label = `"$kanji $astral // text`"; while (ready) break;"
    "double ${accent}int = 2.5; int${kanji} = 1;"
    "if (ready) { return; }"
    ""
) -join "`r`n"
[IO.File]::WriteAllText("$ws\hl.cpp", $hl)
New-Item -ItemType Directory "$ws\lib", "$ws\node_modules" | Out-Null
[IO.File]::WriteAllText("$ws\lib\widget_one.cpp", "// widget one`r`n")
[IO.File]::WriteAllText("$ws\lib\widget_two.cpp", "// widget two`r`n")
[IO.File]::WriteAllText("$ws\node_modules\widget_dep.js", "// skipped`r`n")
New-Item -ItemType Directory "$dir\fresh" | Out-Null
$fresh = [ordered]@{
    'CMakeLists.txt' = "# build $([char]0x2014) setup`n" + ("set(OPTION_NAME value) # $kanji`n" * 12000)
    'mixed.cpp' = "int a;`r`nint b;`nint c;"
    'bom.txt' = "$([char]0xFEFF)text`r`n"
    'empty.txt' = ''
}
foreach ($k in $fresh.Keys) { [IO.File]::WriteAllText("$dir\fresh\$k", $fresh[$k]) }

# Each fixture is saved untouched, then with 'new' and a line break inserted at the start.
$fmt = "$dir\fresh\fmt"; New-Item -ItemType Directory $fmt | Out-Null
$bom = "$([char]0xFEFF)"; $wide = "$accent $kanji $([char]0x4F60) $astral e$([char]0x301)"
$formats = [ordered]@{
    'unix' = @("one`ntwo`nthree`n", "new`none`ntwo`nthree`n")
    'windows' = @("one`r`ntwo`r`nthree`r`n", "new`r`none`r`ntwo`r`nthree`r`n")
    'classic' = @("one`rtwo`r", "new`rone`rtwo`r")
    'mostlylf' = @("one`r`ntwo`nthree`nfour`nfive", "new`none`ntwo`nthree`nfour`nfive")
    'mostlycrlf' = @("one`ntwo`r`nthree`r`n", "new`r`none`r`ntwo`r`nthree`r`n")
    'tie' = @("one`ntwo`r`n", "new`none`ntwo`n")
    'marked' = @("${bom}one`ntwo`n", "${bom}new`none`ntwo`n")
    'markedwin' = @("${bom}one`r`ntwo", "${bom}new`r`none`r`ntwo")
    'world' = @("$wide`n$wide", "new`n$wide`n$wide")
    'worldwin' = @("$bom$wide`r`n$wide`r`n", "${bom}new`r`n$wide`r`n$wide`r`n")
    'single' = @('alone', "new`r`nalone")
    'blank' = @('', "new`r`n")
}
$utf8 = New-Object Text.UTF8Encoding $false
$stamp = [datetime]'2020-01-02'
foreach ($k in $formats.Keys) {
    [IO.File]::WriteAllBytes("$fmt\$k.txt", $utf8.GetBytes($formats[$k][0]))
    [IO.File]::SetLastWriteTime("$fmt\$k.txt", $stamp)
}
[IO.File]::WriteAllBytes("$fmt\bystander.txt", $utf8.GetBytes("${bom}a`nb`r`nc"))
[IO.File]::SetLastWriteTime("$fmt\bystander.txt", $stamp)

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
function Ed { [Ide]::Kid($main, 1001) }
function EdText { [Ide]::Text((Ed)) -replace "`r`n", "`r" }
function Selected { $e = Ed; $t = EdText; $a = [Ide]::SelStart($e); $b = [Math]::Min([Ide]::SelEnd($e), $t.Length); if ($b -le $a) { '' } else { $t.Substring($a, $b - $a) } }
function At($word, $pos) { Wait-For { (Selected) -ceq $word -and [Ide]::SelStart((Ed)) -eq $pos } 4 }
function Title($name) { Wait-For { [Ide]::Text($main) -like "*$name*" } }
function Key($h, $k, $ctrl = $false, $shift = $false) { if ($k -is [string]) { $k = [int][char]$k }; [Ide]::Key($h, $k, $ctrl, $shift) }
function Cmd($id) { [Ide]::Post($main, 0x111, $id) }
function Find-Top($title, $cls) {
    foreach ($h in [Ide]::Tops($p.Id)) {
        if ($h -ne $main -and (($title -and [Ide]::Text($h) -eq $title) -or ($cls -and [Ide]::Cls($h) -eq $cls))) { return $h }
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
function Click($d, $id) { [Ide]::Post([Ide]::Kid($d, $id), 0xF5, 0); Start-Sleep -Milliseconds 400 }
function Answer($v) { $d = Top '' 'RawrXD.InputDialog'; $e = [Ide]::Kid($d, 1001); [Ide]::Set($e, $v); [Ide]::Post($e, 0x100, 0x0D); $null = Wait-For { -not [Ide]::IsWindow($d) } }
function Reply($code) { $d = Top 'Unsaved Changes'; [Ide]::Post($d, 0x111, $code); $null = Wait-For { -not [Ide]::IsWindow($d) }; Start-Sleep -Milliseconds 400 }

# True when neither RichEdit nor the IDE's dirty tracking has recorded an edit.
function Clean($logDir = $logs) {
    Start-Sleep -Milliseconds 600
    $e = Ed
    [Ide]::Msg($e, 0xB8, 0, 0) -eq 0 -and [Ide]::Msg($e, 0xC6, 0, 0) -eq 0 -and
        @(Select-String "$logDir\RawrXD_IDE_*.log" -Pattern 'EDITOR_CHANGE.*suppressed=0').Count -eq 0
}
function Theme($code) { Cmd 2023; $d = Top 'RawrXD Theme Gallery'; [Ide]::Post($d, 0x111, $code); $null = Wait-For { -not [Ide]::IsWindow($d) } }

# Control ids from the Find and Replace dialogs.
$FIND = 5010; $REPL = 5011; $REGEX = 5022; $NEXT = 5030; $ONE = 5031; $ALL = 5032; $CLOSE = 5033

$p = Start-Process -FilePath $Exe -ArgumentList "`"$ws\a.cpp`"" -WorkingDirectory $ws -PassThru `
    -RedirectStandardOutput "$dir\ide.out" -RedirectStandardError "$dir\ide.err"
$null = $p.Handle
$main = [IntPtr]::Zero
try {
    $null = Wait-For { $p.Refresh(); $p.MainWindowHandle -ne [IntPtr]::Zero } 60
    $main = $p.MainWindowHandle
    if ($main -eq [IntPtr]::Zero) { throw 'IDE window did not open' }
    Check 'OPEN' ((Title 'a.cpp') -and (Wait-For { (EdText) -match 'gamma' }))
    Start-Sleep -Seconds 4
    Check 'FRESH_STARTUP_CLEAN' ((Clean) -and @(Select-String "$logs\ide.log" -Pattern 'unsaved buffers').Count -eq 0)
    $e = Ed; [Ide]::FocusOn($e); [Ide]::Sel($e, 0, 0)

    Key $e 'F' $true; $d = Top 'Find'; $f = [Ide]::Kid($d, $FIND)
    [Ide]::Type($f, 'alpha')
    Key $f 0x0D; Check 'FIND_ENTER' (At 'alpha' 4)
    Click $d $NEXT; Check 'FIND_LATER_LINE' (At 'alpha' 41)
    Key $f 0x72; Check 'FIND_F3' (At 'alpha' 62)
    Key $f 0x1B; Check 'FIND_ESCAPE' (Wait-For { -not [Ide]::IsWindow($d) -and [Ide]::Focus($main) -eq $e })
    Key $e 0x72 $false $true; Check 'FIND_PREVIOUS' (At 'alpha' 41)

    [Ide]::Sel($e, 0, 0)
    Key $e 'H' $true; $d = Top 'Replace'
    [Ide]::Set([Ide]::Kid($d, $FIND), 'beta'); [Ide]::Set([Ide]::Kid($d, $REPL), 'delta')
    Key ([Ide]::Kid($d, $FIND)) 0x0D; Check 'REPLACE_ENTER' (At 'beta' 19)
    [Ide]::Sel($e, 0, 0)
    Click $d $ONE; Check 'REPLACE_SELECTS_FIRST' (At 'beta' 19)
    Click $d $ONE; Check 'REPLACE_ONE' (Wait-For { (EdText) -match 'int delta = 2;' -and (EdText) -match '\+ beta' })
    Click $d $ALL; Check 'REPLACE_ALL' (Wait-For { (EdText) -match '\+ delta' })
    [Ide]::Set([Ide]::Kid($d, $FIND), '^int'); [Ide]::Set([Ide]::Kid($d, $REPL), 'long'); Click $d $REGEX; Click $d $ALL
    Check 'REPLACE_REGEX' (Wait-For { @([regex]::Matches((EdText), 'long')).Count -eq 3 })
    Click $d $REGEX; Click $d $CLOSE
    $null = [Ide]::Msg($e, 0xC7, 0, 0)
    Check 'REPLACE_UNDO' ((EdText) -match '^int alpha')

    [Ide]::FocusOn($e); Key $e 'S' $true
    Check 'SAVE' (Wait-For { [IO.File]::ReadAllText("$ws\a.cpp") -ceq ($src -replace 'beta', 'delta') })
    Start-Sleep -Milliseconds 500

    [Ide]::Sel($e, 0, 0); Key $e 'A' $true
    Check 'SELECT_ALL' (Wait-For { [Ide]::SelStart($e) -eq 0 -and [Ide]::SelEnd($e) -ge (EdText).Length })
    [Ide]::Sel($e, 0, 0)
    Key $e 'G' $true; Answer '3'; Check 'GOTO_LINE' (Wait-For { [Ide]::SelStart($e) -eq 30 })

    $tree = [Ide]::KidCls($main, 'SysTreeView32')
    Key $e 'B' $true; Check 'SIDEBAR_HIDE' (Wait-For { -not [Ide]::IsWindowVisible($tree) })
    Cmd 2028; Check 'SIDEBAR_SHOW' (Wait-For { [Ide]::IsWindowVisible($tree) })

    [Ide]::FocusOn($e); Key $e 'P' $true $true
    $null = Wait-For { [Ide]::Cls([Ide]::Focus($main)) -eq 'Edit' }
    $in = [Ide]::Focus($main); $pal = [Ide]::GetParent($in); $list = [Ide]::KidCls($pal, 'ListBox')
    Key $in 0x28; Check 'PALETTE_DOWN' ([Ide]::Msg($list, 0x188, 0, 0) -eq 1)
    [Ide]::Type($in, 'go to line'); Check 'PALETTE_FILTER' (Wait-For { [Ide]::Msg($list, 0x18B, 0, 0) -eq 1 })
    Key $in 0x0D; Answer '2'; Check 'PALETTE_RUN' (Wait-For { [Ide]::SelStart($e) -eq 15 -and -not [Ide]::IsWindow($pal) })
    Key $e 'P' $true $true
    $null = Wait-For { [Ide]::Cls([Ide]::Focus($main)) -eq 'Edit' }
    $in = [Ide]::Focus($main); $pal = [Ide]::GetParent($in)
    Key $in 0x1B; Check 'PALETTE_ESCAPE' (Wait-For { -not [Ide]::IsWindow($pal) })

    Key $e 'N' $true; Check 'NEW_TAB' ((Title 'Untitled') -and (EdText) -eq '')
    Key $e 0x09 $true; Check 'NEXT_TAB' ((Title 'a.cpp') -and (EdText) -match 'gamma')
    Key $e 0x09 $true $true; Check 'PREVIOUS_TAB' (Title 'Untitled')
    Key $e 'W' $true; Check 'CLOSE_TAB' ((Title 'a.cpp') -and (EdText) -match 'gamma')

    $cjk = "$([char]0x65E5)$([char]0x672C)"
    $u = "// caf$([char]0xE9) $cjk`r`nint x = 1;`r`nint y = x;`r`n"
    [Ide]::Sel($e, 0, -1); [Ide]::Str($e, 0xC2, 1, $u); [Ide]::Sel($e, 0, 0)
    Cmd 2017; $d = Top 'Replace'
    [Ide]::Set([Ide]::Kid($d, $FIND), $cjk); Click $d $NEXT; Check 'UNICODE_FIND' (At $cjk 8)
    [Ide]::Set([Ide]::Kid($d, $FIND), 'int'); [Ide]::Set([Ide]::Kid($d, $REPL), 'long'); Click $d $ALL; Click $d $CLOSE

    Cmd 2002; $d = Top '' '#32770'
    $null = Wait-For { [Ide]::Kid($d, 1148) -ne [IntPtr]::Zero }
    Start-Sleep -Milliseconds 800
    $name = [Ide]::KidCls([Ide]::Kid($d, 1148), 'Edit')
    if ($name -eq [IntPtr]::Zero) { $name = [Ide]::KidCls($d, 'Edit') }
    [Ide]::Set($name, "$ws\b.cpp"); Start-Sleep -Milliseconds 300; [Ide]::Post($d, 0x111, 1)
    Check 'OPEN_KEEPS_UNSAVED_TAB' (Title 'b.cpp')
    [Ide]::Sel($e, 0, 0); [Ide]::Str($e, 0xC2, 1, '// edited '); Start-Sleep -Milliseconds 300
    Cmd 2030
    Check 'SAVE_ALL' ((Wait-For { [IO.File]::ReadAllText("$ws\a.cpp") -ceq ($u -replace 'int', 'long') -and [IO.File]::ReadAllText("$ws\b.cpp") -ceq "// edited // second`r`n" }) -and (Title 'b.cpp'))
    Start-Sleep -Milliseconds 500

    [Ide]::Str($e, 0xC2, 1, 'Z'); Start-Sleep -Milliseconds 300
    Key $e 'W' $true; Reply 2; Check 'CLOSE_CANCEL' ((EdText) -match 'Z')
    Key $e 'W' $true; Reply 7; Check 'CLOSE_DISCARD' ((Title 'a.cpp') -and (EdText) -match 'long y')
    Key $e 'W' $true; Check 'CLOSE_LAST' ((Title 'Untitled') -and (EdText) -eq '')

    # Code editing keys. '|' marks line breaks and '^' marks the caret.
    function Load($spec) {
        $t = $spec.Replace('|', "`r"); $at = $t.IndexOf('^')
        [Ide]::Sel($e, 0, -1); [Ide]::Str($e, 0xC2, 1, $t.Replace('^', ''))
        if ($at -lt 0) { $at = 0 }
        [Ide]::Sel($e, $at, $at); [Ide]::FocusOn($e)
    }
    function Shown { $t = EdText; $at = [Math]::Min([Ide]::SelStart($e), $t.Length); $t.Insert($at, '^').Replace("`r", '|') }
    function Expect($name, $spec) { $ok = Wait-For { (Shown) -ceq $spec } 3; Check $name $ok $(if ($ok) { '' } else { Shown }) }
    $e = Ed
    Load 'if (a) {^}'; Key $e 0x0D; Expect 'EDIT_ENTER_BRACES' 'if (a) {|    ^|}'
    Load '    x = 1;^'; Key $e 0x0D; Expect 'EDIT_ENTER_INDENT' '    x = 1;|    ^'
    Load 'f() {|        ^'; [Ide]::Type($e, '}'); Expect 'EDIT_CLOSE_BRACE' 'f() {|    }^'
    Load '^x'; Key $e 0x09; Expect 'EDIT_TAB' '    ^x'
    Key $e 0x09 $false $true; Expect 'EDIT_SHIFT_TAB' '^x'
    Load 'a||b|c'; [Ide]::Sel($e, 0, 5); Key $e 0x09
    Check 'EDIT_INDENT_BLOCK' ((Wait-For { (EdText) -ceq "    a`r`r    b`rc" } 3) -and (Selected) -ceq "    a`r`r    b`r")
    $null = [Ide]::Msg($e, 0xC7, 0, 0); Check 'EDIT_BLOCK_UNDO' (Wait-For { (EdText) -ceq "a`r`rb`rc" } 3)
    Load '    ^x = 1;'; Key $e 0xBF $true; Expect 'EDIT_COMMENT' '    // ^x = 1;'
    Key $e 0xBF $true; Expect 'EDIT_UNCOMMENT' '    ^x = 1;'
    Load "a|b^$([char]0x65E5)|c"; [Ide]::Key($e, 0x26, $false, $false, $true); Expect 'EDIT_MOVE_UP' "b^$([char]0x65E5)|a|c"
    [Ide]::Key($e, 0x28, $false, $false, $true); Expect 'EDIT_MOVE_DOWN' "a|b^$([char]0x65E5)|c"
    Key $e 'D' $true; Expect 'EDIT_DUPLICATE' "a|b$([char]0x65E5)|b^$([char]0x65E5)|c"
    Key $e 'K' $true $true; Expect 'EDIT_DELETE_LINE' "a|b$([char]0x65E5)|c^"
    Cmd 2075; Expect 'EDIT_MENU_COMMAND' "a|b$([char]0x65E5)|c|c^"
    Key $e 'W' $true; Reply 7; $null = Wait-For { (EdText) -eq '' }

    function ColorOf($word, $skip = 0) {
        $at = (EdText).IndexOf($word, [StringComparison]::Ordinal)
        if ($at -lt 0) { return -2 }
        [Ide]::Color((Ed), $at + $skip, $at + $word.Length)
    }
    function Distinct($colors) { ($colors | Where-Object { $_ -lt 0 }).Count -eq 0 -and @($colors | Sort-Object -Unique).Count -eq $colors.Count }
    Cmd 2002; $d = Top '' '#32770'
    $null = Wait-For { [Ide]::Kid($d, 1148) -ne [IntPtr]::Zero }
    Start-Sleep -Milliseconds 800
    $name = [Ide]::KidCls([Ide]::Kid($d, 1148), 'Edit')
    if ($name -eq [IntPtr]::Zero) { $name = [Ide]::KidCls($d, 'Edit') }
    [Ide]::Set($name, "$ws\hl.cpp"); Start-Sleep -Milliseconds 300; [Ide]::Post($d, 0x111, 1)
    $null = Title 'hl.cpp'; $null = Wait-For { (EdText) -match 'inside' }
    Check 'OPEN_CJK_KEEPS_EDITOR' ((Ed) -eq $e)
    $e = Ed
    Check 'SYNTAX_APPLIED' (Wait-For { Distinct @((ColorOf 'const'), (ColorOf 'label')) })
    $plain = ColorOf 'label'; $kw = ColorOf 'const'; $ty = ColorOf 'double'
    $st = ColorOf "`"$kanji $astral // text`""; $cm = ColorOf "// $accent $kanji $astral return"
    Check 'SYNTAX_DISTINCT' (Distinct @($plain, $kw, $ty, $st, $cm)) (($plain, $kw, $ty, $st, $cm | ForEach-Object { '{0:X6}' -f $_ }) -join ',')
    Check 'SYNTAX_KEYWORD' ($kw -ge 0 -and (ColorOf 'while') -eq $kw -and (ColorOf 'break') -eq $kw -and (ColorOf 'if') -eq $kw)
    Check 'SYNTAX_TYPE' ($ty -ge 0 -and (ColorOf 'char') -eq $ty)
    Check 'SYNTAX_STRING' ($st -ge 0 -and $st -ne $plain -and $st -ne $cm)
    Check 'SYNTAX_COMMENT' ($cm -ge 0 -and (ColorOf '/* open "quote"') -eq $cm -and (ColorOf 'int inside */') -eq $cm)
    Check 'SYNTAX_UNICODE' ((ColorOf "${accent}int") -eq $plain -and (ColorOf "int$kanji") -eq $plain -and (ColorOf 'return;') -eq -1 -and (ColorOf '{ return' 2) -eq $kw)
    Check 'SYNTAX_KEEPS_CLEAN' ((EdText) -ceq ($hl -replace "`r`n", "`r") -and [Ide]::Msg($e, 0xB8, 0, 0) -eq 0 -and [Ide]::Msg($e, 0xC6, 0, 0) -eq 0)

    $tail = (EdText).Length; [Ide]::Sel($e, $tail, $tail); [Ide]::FocusOn($e); [Ide]::Type($e, 'static')
    Check 'SYNTAX_ON_EDIT' ((Wait-For { (ColorOf 'static') -eq $kw }) -and [Ide]::SelStart($e) -eq $tail + 6)
    $null = [Ide]::Msg($e, 0xC7, 0, 0)
    Check 'SYNTAX_KEEPS_UNDO' (Wait-For { (EdText).Length -lt $tail + 6 } 3)
    Cmd 2037; Check 'SYNTAX_TOGGLE_OFF' (Wait-For { (ColorOf 'const') -eq $plain -and (ColorOf 'double') -eq $plain })
    Cmd 2037; Check 'SYNTAX_TOGGLE_ON' (Wait-For { (ColorOf 'const') -eq $kw })

    # Large documents are colored around the viewport, including after a scroll.
    $filler = "value = value + 1;`r`n" * 600
    $big = "extern int top;`r`n/* $filler inside_far */`r`n$filler volatile int bottom;`r`n"
    [Ide]::Sel($e, 0, -1); [Ide]::Str($e, 0xC2, 1, $big)
    function ColorAt($word) {
        $at = $big.Replace("`r`n", "`r").IndexOf($word)
        [Ide]::Sel($e, 0, 0); [Ide]::Color($e, $at, $at + $word.Length)
    }
    function ScrollTo($line) { $null = [Ide]::Msg($e, 0xB6, 0, $line - [Ide]::Msg($e, 0xCE, 0, 0)); Start-Sleep -Milliseconds 1200 }
    ScrollTo 0; Check 'SYNTAX_LARGE_TOP' (Wait-For { (ColorAt 'extern') -eq $kw })
    ScrollTo 590; Check 'SYNTAX_LARGE_COMMENT' ((ColorAt 'inside_far') -eq $cm)
    ScrollTo 1200; Check 'SYNTAX_LARGE_SCROLL' ((ColorAt 'volatile') -eq $kw)
    Key $e 'W' $true
    if ((Wait-For { (Find-Top 'Unsaved Changes') -ne [IntPtr]::Zero -or (EdText) -eq '' }) -and (EdText) -ne '') { Reply 7 }
    Check 'SYNTAX_CLOSE' (Wait-For { (EdText) -eq '' })

    function QuickOpen {
        $e = Ed; [Ide]::FocusOn($e); Key $e 'P' $true
        $q = Top '' 'RawrXD.QuickOpen'
        $null = Wait-For { [Ide]::Text([Ide]::Kid($q, 9905)) -notmatch 'scanning' }
        $q
    }
    function Items($q) { $l = [Ide]::Kid($q, 9904); $n = [Ide]::Msg($l, 0x18B, 0, 0); (0..($n - 1) | Where-Object { $_ -lt $n } | ForEach-Object { [Ide]::Item($l, $_) }) -join ',' }
    function Search($q, $text) { [Ide]::Set([Ide]::Kid($q, 9903), ''); if ($text) { [Ide]::Type([Ide]::Kid($q, 9903), $text) } }
    $one = 'lib\widget_one.cpp'; $two = 'lib\widget_two.cpp'

    $q = QuickOpen; $in = [Ide]::Kid($q, 9903)
    Check 'QUICKOPEN_SHOW' ([Ide]::Focus($q) -eq $in -and (Items $q) -ceq "hl.cpp,b.cpp,a.cpp,$one,$two") (Items $q)
    Search $q 'WIDGET'; Check 'QUICKOPEN_FILTER' (Wait-For { (Items $q) -ceq "$one,$two" } 3) (Items $q)
    Search $q 'wdtwo'; Check 'QUICKOPEN_FUZZY' (Wait-For { (Items $q) -ceq $two } 3) (Items $q)
    Search $q 'zzzz'; Key $in 0x0D
    Check 'QUICKOPEN_NO_MATCH' ((Items $q) -eq '' -and [Ide]::IsWindow($q) -and [Ide]::Text([Ide]::Kid($q, 9905)) -match 'No matching')
    Key $in 0x1B
    Check 'QUICKOPEN_ESCAPE' ((Wait-For { -not [Ide]::IsWindow($q) -and [Ide]::Focus($main) -eq (Ed) } 3) -and (EdText) -eq '')

    $q = QuickOpen; $in = [Ide]::Kid($q, 9903); $l = [Ide]::Kid($q, 9904)
    Search $q 'widget'
    Key $in 0x28; Check 'QUICKOPEN_DOWN' ([Ide]::Msg($l, 0x188, 0, 0) -eq 1)
    Key $in 0x26; Check 'QUICKOPEN_UP' ([Ide]::Msg($l, 0x188, 0, 0) -eq 0)
    Key $in 0x28; Key $in 0x0D
    Check 'QUICKOPEN_OPEN' ((Title 'widget_two.cpp') -and (Wait-For { (EdText) -ceq "// widget two`r" -and -not [Ide]::IsWindow($q) -and [Ide]::Focus($main) -eq (Ed) }))

    $e = Ed; [Ide]::Sel($e, 0, 0); [Ide]::Str($e, 0xC2, 1, 'Z'); Start-Sleep -Milliseconds 300
    Cmd 2038; $q = Top '' 'RawrXD.QuickOpen'; Search $q 'widget_one'; Key ([Ide]::Kid($q, 9903)) 0x0D
    Check 'QUICKOPEN_MENU' ((Title 'widget_one.cpp') -and (Wait-For { (EdText) -ceq "// widget one`r" }))
    $q = QuickOpen
    Check 'QUICKOPEN_RECENT_FIRST' ((Items $q).StartsWith("$two,")) (Items $q)
    Key ([Ide]::Kid($q, 9903)) 0x0D
    Check 'QUICKOPEN_KEEPS_EDITS' ((Title 'widget_two.cpp') -and (Wait-For { (EdText) -ceq "Z// widget two`r" }))
    Key (Ed) 'W' $true; Reply 7; $null = Title 'widget_one.cpp'
} catch {
    Check 'UNEXPECTED' $false $_.Exception.Message
} finally {
    if ($main -ne [IntPtr]::Zero) { Cmd 2005 }
    $exited = $p.WaitForExit(20000)
    if (-not $exited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Check 'EXIT' ($exited -and $p.ExitCode -eq 0)
}

# A second session opens fresh files of several shapes and closes them untouched.
$freshLogs = "$dir\fresh_logs"; $freshProfile = "$dir\fresh_profile"
New-Item -ItemType Directory -Force $freshLogs, $freshProfile | Out-Null
$env:RAWRXD_LOG_DIR = $freshLogs; $env:RAWRXD_USER_DATA_DIR = $freshProfile; $env:RAWRXD_IDE_LOG = "$freshLogs\ide.log"
$before = @{}; foreach ($k in $fresh.Keys) { $before[$k] = (Get-FileHash "$dir\fresh\$k").Hash }
$p = Start-Process -FilePath $Exe -ArgumentList "`"$dir\fresh\CMakeLists.txt`"" -WorkingDirectory "$dir\fresh" -PassThru `
    -RedirectStandardOutput "$dir\fresh.out" -RedirectStandardError "$dir\fresh.err"
$null = $p.Handle
$main = [IntPtr]::Zero
try {
    $null = Wait-For { $p.Refresh(); $p.MainWindowHandle -ne [IntPtr]::Zero } 60
    $main = $p.MainWindowHandle
    if ($main -eq [IntPtr]::Zero) { throw 'IDE window did not open' }
    $opened = (Title 'CMakeLists.txt') -and (Wait-For { [Ide]::Msg((Ed), 0xE, 0, 0) -gt 300000 } 15)
    Start-Sleep -Seconds 4
    Check 'FRESH_LARGE_LF_CLEAN' ($opened -and (Clean $freshLogs))
    foreach ($k in 'mixed.cpp', 'bom.txt', 'empty.txt') {
        Cmd 2038; $q = Top '' 'RawrXD.QuickOpen'
        [Ide]::Set([Ide]::Kid($q, 9903), $k)
        $null = Wait-For { [Ide]::Item([Ide]::Kid($q, 9904), 0) -ceq $k }
        Key ([Ide]::Kid($q, 9903)) 0x0D
        Check "FRESH_OPEN_CLEAN_$k" ((Title $k) -and (Clean $freshLogs))
    }
    Key (Ed) 0x09 $true $true
    Check 'FRESH_TAB_SWITCH_CLEAN' ((Title 'bom.txt') -and (Clean $freshLogs))
    Theme 6; Check 'FRESH_THEME_CLEAN' (Clean $freshLogs)
    Check 'FRESH_NO_RECOVERY' (@(Select-String "$freshLogs\ide.log" -Pattern 'unsaved buffers').Count -eq 0)
    $e = Ed; $text = EdText
    [Ide]::Sel($e, 0, 0); [Ide]::FocusOn($e); [Ide]::Type($e, 'q')
    Check 'FRESH_EDIT_DIRTY' (Wait-For { [Ide]::Msg($e, 0xB8, 0, 0) -ne 0 -and @(Select-String "$freshLogs\RawrXD_IDE_*.log" -Pattern 'EDITOR_CHANGE.*suppressed=0').Count -gt 0 })
    Theme 7; Start-Sleep -Milliseconds 600
    Check 'FRESH_THEME_KEEPS_DIRTY' ([Ide]::Msg($e, 0xB8, 0, 0) -ne 0)
    $null = [Ide]::Msg($e, 0xC7, 0, 0)
    Check 'FRESH_THEME_KEEPS_UNDO' ((EdText) -ceq $text)
    Key $e 'W' $true; Reply 7

    function OpenFmt($k) {
        Cmd 2038; $q = Top '' 'RawrXD.QuickOpen'
        [Ide]::Set([Ide]::Kid($q, 9903), "$k.txt")
        if (-not (Wait-For { [Ide]::Item([Ide]::Kid($q, 9904), 0) -ceq "fmt\$k.txt" })) { throw "fmt\$k.txt not listed" }
        [Ide]::Post([Ide]::Kid($q, 9903), 0x100, 0x0D)
        if (-not ((Title "$k.txt") -and (Wait-For { -not [Ide]::IsWindow($q) }))) { throw "fmt\$k.txt did not open" }
        Start-Sleep -Milliseconds 200
    }
    function Hex([byte[]]$b) { [BitConverter]::ToString($b) }
    function OnDisk($k) { try { Hex ([IO.File]::ReadAllBytes("$fmt\$k.txt")) } catch { 'busy' } }
    function Insert($t) { $e = Ed; [Ide]::Sel($e, 0, 0); [Ide]::Str($e, 0xC2, 1, $t); $null = Wait-For { [Ide]::Msg($e, 0xB8, 0, 0) -ne 0 } 3 }
    function SaveFmt($k) {
        Cmd 2003
        Wait-For { [IO.File]::GetLastWriteTime("$fmt\$k.txt") -ne $stamp -and [Ide]::Msg((Ed), 0xB8, 0, 0) -eq 0 }
    }
    function Same($name, $k, $want) {
        $w = Hex ($utf8.GetBytes($want)); $ok = Wait-For { (OnDisk $k) -ceq $w } 4
        Check $name $ok $(if ($ok) { '' } else { "got=$(OnDisk $k) want=$w" })
    }
    # Open every fixture so each tab has to carry its own format.
    foreach ($k in $formats.Keys) {
        OpenFmt $k
        $saved = SaveFmt $k
        Check "FMT_UNTOUCHED_SAVE_$k" $saved
        Same "FMT_UNTOUCHED_$k" $k $formats[$k][0]
    }
    # Edit and undo: the buffer is dirty again but holds the original text.
    OpenFmt 'mostlylf'; Insert 'x'; $null = [Ide]::Msg((Ed), 0xC7, 0, 0); Cmd 2003
    $null = Wait-For { [Ide]::Msg((Ed), 0xB8, 0, 0) -eq 0 }
    Same 'FMT_UNDONE_KEEPS_MIXED' 'mostlylf' $formats['mostlylf'][0]

    foreach ($k in $formats.Keys) { OpenFmt $k; Insert "new`r" }
    Check 'FMT_EDIT_LEAVES_DISK' ((OnDisk 'unix') -ceq (Hex ($utf8.GetBytes($formats['unix'][0]))))
    OpenFmt 'unix'; Cmd 2003; Same 'FMT_SAVED_unix' 'unix' $formats['unix'][1]
    Cmd 2030
    foreach ($k in $formats.Keys) { if ($k -ne 'unix') { Same "FMT_SAVED_$k" $k $formats[$k][1] } }
    $null = Title 'unix.txt'; Start-Sleep -Milliseconds 500

    # A later save, even after the file was cut to one line, keeps the style.
    $e = Ed; [Ide]::Sel($e, 0, -1); [Ide]::Str($e, 0xC2, 1, 'solo'); Cmd 2003; Same 'FMT_CUT_TO_ONE_LINE' 'unix' 'solo'
    Insert "again`r"; Cmd 2003; Same 'FMT_STYLE_SURVIVES' 'unix' "again`nsolo"

    OpenFmt 'world'; Insert "$astral$kanji`r"; Cmd 2003
    Same 'FMT_TYPED_UNICODE' 'world' "$astral$kanji`n$($formats['world'][1])"

    OpenFmt 'marked'; Check 'FMT_BOM_HIDDEN' ((EdText) -ceq "new`rone`rtwo`r")
    Cmd 2004; $d = Top '' '#32770'
    $null = Wait-For { [Ide]::KidCls($d, 'Edit') -ne [IntPtr]::Zero }
    Start-Sleep -Milliseconds 800
    $name = [Ide]::KidCls($d, 'Edit')
    [Ide]::Set($name, "$fmt\copy.txt"); Start-Sleep -Milliseconds 300; [Ide]::Post($d, 0x111, 1)
    Check 'FMT_SAVE_AS' (Title 'copy.txt')
    Same 'FMT_SAVE_AS_BYTES' 'copy' $formats['marked'][1]
    Insert "more`r"; Cmd 2003; Same 'FMT_SAVE_AS_KEEPS_STYLE' 'copy' "${bom}more`nnew`none`ntwo`n"
    Check 'FMT_BYSTANDER' ([IO.File]::GetLastWriteTime("$fmt\bystander.txt") -eq $stamp -and (OnDisk 'bystander') -ceq (Hex ($utf8.GetBytes("${bom}a`nb`r`nc"))))
} catch {
    Check 'FRESH_UNEXPECTED' $false $_.Exception.Message
} finally {
    if ($main -ne [IntPtr]::Zero) { Cmd 2005 }
    $exited = $p.WaitForExit(20000)
    if (-not $exited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
    Check 'FRESH_EXIT_WITHOUT_PROMPT' ($exited -and $p.ExitCode -eq 0)
}
Check 'FRESH_FILES_UNCHANGED' (@($fresh.Keys | Where-Object { (Get-FileHash "$dir\fresh\$_").Hash -ne $before[$_] }).Count -eq 0)

$stray = @(Get-ChildItem -Recurse -Force $ws | Where-Object { $_.Name -notin 'a.cpp', 'b.cpp', 'hl.cpp', 'lib', 'node_modules', 'widget_one.cpp', 'widget_two.cpp', 'widget_dep.js' } | ForEach-Object Name)
Check 'WORKSPACE_CLEAN' ($stray.Count -eq 0) ($stray -join ',')
Check 'SESSION_LOG' (@(Get-ChildItem "$logs\RawrXD_IDE_*.log" -ErrorAction SilentlyContinue).Count -eq 1)
"IDE_EDITING failures=$script:failed"
if ($script:failed) { exit 1 } else { exit 0 }
