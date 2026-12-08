param([string]$W)
$ErrorActionPreference = 'Continue'
$t = Get-Content "$W\toolchain.json" | ConvertFrom-Json
$bin = Split-Path $t.ml64; $ml64=$t.ml64; $link="$bin\link.exe"; $dumpbin="$bin\dumpbin.exe"
$vcvars = "$($t.vs)\VC\Auxiliary\Build\vcvars64.bat"
$sdkUm = "${env:ProgramFiles(x86)}\Windows Kits\10\Lib\$($t.sdk)\um\x64"
function Run-Captured([string]$exe, [string]$cwd, [string]$tag, [int]$timeoutMs = 60000) {
  $out = "$W\run\$tag.stdout.txt"; $err = "$W\run\$tag.stderr.txt"
  $p = Start-Process -FilePath $exe -WorkingDirectory $cwd -NoNewWindow -PassThru -RedirectStandardOutput $out -RedirectStandardError $err
  $done = $p.WaitForExit($timeoutMs)
  if (-not $done) { try { $p.Kill() } catch {}; $code = 'TIMEOUT' } else { $code = $p.ExitCode }
  $hex = if ($code -is [int]) { '0x{0:X8}' -f $code } else { $code }
  "=== RUN $tag exit=$code ($hex) stdout=$((Get-Item $out).Length)B stderr=$((Get-Item $err).Length)B"
  "--- stdout:"; Get-Content $out | Select -First 200
  "--- stderr:"; Get-Content $err | Select -First 80
  return
}
# ================= PHASE 2 re-verification =================
"################ PHASE 2"
$P = "$W\p2"
foreach ($f in 'ramf_proto.asm','genesis_core.asm','genesis_exec_graph.asm','genesis_curriculum.asm','ramf_test.c','test_exec_graph.c') { Copy-Item "F:\rawrxd\$f" $P; "{0}  {1}" -f (Get-FileHash "$P\$f").Hash, $f }
$p2objs=@()
foreach ($m in 'ramf_proto','genesis_core','genesis_exec_graph','genesis_curriculum') {
  & $ml64 /c /nologo /W3 /Zi /Fo "$P\$m.obj" "$P\$m.asm" > "$P\$m.asm.log" 2>&1
  "ASM $m exit=$LASTEXITCODE"; Select-String -Path "$P\$m.asm.log" -Pattern 'warning|error' | % { '  ' + $_.Line }
  $p2objs += "$P\$m.obj"
}
$defs=@{}; $dups=@()
foreach ($o in $p2objs) { foreach ($line in (& $dumpbin /nologo /symbols $o)) { if ($line -match 'SECT[0-9A-F]+\s+\S+\s*(?:\(\))?\s+External\s+\|\s+(\S+)') { $s=$Matches[1]; if ($defs.ContainsKey($s)) { $dups += "$s($($defs[$s]),$([IO.Path]::GetFileName($o)))" } else { $defs[$s]=[IO.Path]::GetFileName($o) } } } }
"P2 defined externals=$($defs.Count) dups=$($dups.Count) $($dups -join ';')"
$defs.Keys | Sort | % { "  $_ <- $($defs[$_])" }
$exp = $defs.Keys | Sort | % { "/EXPORT:$_" }
& $link /nologo /DLL /ENTRY:DllMain /NODEFAULTLIB /OPT:REF /LIBPATH:"$sdkUm" /OUT:"$P\ramf_proto.dll" $exp $p2objs kernel32.lib > "$P\link_dll.log" 2>&1
"LINK DLL exit=$LASTEXITCODE"; Get-Content "$P\link_dll.log"
"DLL sha256 rebuilt=" + (Get-FileHash "$P\ramf_proto.dll").Hash
"DLL sha256 F:\rawrxd\ramf_proto.dll=" + (Get-FileHash 'F:\rawrxd\ramf_proto.dll').Hash
Get-ChildItem F:\rawrxd -Directory -Filter '_phase2_isolated_*' | % { $d="$($_.FullName)\ramf_proto.dll"; if (Test-Path $d) { "DLL sha256 $($_.Name)=" + (Get-FileHash $d).Hash } }
cmd /c "call `"$vcvars`" >nul 2>&1 && cd /d `"$P`" && cl /nologo /O2 ramf_test.c /Fe:ramf_test.exe > cl_ramf.log 2>&1 && cl /nologo /O2 /EHsc test_exec_graph.c /Fe:test_exec_graph.exe > cl_eg.log 2>&1"
"CL exit=$LASTEXITCODE"; Get-Content "$P\cl_ramf.log","$P\cl_eg.log" -ErrorAction SilentlyContinue
Run-Captured "$P\ramf_test.exe" $P 'p2_ramf_test_rebuilt'
Run-Captured "$P\test_exec_graph.exe" $P 'p2_test_exec_graph_rebuilt'
# Also the agent's own last isolated artifacts, copied (not run in place)
$iso='F:\rawrxd\_phase2_isolated_20261207_232513'; $isoc="$W\run\p2_iso_copy"; New-Item -ItemType Directory -Force $isoc | Out-Null
Copy-Item "$iso\ramf_proto.dll","$iso\ramf_test.exe","$iso\test_exec_graph.exe" $isoc
Run-Captured "$isoc\ramf_test.exe" $isoc 'p2_ramf_test_agent_iso'
Run-Captured "$isoc\test_exec_graph.exe" $isoc 'p2_test_exec_graph_agent_iso'
# ================= Step 3: existing RGIE exes =================
"################ EXISTING RGIE EXECUTABLES"
$rg='F:\rawrxd\src\asm\rgie'
foreach ($e in "$rg\bin\rgie_full_cert.exe","$rg\bin\rgie_full_cert_debug.exe","$rg\bin\rgie_cert_harness.exe","$rg\bin\test_core2.exe","$rg\phase3_isolated20261207_232513\bin\rgie.exe") {
  if (-not (Test-Path $e)) { "MISSING $e"; continue }
  $hdr = & $dumpbin /nologo /headers $e
  "HEADERS $e : " + (($hdr | Select-String 'subsystem|entry point' | % { $_.Line.Trim() }) -join ' ; ')
  "SHA256 " + (Get-FileHash $e).Hash
}
# cmd-based run exactly as a user would, with redirection + errorlevel
$fc="$rg\bin\rgie_full_cert.exe"
cmd /c "`"$fc`" > `"$W\run\full_cert_cmd.stdout.txt`" 2> `"$W\run\full_cert_cmd.stderr.txt`""
$fcExit=$LASTEXITCODE; "CMD_EXIT=$fcExit (0x{0:X8})" -f $fcExit | Set-Content "$W\run\full_cert_cmd.exit.txt"
"--- full_cert via cmd:"; Get-Content "$W\run\full_cert_cmd.exit.txt"; "stdout bytes=" + (Get-Item "$W\run\full_cert_cmd.stdout.txt").Length; Get-Content "$W\run\full_cert_cmd.stdout.txt" | Select -First 200; "stderr:"; Get-Content "$W\run\full_cert_cmd.stderr.txt"
Run-Captured $fc "$rg\bin" 'rgie_full_cert'
if (Test-Path "$rg\logs\full_cert_receipt.json") { "RECEIPT full_cert_receipt.json mtime=" + (Get-Item "$rg\logs\full_cert_receipt.json").LastWriteTime; Get-Content "$rg\logs\full_cert_receipt.json" | Select -First 20 }
Run-Captured "$rg\bin\rgie_cert_harness.exe" "$rg\bin" 'rgie_cert_harness_agent'
Run-Captured "$rg\bin\test_core2.exe" "$rg\bin" 'test_core2_agent'
Run-Captured "$rg\phase3_isolated20261207_232513\bin\rgie.exe" "$rg\phase3_isolated20261207_232513\bin" 'rgie_exe_forced_agent'
"Recent Application event log crashes (last 30 min):"
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000; StartTime=(Get-Date).AddMinutes(-30)} -ErrorAction SilentlyContinue | Select -First 10 | % { $_.TimeCreated.ToString('s') + ' ' + (($_.Message -split "`n" | Select -First 8) -join ' / ') }
"VERIFY2_DONE"
