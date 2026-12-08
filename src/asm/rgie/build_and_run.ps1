# build_and_run.ps1 - isolated RGIE P76-P90 candidate. Runs ONE step per call.
# Usage: powershell -NoProfile -ExecutionPolicy Bypass -File build_and_run.ps1 -Step <name>
# Steps: hash, regress, p3, houdini, unified   (assembles only what each step needs; no /FORCE anywhere)
param([Parameter(Mandatory)][string]$Step)
$ErrorActionPreference = 'Continue'
$S = $PSScriptRoot
$ml64 = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$vcvars = 'C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat'
New-Item -ItemType Directory -Force "$S\obj","$S\bin","$S\logs" | Out-Null
function Mem { $o = Get-CimInstance Win32_OperatingSystem; "MEM_FREE_MB={0:N0} TOTAL_MB={1:N0}" -f ($o.FreePhysicalMemory/1KB), ($o.TotalVisibleMemorySize/1KB) }
function Asm([string]$m) {
  & $ml64 /c /nologo /W3 /Zi /I "$S" /Fo "$S\obj\$m.obj" /Fl"$S\logs\$m.lst" "$S\$m.asm" > "$S\logs\$m.asm.log" 2>&1
  $c = $LASTEXITCODE; "ML64 $m exit=$c"; if ($c -ne 0) { Get-Content "$S\logs\$m.asm.log" | Select-Object -First 30 }; return $c
}
function ClCmd([string]$cmdline, [string]$log) {
  cmd /c "call `"$vcvars`" >nul 2>&1 && cd /d `"$S\bin`" && $cmdline > `"$S\logs\$log`" 2>&1"
  $c = $LASTEXITCODE; "CL/LINK [$log] exit=$c"; Get-Content "$S\logs\$log"; return $c
}
function RunExe([string]$exe, [string]$a, [string]$tag, [int]$ms) {
  $out = "$S\logs\$tag.stdout.txt"; $err = "$S\logs\$tag.stderr.txt"
  $sp = @{ FilePath=$exe; WorkingDirectory="$S\bin"; NoNewWindow=$true; PassThru=$true; RedirectStandardOutput=$out; RedirectStandardError=$err }
  if ($a) { $sp.ArgumentList = $a }
  $p = Start-Process @sp; $null = $p.Handle
  if (-not $p.WaitForExit($ms)) { try { $p.Kill() } catch {}; $code = 'TIMEOUT' } else { $p.WaitForExit(); $code = $p.ExitCode }
  $hex = if ($code -is [int]) { '0x{0:X8}' -f $code } else { $code }
  "=== RUN $tag exit=$code ($hex)"; Get-Content $out; $e = Get-Content $err; if ($e) { '--- stderr'; $e }
}
"STEP=$Step DIR=$S"; Mem
switch ($Step) {
 'hash' { Get-ChildItem $S -File | Sort-Object Name | % { "{0}  {1}" -f (Get-FileHash $_.FullName -Algorithm SHA256).Hash, $_.Name }; & $ml64 2>&1 | Select-Object -First 1 }
 'regress' {
   $r = 0; foreach ($m in 'rgie_core','rgie_utf8','rgie_syntax','rgie_abi_probe') { $o = @(Asm $m); $o | Select-Object -SkipLast 1; $r += [int]$o[-1] }
   if ($r -ne 0) { 'ASM_FAILED'; break }
   ClCmd "cl /nologo /W3 /O1 /Zi /I `"$S`" `"$S\rgie_genesis_regress.c`" `"$S\obj\rgie_core.obj`" `"$S\obj\rgie_utf8.obj`" `"$S\obj\rgie_syntax.obj`" `"$S\obj\rgie_abi_probe.obj`" /Fe:rgie_genesis_regress.exe /link /MAP:rgie_genesis_regress.map" 'cl_regress.log' | Out-Host
   if (Test-Path "$S\bin\rgie_genesis_regress.exe") { Mem; RunExe "$S\bin\rgie_genesis_regress.exe" $null 'regress' 600000 }
   Get-ChildItem "$S\obj\*.obj","$S\bin\*.exe" -ErrorAction SilentlyContinue | % { "{0}  {1}" -f (Get-FileHash $_.FullName).Hash, $_.Name } }
 'p3' {
   $mods = @('rgie_core','rgie_utf8','rgie_tokenizer','rgie_morphology','rgie_syntax','rgie_semantics','rgie_intent','rgie_entities','rgie_relations','rgie_context','rgie_graph','rgie_retrieval','rgie_association','rgie_vector','rgie_logic','rgie_inference','rgie_deduction','rgie_induction','rgie_abduction','rgie_math','rgie_constraints','rgie_planner','rgie_search','rgie_probability','rgie_candidates','rgie_rank','rgie_contradiction','rgie_evidence','rgie_verify','rgie_correct','rgie_grammar','rgie_generate','rgie_stream','rgie_confidence','rgie_abi','rgie_abi_probe','rgie_houdini_streamer')
   $fails = @(); foreach ($m in $mods) { $o = @(Asm $m); $o | Select-Object -SkipLast 1; if ([int]$o[-1] -ne 0) { $fails += $m } }
   "ASM_FAILS=$($fails.Count) [$($fails -join ',')]"
   $core = $mods | ? { $_ -notin 'rgie_abi_probe','rgie_houdini_streamer' }
   ClCmd ("lib /nologo /OUT:rgie_engine.lib " + (($core | % { "`"$S\obj\$_.obj`"" }) -join ' ')) 'lib.log' | Out-Host
   ClCmd "cl /nologo /W3 /O1 /Zi /I `"$S`" `"$S\rgie_p3_cert.c`" `"$S\obj\rgie_abi_probe.obj`" rgie_engine.lib /Fe:rgie_p3_cert.exe /link /MAP:rgie_p3_cert.map" 'cl_p3.log' | Out-Host
   if (Test-Path "$S\bin\rgie_p3_cert.exe") { Mem; RunExe "$S\bin\rgie_p3_cert.exe" "`"$S\logs\rgie_p3_cert_results.json`"" 'p3_all' 900000
     foreach ($id in 'RGIE-01','RGIE-02','RGIE-03','RGIE-04','RGIE-05','RGIE-06','RGIE-07','RGIE-08','RGIE-09','RGIE-10','RGIE-11','RGIE-12','RGIE-13','RGIE-14','RGIE-15','SELF-01','SELF-02','SELF-03','SELF-04','SELF-05','SELF-06') { RunExe "$S\bin\rgie_p3_cert.exe" "--one $id" "p3_$id" 60000 } }
   Get-ChildItem "$S\bin\*.exe","$S\bin\*.lib","$S\obj\rgie_houdini_streamer.obj" -ErrorAction SilentlyContinue | % { "{0}  {1}" -f (Get-FileHash $_.FullName).Hash, $_.Name } }
 'houdini' {
   $o = @(Asm 'rgie_houdini_streamer'); $o | Select-Object -SkipLast 1; if ([int]$o[-1] -ne 0) { 'ASM_FAILED'; break }
   ClCmd ("link /nologo /DLL /NOENTRY /OUT:rgie_houdini_linkcheck.dll `"$S\obj\rgie_houdini_streamer.obj`" kernel32.lib /EXPORT:RGIEHoudiniInit /EXPORT:RGIEHoudiniRegisterShardA /EXPORT:RGIEHoudiniStreamDiskSliceToVram /EXPORT:RGIEHoudiniDrainAndPurgeAll") 'link_houdini.log' | Out-Host
   ClCmd "cl /nologo /W3 /O1 /Zi /I `"$S`" `"$S\rgie_houdini_runtime.c`" /Fe:rgie_houdini_runtime.exe /link /MAP:rgie_houdini_runtime.map" 'cl_houdini.log' | Out-Host
   if (Test-Path "$S\bin\rgie_houdini_runtime.exe") { Mem; RunExe "$S\bin\rgie_houdini_runtime.exe" "rgie_houdini_linkcheck.dll houdini_test_shard.bin" 'houdini_runtime' 120000 }
   Get-ChildItem "$S\obj\rgie_houdini_streamer.obj","$S\bin\rgie_houdini_*.dll","$S\bin\rgie_houdini_runtime.exe" -ErrorAction SilentlyContinue | % { "{0}  {1}" -f (Get-FileHash $_.FullName).Hash, $_.Name } }
 'unified' {
   if (-not (Test-Path "$S\bin\rgie_engine.lib") -or -not (Test-Path "$S\obj\rgie_abi_probe.obj")) { 'RUN_P3_FIRST'; break }
   $fails = @(); foreach ($m in 'genesis_entry') { $o = @(Asm $m); $o | Select-Object -SkipLast 1; if ([int]$o[-1] -ne 0) { $fails += $m } }
   foreach ($m in 'genesis_core','genesis_curriculum','genesis_exec_graph','ramf_proto') { & $ml64 /c /nologo /W3 /Zi /I "$S\p2" /I "$S" /Fo "$S\obj\$m.obj" "$S\p2\$m.asm" > "$S\logs\$m.asm.log" 2>&1; $c = $LASTEXITCODE; "ML64 p2\$m exit=$c"; if ($c -ne 0) { $fails += $m; Get-Content "$S\logs\$m.asm.log" | Select-Object -First 30 } }
   "ASM_FAILS=$($fails.Count) [$($fails -join ',')]"; if ($fails.Count) { break }
   ClCmd ("link /nologo /SUBSYSTEM:CONSOLE /ENTRY:EntryPoint /NODEFAULTLIB /OUT:rgie.exe /MAP:rgie.map `"$S\obj\genesis_entry.obj`" `"$S\obj\rgie_abi_probe.obj`" rgie_engine.lib " + ((@('genesis_core','genesis_curriculum','genesis_exec_graph','ramf_proto') | % { "`"$S\obj\$_.obj`"" }) -join ' ') + " kernel32.lib") 'link_rgie_exe.log' | Out-Host
   if (Test-Path "$S\bin\rgie.exe") { Mem; RunExe "$S\bin\rgie.exe" $null 'rgie_exe' 120000 }
   Get-ChildItem "$S\bin\rgie.exe","$S\bin\rgie.map" -ErrorAction SilentlyContinue | % { "{0}  {1}" -f (Get-FileHash $_.FullName).Hash, $_.Name } }
}
"STEP_DONE=$Step"
