param([string]$W, [string]$Snap='F:\rawrxd_rgie_alt_snapshot_20261207_183432', [string]$NewSrc='C:\Users\Garrett\rgie_alt_xfer\new', [string]$B)
$ErrorActionPreference='Continue'
$t = Get-Content "$W\toolchain.json" | ConvertFrom-Json
$bin = Split-Path $t.ml64; $ml64=$t.ml64; $lib="$bin\lib.exe"; $link="$bin\link.exe"; $dumpbin="$bin\dumpbin.exe"
$vcvars = "$($t.vs)\VC\Auxiliary\Build\vcvars64.bat"; $sdkUm = "${env:ProgramFiles(x86)}\Windows Kits\10\Lib\$($t.sdk)\um\x64"
if (-not $B) { $B = "$W\b3" }
New-Item -ItemType Directory -Force "$B\src","$B\obj","$B\bin","$B\logs","$B\run" | Out-Null
"BUILD_DIR=$B"
Copy-Item "$Snap\tree\*.asm","$Snap\tree\*.inc","$Snap\tree\*.cpp" "$B\src" -Force
Copy-Item "$NewSrc\*" "$B\src" -Force
Get-ChildItem "$NewSrc" | % { "NEW {0} {1}" -f (Get-FileHash $_.FullName).Hash, $_.Name }
function Run-Captured([string]$exe, [string]$args1, [string]$cwd, [string]$tag, [int]$timeoutMs = 120000) {
  $out = "$B\run\$tag.stdout.txt"; $err = "$B\run\$tag.stderr.txt"
  $sp = @{ FilePath=$exe; WorkingDirectory=$cwd; NoNewWindow=$true; PassThru=$true; RedirectStandardOutput=$out; RedirectStandardError=$err }
  if ($args1) { $sp.ArgumentList = $args1 }
  $p = Start-Process @sp; $null = $p.Handle
  if (-not $p.WaitForExit($timeoutMs)) { try { $p.Kill() } catch {}; $code='TIMEOUT' } else { $p.WaitForExit(); $code = $p.ExitCode }
  $hex = if ($code -is [int]) { '0x{0:X8}' -f $code } else { $code }
  "=== RUN $tag exit=$code ($hex)"
  Get-Content $out; $e = Get-Content $err; if ($e) { "--- stderr:"; $e }
  Set-Content "$B\run\$tag.exit.txt" "$code $hex"
}
$Manifest35 = @("rgie_core","rgie_utf8","rgie_tokenizer","rgie_morphology","rgie_syntax","rgie_semantics","rgie_intent","rgie_entities","rgie_relations","rgie_context","rgie_graph","rgie_retrieval","rgie_association","rgie_vector","rgie_logic","rgie_inference","rgie_deduction","rgie_induction","rgie_abduction","rgie_math","rgie_constraints","rgie_planner","rgie_search","rgie_probability","rgie_candidates","rgie_rank","rgie_contradiction","rgie_evidence","rgie_verify","rgie_correct","rgie_grammar","rgie_generate","rgie_stream","rgie_confidence","rgie_abi")
$fails=@()
foreach ($m in $Manifest35 + @('rgie_abi_probe','genesis_entry','rgie_demo')) {
  & $ml64 /c /nologo /W3 /I "$B\src" /Fo "$B\obj\$m.obj" "$B\src\$m.asm" > "$B\logs\$m.asm.log" 2>&1
  if ($LASTEXITCODE -ne 0) { $fails += $m; "ASM FAIL $m"; Get-Content "$B\logs\$m.asm.log" | Select -First 25 }
}
"ASM_FAILS=$($fails.Count) [$($fails -join ',')]"
"MANIFEST_ASSEMBLED=$(@($Manifest35 | ? { Test-Path "$B\obj\$_.obj" }).Count)/35"
& $lib /nologo /OUT:"$B\bin\rgie_engine.lib" ($Manifest35 | % { "$B\obj\$_.obj" }) > "$B\logs\lib.log" 2>&1
"LIB_EXIT=$LASTEXITCODE"; Get-Content "$B\logs\lib.log"
$p2 = @('genesis_core','genesis_curriculum','genesis_exec_graph','ramf_proto') | % { "$W\p2\$_.obj" }
# symbol ownership audit across everything that goes into rgie.exe
$sym=@{}; $dup=@()
foreach ($o in @("$B\obj\genesis_entry.obj","$B\obj\rgie_abi_probe.obj") + ($Manifest35 | % { "$B\obj\$_.obj" }) + $p2) {
  foreach ($line in (& $dumpbin /nologo /symbols $o)) { if ($line -match 'SECT[0-9A-F]+\s+\S+\s*(?:\(\))?\s+External\s+\|\s+(\S+)') { $s=$Matches[1]; $on=[IO.Path]::GetFileNameWithoutExtension($o); if ($sym.ContainsKey($s)) { $dup += "$s ($($sym[$s]) & $on)" } else { $sym[$s]=$on } } } }
"UNIFIED_DEFINED_EXTERNALS=$($sym.Count) DUPLICATES=$($dup.Count)"; $dup
$sym.GetEnumerator() | Sort Name | % { "$($_.Name),$($_.Value)" } | Set-Content "$B\logs\symbol_owners.csv"
& $link /nologo /SUBSYSTEM:CONSOLE /ENTRY:EntryPoint /NODEFAULTLIB /OUT:"$B\bin\rgie.exe" /MAP:"$B\bin\rgie.map" "$B\obj\genesis_entry.obj" "$B\obj\rgie_abi_probe.obj" "$B\bin\rgie_engine.lib" $p2 kernel32.lib /LIBPATH:"$sdkUm" > "$B\logs\link_rgie_exe.log" 2>&1
"LINK_RGIE_EXE_EXIT=$LASTEXITCODE (no /FORCE)"; Get-Content "$B\logs\link_rgie_exe.log"
if (Test-Path "$B\bin\rgie.exe") { "rgie.exe imports:"; (& $dumpbin /nologo /imports "$B\bin\rgie.exe") | Select-String '^\s+\S+\.dll|^\s+[0-9A-F]+\s+\w+$' | % { $_.Line.Trim() } }
cmd /c "call `"$vcvars`" >nul 2>&1 && cd /d `"$B\bin`" && cl /nologo /O2 /W3 `"$B\src\rgie_p3_cert.c`" `"$B\obj\rgie_abi_probe.obj`" rgie_engine.lib /Fe:rgie_p3_cert.exe > `"$B\logs\cl_p3.log`" 2>&1 & cl /nologo /EHsc /O2 `"$B\src\rgie_cert_harness.cpp`" rgie_engine.lib /Fe:rgie_cert_harness.exe > `"$B\logs\cl_harness.log`" 2>&1 & cl /nologo /EHsc /O2 `"$B\src\rgie_full_cert.cpp`" rgie_engine.lib `"$B\obj\rgie_demo.obj`" /Fe:rgie_full_cert.exe > `"$B\logs\cl_full.log`" 2>&1"
"--- cl logs"; Get-Content "$B\logs\cl_p3.log","$B\logs\cl_harness.log","$B\logs\cl_full.log" | ? { $_ -notmatch '^\S+\.(c|cpp)$' }
if (Test-Path "$B\bin\rgie.exe") { Run-Captured "$B\bin\rgie.exe" $null "$B\bin" 'rgie_exe' }
if (Test-Path "$B\bin\rgie_p3_cert.exe") { Run-Captured "$B\bin\rgie_p3_cert.exe" "`"$B\run\rgie_p3_cert_results.json`"" "$B\bin" 'rgie_p3_cert' 600000
  "--- per-test detail (child runs):"
  foreach ($id in 'RGIE-01','RGIE-02','RGIE-03','RGIE-04','RGIE-05','RGIE-06','RGIE-07','RGIE-08','RGIE-09','RGIE-10','RGIE-11','RGIE-12','RGIE-13','RGIE-14','RGIE-15','SELF-01','SELF-02','SELF-03','SELF-04','SELF-05','SELF-06') { Run-Captured "$B\bin\rgie_p3_cert.exe" "--one $id" "$B\bin" "p3_$id" 30000 } }
if (Test-Path "$B\bin\rgie_cert_harness.exe") { Run-Captured "$B\bin\rgie_cert_harness.exe" $null "$B\bin" 'rgie_cert_harness_fixed' }
if (Test-Path "$B\bin\rgie_full_cert.exe") { Run-Captured "$B\bin\rgie_full_cert.exe" $null "$B\bin" 'rgie_full_cert_fixed' }
"--- artifact hashes"
Get-ChildItem "$B\bin" -File | ? { $_.Extension -in '.exe','.lib' } | % { "{0}  {1,8}  {2}" -f (Get-FileHash $_.FullName).Hash, $_.Length, $_.Name }
"BUILD3_DONE"
