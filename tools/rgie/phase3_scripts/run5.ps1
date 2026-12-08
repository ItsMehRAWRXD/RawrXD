param([string]$W='F:\rawrxd_rgie_alt_verify_20261207_183906', [string]$B='F:\rawrxd\src\asm\rgie\phase3_verified_20261207_185203', [string]$New='C:\Users\Garrett\rgie_alt_xfer\new')
$ErrorActionPreference='Continue'
$t = Get-Content "$W\toolchain.json" | ConvertFrom-Json; $bin=Split-Path $t.ml64; $link="$bin\link.exe"; $sdkUm="${env:ProgramFiles(x86)}\Windows Kits\10\Lib\$($t.sdk)\um\x64"
Copy-Item "$New\genesis_entry.asm" "$B\src\genesis_entry.asm" -Force
& $t.ml64 /c /nologo /W3 /Fo "$B\obj\genesis_entry.obj" "$B\src\genesis_entry.asm" > "$B\logs\genesis_entry.asm.log" 2>&1; "ASM_ENTRY_EXIT=$LASTEXITCODE"; Get-Content "$B\logs\genesis_entry.asm.log" | Select -Skip 1
$p2 = @('genesis_core','genesis_curriculum','genesis_exec_graph','ramf_proto') | % { "$W\p2\$_.obj" }
& $link /nologo /SUBSYSTEM:CONSOLE /ENTRY:EntryPoint /NODEFAULTLIB /OUT:"$B\bin\rgie.exe" /MAP:"$B\bin\rgie.map" "$B\obj\genesis_entry.obj" "$B\obj\rgie_abi_probe.obj" "$B\bin\rgie_engine.lib" $p2 kernel32.lib /LIBPATH:"$sdkUm" > "$B\logs\link_rgie_exe.log" 2>&1
"LINK_RGIE_EXE_EXIT=$LASTEXITCODE (no /FORCE)"; Get-Content "$B\logs\link_rgie_exe.log"
"rgie.exe SHA256=" + (Get-FileHash "$B\bin\rgie.exe").Hash
foreach ($sec in '1','2','3','4','') {
  $tag = if ($sec) { "rgie_exe_sec$sec" } else { 'rgie_exe_all' }
  $out="$B\run\$tag.stdout.txt"; $err="$B\run\$tag.stderr.txt"
  $sp=@{FilePath="$B\bin\rgie.exe"; WorkingDirectory="$B\bin"; NoNewWindow=$true; PassThru=$true; RedirectStandardOutput=$out; RedirectStandardError=$err}
  if ($sec) { $sp.ArgumentList=$sec }
  $p=Start-Process @sp; $null=$p.Handle
  if (-not $p.WaitForExit(45000)) { try { $p.Kill() } catch {}; $code='TIMEOUT_45s' } else { $p.WaitForExit(); $code=$p.ExitCode }
  $hex = if ($code -is [int]) { '0x{0:X8}' -f $code } else { $code }
  "=== RUN $tag exit=$code ($hex)"; Get-Content $out; Set-Content "$B\run\$tag.exit.txt" "$code $hex"
}
"=== full_cert (fixed harness) last 12 lines:"; Get-Content "$B\run\rgie_full_cert_fixed.stdout.txt" | Select -Last 12
"full_cert PASS count: " + @(Select-String -Path "$B\run\rgie_full_cert_fixed.stdout.txt" -Pattern '^\[PASS\]').Count + "  FAIL count: " + @(Select-String -Path "$B\run\rgie_full_cert_fixed.stdout.txt" -Pattern '^\[FAIL\]').Count
"=== recent crash events for rgie.exe/full_cert:"
Get-WinEvent -FilterHashtable @{LogName='Application'; Id=1000; StartTime=(Get-Date).AddMinutes(-3)} -ErrorAction SilentlyContinue | Select -First 6 | % { ($_.Message -split "`n" | Select -First 5 | % { $_.Trim() }) -join ' / ' }
"RUN5_DONE"
