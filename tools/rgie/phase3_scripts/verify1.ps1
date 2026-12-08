param([string]$Snap = 'F:\rawrxd_rgie_alt_snapshot_20261207_183432')
$ErrorActionPreference = 'Continue'
$ts = Get-Date -Format yyyyMMdd_HHmmss
$W = "F:\rawrxd_rgie_alt_verify_$ts"
New-Item -ItemType Directory -Force "$W\src","$W\obj","$W\logs","$W\p2","$W\run","$W\cmp" | Out-Null
"WORKDIR=$W"
# ---------- toolchain ----------
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
$vs = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$msvcVer = (Get-Content "$vs\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt").Trim()
$bin = "$vs\VC\Tools\MSVC\$msvcVer\bin\Hostx64\x64"
$ml64="$bin\ml64.exe"; $lib="$bin\lib.exe"; $link="$bin\link.exe"; $dumpbin="$bin\dumpbin.exe"
$vcvars = "$vs\VC\Auxiliary\Build\vcvars64.bat"
$sdkRoot = "${env:ProgramFiles(x86)}\Windows Kits\10\Lib"
$sdkVer = (Get-ChildItem $sdkRoot -Directory | ? { Test-Path "$($_.FullName)\um\x64\kernel32.lib" } | Sort Name -Desc | Select -First 1).Name
$sdkUm = "$sdkRoot\$sdkVer\um\x64"
"VS=$vs"; "MSVC=$msvcVer"; "SDK=$sdkVer"
(& $ml64 2>&1 | Select -First 1)
$tool = [ordered]@{ vs=$vs; msvc=$msvcVer; sdk=$sdkVer; ml64=$ml64 }
$tool | ConvertTo-Json | Set-Content "$W\toolchain.json"
# ---------- copy frozen sources from snapshot ----------
Copy-Item "$Snap\tree\*.asm","$Snap\tree\*.inc","$Snap\tree\*.cpp" "$W\src"
$Manifest35 = @("rgie_core","rgie_utf8","rgie_tokenizer","rgie_morphology","rgie_syntax","rgie_semantics","rgie_intent","rgie_entities","rgie_relations","rgie_context","rgie_graph","rgie_retrieval","rgie_association","rgie_vector","rgie_logic","rgie_inference","rgie_deduction","rgie_induction","rgie_abduction","rgie_math","rgie_constraints","rgie_planner","rgie_search","rgie_probability","rgie_candidates","rgie_rank","rgie_contradiction","rgie_evidence","rgie_verify","rgie_correct","rgie_grammar","rgie_generate","rgie_stream","rgie_confidence","rgie_abi")
$Extra = @("rgie_demo","rgie_houdini_streamer","rgie_scanout_hardware_specs","genesis_entry")
$asmRes = @()
foreach ($m in $Manifest35 + $Extra) {
  $o = "$W\obj\$m.obj"; $lg = "$W\logs\$m.asm.log"
  & $ml64 /c /nologo /W3 /I "$W\src" /Fo $o "$W\src\$m.asm" > $lg 2>&1
  $ec = $LASTEXITCODE
  $warn = @(Select-String -Path $lg -Pattern 'warning|error' | % { $_.Line.Trim() })
  $asmRes += [pscustomobject]@{ module=$m; in_manifest=($Manifest35 -contains $m); exit=$ec; obj=(Test-Path $o); src_lines=(Get-Content "$W\src\$m.asm").Count; diag=($warn -join ' | ') }
}
$asmRes | Format-Table -Auto | Out-String -Width 300
$asmRes | ConvertTo-Json | Set-Content "$W\assembly_results.json"
$ok35 = @($asmRes | ? { $_.in_manifest -and $_.exit -eq 0 -and $_.obj }).Count
"ASSEMBLED_MANIFEST=$ok35/35"
# ---------- rebuild lib ----------
$objs = $Manifest35 | % { "$W\obj\$_.obj" }
& $lib /nologo /OUT:"$W\obj\rgie_engine_rebuilt.lib" $objs > "$W\logs\lib.log" 2>&1
"LIB_EXIT=$LASTEXITCODE"; Get-Content "$W\logs\lib.log"
# ---------- hash all candidate libs ----------
$claimed = '77CAC6BBAB10BBDB652E9AF28ECD567B424EC575C6B2F012AE6C46331AE60FE2'
$libs = @(Get-ChildItem "$Snap\tree" -Recurse -Filter rgie_engine.lib) + @(Get-Item "$W\obj\rgie_engine_rebuilt.lib")
$libRows = foreach ($l in $libs) { $h=(Get-FileHash $l.FullName).Hash; [pscustomobject]@{ hash=$h; match_claim=($h -eq $claimed); len=$l.Length; mtime=$l.LastWriteTime.ToString('s'); path=$l.FullName.Replace($Snap,'<snap>') } }
$libRows | Format-Table -Auto | Out-String -Width 300
# ---------- compare code bytes of claimed lib members vs rebuilt objs ----------
$claimLib = ($libRows | ? match_claim | Select -First 1).path
if ($claimLib) {
  $cl = $claimLib.Replace('<snap>',$Snap)
  New-Item -ItemType Directory -Force "$W\cmp\claimed" | Out-Null
  $members = & $lib /nologo /LIST $cl
  "CLAIMED_LIB_MEMBERS=$(@($members).Count)"
  $diffs=@()
  foreach ($mem in $members) {
    $n = [IO.Path]::GetFileNameWithoutExtension($mem)
    & $lib /nologo /EXTRACT:$mem /OUT:"$W\cmp\claimed\$n.obj" $cl | Out-Null
    $a = (& $dumpbin /nologo /disasm /rawdata:none "$W\cmp\claimed\$n.obj") | Select -Skip 4
    $b = (& $dumpbin /nologo /disasm /rawdata:none "$W\obj\$n.obj") | Select -Skip 4
    $same = -not (Compare-Object $a $b)
    $diffs += [pscustomobject]@{ member=$n; code_identical_to_rebuild=$same }
  }
  $diffs | ? { -not $_.code_identical_to_rebuild } | Format-Table -Auto | Out-String
  "CODE_IDENTICAL=$(@($diffs | ? code_identical_to_rebuild).Count)/$(@($diffs).Count)"
} else { "CLAIMED_HASH_NOT_FOUND_IN_ANY_LIB" }
# ---------- symbol audit ----------
$symRows=@()
Get-ChildItem "$W\obj\*.obj" | % {
  $on=$_.BaseName
  foreach ($line in (& $dumpbin /nologo /symbols $_.FullName)) {
    if ($line -match 'SECT[0-9A-F]+\s+\S+\s*(?:\(\))?\s+External\s+\|\s+(\S+)') { $symRows += [pscustomobject]@{sym=$Matches[1]; obj=$on; kind='DEF'} }
    elseif ($line -match 'UNDEF\s+\S+\s*(?:\(\))?\s+External\s+\|\s+(\S+)') { $symRows += [pscustomobject]@{sym=$Matches[1]; obj=$on; kind='UNDEF'} }
  }
}
$symRows | Export-Csv "$W\symbols_rgie.csv" -NoTypeInformation
"RGIE_DUP_DEFS:"; $symRows | ? kind -eq 'DEF' | Group sym | ? Count -gt 1 | % { "  $($_.Name): $(($_.Group.obj) -join ',')" }
$defs = @($symRows | ? kind -eq 'DEF' | % sym)
"RGIE_UNRESOLVED_WITHIN_RGIE:"; $symRows | ? { $_.kind -eq 'UNDEF' -and $defs -notcontains $_.sym } | Group sym | % { "  $($_.Name) <- $(($_.Group.obj) -join ',')" }
# ---------- git provenance of the 34 short modules (read-only) ----------
"GIT_HEAD=" + (git -C F:\rawrxd rev-parse HEAD 2>&1)
"GIT_BRANCH=" + (git -C F:\rawrxd rev-parse --abbrev-ref HEAD 2>&1)
$gitRows = foreach ($m in $Manifest35) {
  $cur = (Get-Content "$W\src\$m.asm" -Raw) -replace "`r",'' 
  $head = (git -C F:\rawrxd show "HEAD:src/asm/rgie/$m.asm" 2>$null) -join "`n"
  $inHead = [bool]$head
  [pscustomobject]@{ module=$m; tracked_in_HEAD=$inHead; equals_HEAD=($inHead -and ($cur.Trim() -eq $head.Trim())); head_len=$head.Length; cur_len=$cur.Length }
}
$gitRows | Format-Table -Auto | Out-String -Width 200
"git log for rgie dir:"; git -C F:\rawrxd log -5 --format='%h %ad %s' --date=iso -- src/asm/rgie 2>&1
"git status rgie (short):"; git -C F:\rawrxd status --short -- src/asm/rgie 2>&1 | Select -First 60
# ---------- RGIE-xx / SELF-xx definitions anywhere? ----------
"SEARCH SELF-01/RGIE-01 (tracked+untracked, excluding vault/work):"
git -C F:\rawrxd grep -n -I --untracked -e 'SELF-01' -e 'RGIE-01' -- ':!*.log' 2>&1 | Select -First 40
"SEARCH_DONE"
