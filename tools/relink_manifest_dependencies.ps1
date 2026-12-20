param([string]$Root='F:\rawrxd',[string]$ExecutionRoot='F:\rawrxd\generated\genesis225-execution')
$ErrorActionPreference='Stop'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$k32='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
$providers=@{
  'GB_RestoreBytes'=(Join-Path $Root 'generated\batch01_obj\B004_rollback.obj')
  'Genesis_RamfV4Load'=(Join-Path $Root 'build\gate1_baseline\objs\genesis_ramf_v4.obj')
}
$affected=@{}
Get-ChildItem $ExecutionRoot -Recurse -Filter link.log -File | ForEach-Object { $id=$_.Directory.Name; foreach($sym in $providers.Keys){if(Select-String -LiteralPath $_.FullName -SimpleMatch $sym -Quiet){$affected[$id]=$sym}}}
$pass=0; $fail=0; $receipt=[System.Collections.Generic.List[string]]::new(); $receipt.Add('[SUMMARY]'); $receipt.Add("RELINK_ATTEMPTED=$($affected.Count)")
foreach($id in $affected.Keys){$obj=Join-Path $ExecutionRoot "$id\$id.obj"; $out=Join-Path $ExecutionRoot "$id\$id.relinked.dll"; $log=Join-Path $ExecutionRoot "$id\relink.log"; & $link /nologo /dll /noentry "/out:$out" $obj $providers[$affected[$id]] $k32 *> $log; if($LASTEXITCODE -eq 0){$pass++;$receipt.Add("$id=PASS")}else{$fail++;$receipt.Add("$id=FAIL");$receipt.Add("$id.BLOCKER=UNRESOLVED_DEPENDENCY")}}
$receipt.Add("RELINK_PASS=$pass/$($affected.Count)"); $receipt.Add("RELINK_FAIL=$fail/$($affected.Count)"); $receipt.Add('PRODUCTION_PROMOTE=0'); Set-Content (Join-Path $ExecutionRoot 'dependency_relink.ini') $receipt -Encoding UTF8
"RELINK_ATTEMPTED=$($affected.Count)"; "RELINK_PASS=$pass/$($affected.Count)"; "RELINK_FAIL=$fail/$($affected.Count)"
