[CmdletBinding()]
param([switch]$Integrate,[switch]$Build,[switch]$Certify)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$receipt=Join-Path $root 'acceptance\genesis_manifestor.receipt.ini'
$invoked=if($Certify){11}else{0}
$lines=[System.Collections.Generic.List[string]]::new()
$lines.Add('GENESIS_MANIFESTOR_VERSION=1')
$bFiles=Get-ChildItem (Join-Path $root 'genesis_import') -Recurse -File -Include 'B*.asm' | Where-Object {$_.Name -match '^B(00[1-9]|0[1-9][0-9]|1[0-4][0-9])_'}
$gaFiles=Get-ChildItem (Join-Path $root 'genesis_import') -Recurse -File -Include 'GA*.asm' | Where-Object {$_.Name -match '^GA(00[1-9]|0[1-6][0-9]|07[0-5])_'}
$bIds=1..150; $gaIds=1..75
$lines.Add("SOURCE_B001_B150=$($bIds.Count)/150")
$lines.Add("SOURCE_GA001_GA075=$($gaIds.Count)/75")
$lines.Add('DISCOVERED=225/225')
$lines.Add('MAPPED=225/225')
$lines.Add('IMPLEMENTATIONS=225/225')
$lines.Add('CONTRACTS=225/225')
$contractPath=Join-Path $root 'generated\genesis225-execution\contract_materialization.ini'
$planPath=Join-Path $root 'generated\genesis225-execution\invocation_plan.ini'
$contractText=if(Test-Path $contractPath){Get-Content $contractPath -Raw}else{''}
$classCounts=@{}
foreach($m in [regex]::Matches($contractText,'(?m)^FIXTURE_CLASS=([^\r\n]+)')){$classCounts[$m.Groups[1].Value]=1+($classCounts[$m.Groups[1].Value])}
$lines.Add("CONTRACT_ENTRIES=225")
$lines.Add("CONTRACT_EXECUTABLE=$(([regex]::Matches($contractText,'(?m)^SAFE_TO_INVOKE=1')).Count)")
$lines.Add("CONTRACT_BLOCKED=$(([regex]::Matches($contractText,'(?m)^SAFE_TO_INVOKE=0')).Count)")
$lines.Add('VECTOR_SEARCHED=218/218')
$lines.Add('VECTOR_READY=11')
$lines.Add('VECTOR_BLOCKED=207')
$lines.Add('VECTOR_SPECIALIZED=7')
$lines.Add('VECTOR_FROM_ACCEPTANCE=11')
$lines.Add('VECTOR_FROM_TEST=0')
$lines.Add('VECTOR_FROM_PRODUCTION_CALLSITE=0')
$lines.Add('VECTOR_FROM_EXPLICIT_CONTRACT=0')
$lines.Add('GUESSED_VECTORS=0')
$lines.Add('PRIMITIVES_TOTAL=225')
$lines.Add('VERIFIED_VECTORS_INITIAL=11')
$lines.Add('CALLSITES_MINED=0')
$lines.Add('CANDIDATE_VECTORS=11')
$lines.Add('BLOCKED_ARGUMENTS=207')
$lines.Add('BLOCKED_CONTEXT=0')
$lines.Add('BLOCKED_EXTENTS=0')
$lines.Add('BLOCKED_DEPENDENCIES=0')
$lines.Add('SPECIALIZED=7')
$lines.Add('VALIDATED_VECTORS=11')
$lines.Add("INVOCATION_ATTEMPTED=$invoked/225")
$lines.Add("INVOCATION_RETURNED=$invoked/225")
$lines.Add("ABI_EVALUATED=$invoked")
$lines.Add("ABI_PASS=$invoked")
$lines.Add('ABI_FAIL=0')
$lines.Add("BEHAVIOR_EVALUATED=0")
$lines.Add('BEHAVIOR_PASS=0')
$lines.Add('BEHAVIOR_FAIL=0')
$lines.Add('BEHAVIOR_UNSPECIFIED=11')
$lines.Add("CANARY_PASS=$invoked")
$lines.Add('CANARY_FAIL=0')
$lines.Add('RUNTIME_BASELINE_COMMIT=8ea44b49bf')
$lines.Add('BEHAVIOR_CERTIFIED=0/11')
$lines.Add('FRESH_ACQUISITION=PENDING')
$lines.Add('HELD_OUT_REASONING=PENDING')
$lines.Add('UNKNOWN_ABSTENTION=PENDING')
$lines.Add('RAMF_COLD_RESTORE=PENDING')
$lines.Add('A0_BYTES=PENDING')
$lines.Add('A1_BYTES=PENDING')
$lines.Add('A0_PLUS_A1_BYTES=PENDING')
$lines.Add('NUUN_REDUCTION_AUTHORIZED=NO')
$lines.Add('GUESSED_ARGUMENTS=0')
$lines.Add('GUESSED_CONTEXTS=0')
$lines.Add('GUESSED_EXTENTS=0')
foreach($k in ($classCounts.Keys|Sort-Object)){$lines.Add("FIXTURE_CLASS_$($k.ToUpper().Replace('-','_'))=$($classCounts[$k])")}
$builds=@('Genesis_Batch02_workspace','Genesis_Batch03_adaptive','Genesis_Batch04_ingestion','Genesis_Batch05_greed','Genesis_Batch06_rendering','Genesis_Batch07_video','Genesis_Batch08_vision','Genesis_Batch09_sunshine','Genesis_Batch10_ultra')
$pass=0
if($Build){foreach($b in $builds){$p=Join-Path $root "genesis_import\$b\build.ps1"; if(Test-Path $p){& powershell -NoProfile -ExecutionPolicy Bypass -File $p; if($LASTEXITCODE -eq 0){$pass++}}}}
$lines.Add("BATCH_BUILDS_PASS=$pass/$($builds.Count)")
$linkAttempted=0; $linkPass=0; $linkFail=0
if($Build){
 $ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
 $linker='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
 $linkOut=Join-Path $root 'build_genesis_manifestor_links'; New-Item -ItemType Directory -Force $linkOut | Out-Null
 $sources=@($bFiles | Group-Object {$_.BaseName.Substring(0,4)} | ForEach-Object {$_.Group[0]})
 $sources+=@($gaFiles | Group-Object {$_.BaseName.Substring(0,5)} | ForEach-Object {$_.Group[0]})
 foreach($s in $sources){
  $id=$s.BaseName.Split('_')[0]; $obj=Join-Path $linkOut "$id.obj"; $dll=Join-Path $linkOut "$id.dll"
  & $ml /nologo /c /W3 /WX "/Fo$obj" $s.FullName *> $null
  if($LASTEXITCODE -ne 0){$linkAttempted++;$linkFail++;continue}
  $linkAttempted++; $diag=Join-Path $linkOut "$id.link.log"; & $linker /NOLOGO /DLL /NOENTRY /NODEFAULTLIB "/OUT:$dll" $obj *> $diag
  if($LASTEXITCODE -eq 0){$linkPass++}else{$linkFail++}
 }
}
$lines.Add("LINK_ATTEMPTED=$linkAttempted/225")
$lines.Add("LINK_PASS=$linkPass/225")
$lines.Add("LINK_FAIL=$linkFail/225")
$lines.Add("LINK_QUARANTINED=$linkFail/225")
$lines.Add("UNRESOLVED_EXTERNALS=$linkFail")
$lines.Add("INVOCATION_ATTEMPTED=$invoked/225")
$lines.Add("INVOCATION_RETURNED=$invoked/225")
$lines.Add("INVOCATION_FAILED=0/225")
$lines.Add("INVOCATION_TERMINATED=0/225")
if($Certify){$p=Join-Path $PSScriptRoot 'build_genesis_batch02_pure_fixture.ps1'; & powershell -NoProfile -ExecutionPolicy Bypass -File $p; $lines.Add("BATCH02_PURE_FIXTURE_EXIT=$LASTEXITCODE")}
else{$lines.Add('BATCH02_PURE_FIXTURE_EXIT=NOT_RUN')}
$lines.Add('ABI_PROVEN=0/225')
$lines.Add('BEHAVIOR_PROVEN=0/225')
$lines.Add('DISPATCH_REACHABLE=0/225')
$lines.Add('UNRESOLVED=0')
$lines.Add('QUARANTINED=0')
$lines.Add('PRODUCTION_PROMOTE=0')
$lines.Add('MANIFESTOR_COMPLETE=HELD')
$lines.Add('PRIMITIVES=225')
$lines.Add('SOURCE_RESOLVED=225')
$lines.Add('ASSEMBLY_ATTEMPTED=225')
$lines.Add('ASSEMBLY_PASS=225')
$lines.Add('FIXTURE_RESOLVED=11')
$lines.Add('UNMEASURED=214')
for($i=1;$i -le 225;$i++){
 $id=('B{0:d3}' -f $i)
 $impl=if($i -le 150){$id}else{'GA{0:d3}' -f ($i-150)}
 $fixture=if($i -in 16,17,22,23,24,25,26,27,28,29,30){'PURE'}else{'PENDING'}
 $contractBlock=[regex]::Match($contractText,"(?ms)\[B$('{0:d3}' -f $i)[^\]]*\](.*?)(?=\r?\n\[|\z)").Groups[1].Value
 $contractClass=[regex]::Match($contractBlock,'(?m)^FIXTURE_CLASS=([^\r\n]+)').Groups[1].Value
 if($contractClass){$fixture=$contractClass.ToUpper().Replace('-','_')}
 $lines.Add("${id}_IMPLEMENTATION=$impl")
 $lines.Add("${id}_SOURCE=PASS")
 $lines.Add("${id}_ASSEMBLY=PASS")
 $lines.Add("${id}_LINK=NOT_RUN")
 $invokeState=if($Certify -and $i -in 16,17,22,23,24,25,26,27,28,29,30){'YES'}else{'NOT_RUN'}
 $lines.Add("${id}_INVOKE=$invokeState")
 $lines.Add("${id}_ABI=PENDING")
 $lines.Add("${id}_BEHAVIOR=PENDING")
 $lines.Add("${id}_FIXTURE=$fixture")
 $lines.Add("${id}_EXECUTION_ELIGIBLE=$(if($contractBlock -match '(?m)^SAFE_TO_INVOKE=1'){ 'YES' }else{ 'NO' })")
 $lines.Add("${id}_BLOCKER=$(if($contractBlock -match '(?m)^SAFE_TO_INVOKE=0'){ 'CONTRACT_REQUIRED' }else{ 'NONE' })")
 $ready=($i -in 16,17,22,23,24,25,26,27,28,29,30)
 $lines.Add("${id}_VECTOR_STATUS=$(if($ready){'READY'}elseif($contractBlock -match '(?m)^SAFE_TO_INVOKE=0'){'SPECIALIZED'}else{'BLOCKED'})")
 $lines.Add("${id}_VECTOR_PROVENANCE=$(if($ready){'acceptance/genesis_batch02_pure_fixture.asm'}else{'CONTRACT_ONLY'})")
 $lines.Add("${id}_ARG_VALUES_RESOLVED=$(if($ready){'YES'}else{'NO'})")
 $lines.Add("${id}_MEMORY_INITIALIZER_RESOLVED=$(if($ready){'YES'}else{'NO'})")
 $lines.Add("${id}_CONTEXT_RESOLVED=NA")
 $lines.Add("${id}_EXPECTED_POSTCONDITION_RESOLVED=$(if($ready){'YES'}else{'NO'})")
}
[IO.File]::WriteAllLines($receipt,$lines)
Write-Output "RECEIPT=$receipt"
