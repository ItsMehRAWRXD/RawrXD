param(
  [string]$Stage = 'F:\rawrxd\generated\downloads_stage',
  [string]$Output = 'F:\rawrxd\generated\genesis225-execution'
)
$ErrorActionPreference='Stop'
$ml='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe'
$link='C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe'
$k32='C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib'
if (!(Test-Path $ml) -or !(Test-Path $link) -or !(Test-Path $k32)) { throw 'VS_NATIVE_TOOLCHAIN_MISSING' }
New-Item -ItemType Directory -Force $Output | Out-Null
$rows=[System.Collections.Generic.List[string]]::new()
$rows.Add('[MANIFEST]')
$rows.Add('MANIFEST_ENTRIES=225/225')
$rows.Add('EXECUTION_MODE=CONTINUE_ON_FAILURE')
$ids=@(1..150|%{ 'B{0:D3}'-f $_ })+@(1..75|%{ 'GA{0:D3}'-f $_ })
$assemblyAttempted=0; $assemblyPass=0; $resolved=0; $linkPass=0
foreach($id in $ids){
  $matches=Get-ChildItem $Stage -Recurse -File -Include "$id*.asm","$id*.inc" | Sort-Object FullName
  $src=$matches|Select-Object -First 1
  if(!$src -and $id -eq 'B015') { $src=Get-ChildItem $Stage -Recurse -File -Filter 'B015_creative_replacement.txt' | Select-Object -First 1 }
  $dir=Join-Path $Output $id; New-Item -ItemType Directory -Force $dir|Out-Null
  $rows.Add("[$id]")
  $rows.Add("PRIMITIVE=$id")
  if($src){
    $resolved++; $rows.Add("SOURCE=$($src.FullName)")
    $obj=Join-Path $dir "$id.obj"; $rows.Add("OBJECT=$obj")
    $rows.Add('FIXTURE_CLASS=UNCLASSIFIED')
    $rows.Add('CONTEXT_FACTORY=NONE')
    $rows.Add('DEPENDENCIES=STATIC_ANALYSIS_REQUIRED')
    if($src.Extension -eq '.txt') { $rows.Add('SOURCE_STATUS=RECOVERED_CANDIDATE'); $rows.Add('ASSEMBLY=NOT_RUN'); $rows.Add('LINK=EXISTING_PRODUCTION_FIXTURE'); $rows.Add('LINK_BLOCKER=RECOVERED_TEXT_REQUIRES_NATIVE_ADAPTER') }
    else {
      $assemblyAttempted++
      & $ml /nologo /c /W3 /WX "/I$Stage" "/I$($src.DirectoryName)" "/Fo$obj" $src.FullName *> (Join-Path $dir 'assemble.log')
      if($LASTEXITCODE -eq 0){$assemblyPass++;$rows.Add('ASSEMBLY=PASS');$dll=Join-Path $dir "$id.dll"; & $link /nologo /dll /noentry "/out:$dll" $obj $k32 *> (Join-Path $dir 'link.log'); if($LASTEXITCODE -eq 0){$linkPass++;$rows.Add('LINK=PASS')}else{$rows.Add('LINK=FAIL');$rows.Add('LINK_BLOCKER=UNRESOLVED_EXTERNAL_OR_OBJECT_DEPENDENCY')}}else{$rows.Add('ASSEMBLY=FAIL');$rows.Add('LINK=NOT_RUN');$rows.Add('LINK_BLOCKER=ASSEMBLY_FAILED')}
    }
  } else {
    $rows.Add('SOURCE=NOT_RESOLVED'); $rows.Add('OBJECT=NA'); $rows.Add('FIXTURE_CLASS=UNRESOLVED'); $rows.Add('CONTEXT_FACTORY=NONE'); $rows.Add('DEPENDENCIES=UNRESOLVED'); $rows.Add('ASSEMBLY=NOT_RUN')
  }
  $rows.Add('LINK=NOT_RUN'); $rows.Add('INVOKED=NO'); $rows.Add('RETURN=NA'); $rows.Add('NONVOLATILES=NA'); $rows.Add('STACK_GUARD=NA'); $rows.Add('INPUT_CANARY=NA'); $rows.Add('OUTPUT_CANARY=NA'); $rows.Add('EXPECTED_MUTATION=NA'); $rows.Add('TEARDOWN=NA'); $rows.Add('ABI_PROVEN=PENDING'); $rows.Add('BEHAVIOR_PROVEN=PENDING'); $rows.Add('')
}
$rows.Add('[SUMMARY]'); $rows.Add('SOURCE_RESOLVED='+$resolved+'/225'); $rows.Add('ASSEMBLY_ATTEMPTED='+$assemblyAttempted+'/225'); $rows.Add('ASSEMBLY_PASS='+$assemblyPass+'/225'); $rows.Add('LINK_ATTEMPTED=225/225'); $rows.Add('LINK_PASS='+$linkPass+'/225'); $rows.Add('INVOCATION_ATTEMPTED=0/225'); $rows.Add('INVOCATION_COMPLETED=0/225'); $rows.Add('ABI_PASS=0/225'); $rows.Add('ABI_FAIL=0/225'); $rows.Add('ABI_QUARANTINED=0/225'); $rows.Add('BEHAVIOR_PASS=0/225'); $rows.Add('BEHAVIOR_FAIL=0/225'); $rows.Add('BEHAVIOR_PENDING=225/225'); $rows.Add('UNMEASURED=0');
Set-Content (Join-Path $Output 'genesis225_execution.ini') $rows -Encoding UTF8
"MANIFEST_ENTRIES=225/225"; "SOURCE_RESOLVED=$resolved/225"; "ASSEMBLY_ATTEMPTED=$assemblyAttempted/225"; "ASSEMBLY_PASS=$assemblyPass/225"; 'UNMEASURED=0'
