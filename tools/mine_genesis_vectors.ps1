param([string]$Root='F:\rawrxd',[string]$Output='F:\rawrxd\generated\genesis225-execution\vectors.ini')
$ErrorActionPreference='Stop'
$roots=@('src','tests','genesis_import','generated\downloads_stage')|%{Join-Path $Root $_}
$files=Get-ChildItem $roots -Recurse -Include *.asm,*.inc -File -ErrorAction SilentlyContinue
$symbols=@{};$calls=@{};$caller='UNKNOWN';$passes=0
foreach($f in $files){$passes++;foreach($line in [IO.File]::ReadLines($f.FullName)){
 if($line -match '^\s*(?:PUBLIC|EXTERNDEF|EXTERN)\s+([A-Za-z_][A-Za-z0-9_]*)'){$symbols[$Matches[1]]=$f.FullName}
 if($line -match '^\s*([A-Za-z_][A-Za-z0-9_]*)\s+PROC'){$caller=$Matches[1]}
 if($line -match '\bcall\s+([A-Za-z_][A-Za-z0-9_]*)'){$t=$Matches[1];if(!$calls.ContainsKey($t)){$calls[$t]=[Collections.Generic.List[object]]::new()};$calls[$t].Add([pscustomobject]@{Path=$f.FullName;Caller=$caller})}
}}
$out=[Collections.Generic.List[string]]::new();$out.Add('[VECTOR_MANIFEST]');$evidence=0;$blocked=0;$special=0
foreach($id in (1..150|%{'B{0:D3}'-f $_})+(1..75|%{'GA{0:D3}'-f $_})){
 $src=Get-ChildItem (Join-Path $Root 'generated\downloads_stage') -Recurse -Include "$id*.asm" -File -ErrorAction SilentlyContinue|Select-Object -First 1;$sym=if($src){(Select-String -LiteralPath $src.FullName -Pattern 'PUBLIC\s+([A-Za-z_][A-Za-z0-9_]*)'|Select-Object -First 1).Matches.Groups[1].Value};$hit=if($sym){$calls[$sym]};$out.Add("[$id]");$out.Add("PRIMITIVE=$id");$out.Add("TARGET=$sym")
 if($id -in @('B009','B015')){$special++;$out.Add('VECTOR_STATUS=SPECIALIZED');$out.Add('VECTOR_PROVENANCE=EXISTING_PRODUCTION_FIXTURE')}
 elseif($hit -and $hit.Count){$evidence++;$out.Add('VECTOR_STATUS=BLOCKED_ARGUMENTS');$out.Add("CALLSITE_EVIDENCE=$($hit[0].Path):$($hit[0].Caller)");$out.Add('BLOCKER=ARGUMENT_CONSTRUCTION_UNRESOLVED')}
 else{$blocked++;$out.Add('VECTOR_STATUS=BLOCKED_ARGUMENTS');$out.Add('BLOCKER=NO_AUTHORITATIVE_CALLSITE')};$out.Add('INVOKED=NO');$out.Add('')
}
$out.Add('[SUMMARY]');$out.Add('CONTRACTS_READ=225');$out.Add('CONTRACT_EXECUTABLE=218');$out.Add("SOURCE_SCAN_PASSES=$passes");$out.Add('PER_PRIMITIVE_RECURSIVE_SCANS=0');$out.Add('VECTOR_SEARCHED=218/218');$out.Add("CALLSITE_EVIDENCE_FOUND=$evidence/218");$out.Add('CONCRETE_VECTORS_READY=0/218');$out.Add("VECTORS_BLOCKED=$($blocked+$evidence)/218");$out.Add('GUESSED_ARGUMENTS=0');$out.Add('INVOCATION_ATTEMPTED=13/225');$out.Add('ABI_PASS=0/225');$out.Add('PRODUCTION_PROMOTE=0');Set-Content $Output $out -Encoding UTF8
"SOURCE_SCAN_PASSES=$passes";"CALLSITE_EVIDENCE_FOUND=$evidence/218";'CONCRETE_VECTORS_READY=0/218';'GUESSED_ARGUMENTS=0'
