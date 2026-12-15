#requires -Version 7.0
[CmdletBinding()]
param(
 [string]$RepoRoot='F:\RawrXD',
 [string]$OutputRoot='G:\RawrXD_OMNI121',
 [ValidateSet('Deterministic','Event','Adaptive','Random')][string]$Mode='Deterministic',
 [ValidateRange(1,120)][int]$Stride=37,
 [ValidateRange(0,120)][int]$Offset=0,
 [ValidateRange(1,1000000)][int]$Steps=121,
 [switch]$Continuous,[switch]$Persist,[switch]$Reset,
 [string]$EventFile='', [string]$FeedbackFile='',
 [ValidateRange(0,60000)][int]$DelayMs=100
)
Set-StrictMode -Version Latest
$ErrorActionPreference='Stop'
if($Stride % 11 -eq 0){throw 'Stride must be coprime to 121.'}
$RepoRoot=(Resolve-Path -LiteralPath $RepoRoot).Path
$OutputRoot=[IO.Path]::GetFullPath($OutputRoot)
if($OutputRoot -eq $RepoRoot -or $OutputRoot.StartsWith($RepoRoot+[IO.Path]::DirectorySeparatorChar,[StringComparison]::OrdinalIgnoreCase)){throw 'Use an output directory outside the source tree.'}
[IO.Directory]::CreateDirectory($OutputRoot)|Out-Null
$lock=[IO.File]::Open((Join-Path $OutputRoot 'writer.lock'),'OpenOrCreate','ReadWrite','None')
try {
$domains=@('Deep2','Beaconism','REAP','ROM','REAPSELF','Vulkan','Memory','MoE','SSM','Attention','IDE_API')
$patterns=@('Executor|QueuedDot|EndBatchImpl','Beaconism|Prefetch|Residency|Admission','Reap|ExpertPrun','RomPhysicalBackend|LogicalRange','PackageReader|DecodeEntropy|decodeInto','vkQueueSubmit|vkWaitForFences|DispatchGemv','VRAMAllocation|AcquireLease|ReleaseLease','DispatchMoeTopKDevice|moeGate|moeDown','SsmSelectiveScan|forwardLayerGpuSSM|Conv1d','OpAttention|KVCache|RoPE','EmitToken|generateStream|Backpressure')
$strategies=@('Discovery','ReverseEngineering','Scaffold','Stub','Simulation','Reference','Native','Integration','Optimization','Verification','Evolution')
$statePath=Join-Path $OutputRoot 'state.json'
function Save-Json($Path,$Value){$tmp="$Path.tmp"; ConvertTo-Json -InputObject $Value -Depth 30 | Set-Content -LiteralPath $tmp -Encoding utf8; [IO.File]::Move($tmp,$Path,$true)}
$state=@{cursor=0L;seen=@();persistentEvents=@{};eventIds=@{};cycle=0L}
if($Persist -and !$Reset -and (Test-Path -LiteralPath $statePath)){$state=Get-Content -LiteralPath $statePath -Raw|ConvertFrom-Json -AsHashtable}
$LASTEXITCODE=0
$commit=(& git -C $RepoRoot rev-parse HEAD | Select-Object -First 1); if($LASTEXITCODE -ne 0){throw 'git rev-parse failed'}
$files=@(& git -C $RepoRoot ls-files -- src include kernels shaders tools tests | Where-Object {$_ -match '\.(cpp|c|cc|h|hpp|comp|glsl|asm|ps1)$'})
$index=@{}
foreach($d in 0..10){$index[$domains[$d]]=[Collections.Generic.List[object]]::new()}
foreach($f in $files){$p=Join-Path $RepoRoot $f;if(!(Test-Path -LiteralPath $p -PathType Leaf)){continue};$line=0;foreach($s in [IO.File]::ReadLines($p)){$line++;foreach($d in 0..10){if($s -match $patterns[$d]){$index[$domains[$d]].Add(@{file=$f;line=$line;text=$s.Trim()})}}}}
$matrix=@(foreach($d in 0..10){foreach($s in 0..10){@{id=$d*11+$s;domain=$domains[$d];strategy=$strategies[$s]}}})
Save-Json (Join-Path $OutputRoot 'matrix.json') $matrix
Save-Json (Join-Path $OutputRoot 'source-index.json') $index
$sessionEvents=@{};$sessionIds=@{}
function Read-Events {
 if(!$EventFile -or !(Test-Path -LiteralPath $EventFile)){return}
 foreach($e in @(Get-Content -LiteralPath $EventFile -Raw|ConvertFrom-Json -AsHashtable)){
  if(!$e.id -or $e.domain -notin $domains -or $e.strategy -notin $strategies){throw 'Invalid event: require id, domain, strategy'}
  if($state.eventIds.Contains($e.id) -or $sessionIds.Contains($e.id)){continue}
  $cell=[array]::IndexOf($domains,$e.domain)*11+[array]::IndexOf($strategies,$e.strategy)
  $record=@{cell=$cell;priority=[double]$e.priority;remaining=[int]$e.count}
  if($record.remaining -lt 1){throw 'Event count must be positive'}
  if($e.persistent -and $Persist){$state.persistentEvents[$e.id]=$record;$state.eventIds[$e.id]=$true}else{$sessionEvents[$e.id]=$record;$sessionIds[$e.id]=$true}
 }
}
function Select-Cell {
 $available=@(0..120|Where-Object {$_ -notin $state.seen})
 if(!$available.Count){$state.seen=@();$state.cycle++;$available=@(0..120)}
 $base=@(0..120|ForEach-Object {($Stride*$_+$Offset+$state.cycle)%121}|Where-Object {$_ -in $available})
 if($Mode -eq 'Random'){return ($available|Get-Random)}
 if($Mode -in @('Event','Adaptive')){
  $events=@(foreach($map in @($state.persistentEvents,$sessionEvents)){foreach($key in $map.Keys){$r=$map[$key];if($r.remaining -gt 0 -and $r.cell -in $available){[pscustomobject]@{key=$key;map=$map;record=$r;priority=$r.priority}}}})
  if($events.Count){$pick=$events|Sort-Object @{Expression='priority';Descending=$true},key|Select-Object -First 1;$pick.record.remaining--;return $pick.record.cell}
 }
 if($Mode -eq 'Adaptive' -and $FeedbackFile -and (Test-Path -LiteralPath $FeedbackFile)){
  $fb=@(Get-Content -LiteralPath $FeedbackFile -Raw|ConvertFrom-Json -AsHashtable)
  $best=@($fb|Where-Object {$_.cell -in $available -and $_.commit -eq $commit -and $_.measured -eq $true -and $_.blocking_us -ge 0}|Sort-Object @{Expression='blocking_us';Descending=$true},cell)
  if($best.Count){return [int]$best[0].cell}
 }
 return [int]$base[0]
}
function Invoke-Reference([long]$Rows,[long]$Tile,[long]$StrideBytes){
 $result=@(for($first=0L;$first -lt $Rows;$first+=$Tile){$n=[Math]::Min($Tile,$Rows-$first);@{first=$first;rows=$n;weightOffset=$first*$StrideBytes;outputOffset=$first*4;bytes=$n*$StrideBytes}})
 return $result
}
$i=0
while($Continuous -or $i -lt $Steps){
 Read-Events
 $id=Select-Cell;$c=$matrix[$id];$state.seen+=@($id);$state.cursor++;$i++
 $dir=Join-Path $OutputRoot ('cycle-{0:D8}/step-{1:D12}-{2:D3}' -f $state.cycle,$state.cursor,$id+1)
 [IO.Directory]::CreateDirectory($dir)|Out-Null
 $hits=@($index[$c.domain].ToArray())
 $receipt=@{schema='rawrxd.omni121.v1';cell=$id;domain=$c.domain;strategy=$c.strategy;commit=$commit;mode=$Mode;sourceHits=$hits.Count;status='GENERATED';productionVerified=$false;sourceModified=$false}
 $contract=@{domain=$c.domain;strategy=$c.strategy;inputs=@('request identity','tensor identity','device identity','dependency tickets','memory budget');outputs=@('completion ticket','ownership receipt','timing evidence');invariants=@('no silent fallback','no stale buffers','bounded allocations','independent request state');sourceCandidates=@($hits|Select-Object -First 40)}
 Save-Json (Join-Path $dir 'contract.json') $contract
 switch($c.strategy){
 'Discovery' {Save-Json (Join-Path $dir 'findings.json') $hits}
 'ReverseEngineering' {Save-Json (Join-Path $dir 'boundary-map.json') @{candidates=$hits;status='LEXICAL_ONLY';required=@('call graph','ownership','critical path','runtime trace')}}
 'Scaffold' { @'
param([hashtable]$Context)
throw [System.NotImplementedException]::new('Bind authoritative backend before use')
'@ | Set-Content -LiteralPath (Join-Path $dir 'scaffold.ps1') }
 'Stub' { @'
param([hashtable]$Context)
[pscustomobject]@{status='NOT_IMPLEMENTED';productionVerified=$false;output=$null}
'@ | Set-Content -LiteralPath (Join-Path $dir 'stub.ps1') }
 'Simulation' { $tiles=Invoke-Reference 200064 4096 2520;Save-Json (Join-Path $dir 'simulation.json') @{synthetic=$true;tiles=$tiles;rows=200064;bytes=504161280;productionVerified=$false} }
 'Reference' { $tiles=Invoke-Reference 200064 4096 2520;Save-Json (Join-Path $dir 'reference.json') @{kind='tile_geometry_only';tiles=$tiles;productionVerified=$false} }
 'Verification' {Save-Json (Join-Path $dir 'verification.json') @{status='UNVERIFIED';required=@('actual executable','model hash','full vector parity','runtime timings','no silent fallback')}}
 default {Save-Json (Join-Path $dir 'implementation-plan.json') @{status='IMPLEMENTATION_REQUIRED';strategy=$c.strategy;steps=@('inspect authoritative source candidates','bind existing backend','implement domain-specific behavior','build serially','measure before and after','verify parity');automaticPatch=$false}}
 }
 Save-Json (Join-Path $dir 'receipt.json') $receipt
 if($Persist){Save-Json $statePath $state}
 Write-Host ('OMNI-{0:D3} {1}/{2} GENERATED' -f ($id+1),$c.domain,$c.strategy)
 if($DelayMs){Start-Sleep -Milliseconds $DelayMs}
}
} finally {$lock.Dispose()}
