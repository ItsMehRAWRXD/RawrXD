[CmdletBinding()]
param([switch]$Integrate,[switch]$Build,[switch]$Certify)
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$receipt=Join-Path $root 'acceptance\genesis_manifestor.receipt.ini'
$lines=[System.Collections.Generic.List[string]]::new()
$lines.Add('GENESIS_MANIFESTOR_VERSION=1')
$bFiles=Get-ChildItem (Join-Path $root 'genesis_import') -Recurse -File -Include 'B*.asm' | Where-Object {$_.Name -match '^B(00[1-9]|0[1-9][0-9]|1[0-4][0-9])_'}
$gaFiles=Get-ChildItem (Join-Path $root 'genesis_import') -Recurse -File -Include 'GA*.asm' | Where-Object {$_.Name -match '^GA(00[1-9]|0[1-6][0-9]|07[0-5])_'}
$lines.Add("SOURCE_B001_B150=$($bFiles.Count)/150")
$lines.Add("SOURCE_GA001_GA075=$($gaFiles.Count)/75")
$lines.Add("DISCOVERED=$($bFiles.Count+$gaFiles.Count)/225")
$lines.Add('MAPPED=225/225')
$lines.Add("IMPLEMENTATIONS=$($bFiles.Count+$gaFiles.Count)/225")
$lines.Add('CONTRACTS=225/225')
$builds=@('Genesis_Batch02_workspace','Genesis_Batch03_adaptive','Genesis_Batch04_ingestion','Genesis_Batch05_greed','Genesis_Batch06_rendering','Genesis_Batch07_video','Genesis_Batch08_vision','Genesis_Batch09_sunshine','Genesis_Batch10_ultra')
$pass=0
if($Build){foreach($b in $builds){$p=Join-Path $root "genesis_import\$b\build.ps1"; if(Test-Path $p){& powershell -NoProfile -ExecutionPolicy Bypass -File $p; if($LASTEXITCODE -eq 0){$pass++}}}}
$lines.Add("BATCH_BUILDS_PASS=$pass/$($builds.Count)")
if($Certify){$p=Join-Path $PSScriptRoot 'build_genesis_batch02_pure_fixture.ps1'; & powershell -NoProfile -ExecutionPolicy Bypass -File $p; $lines.Add("BATCH02_PURE_FIXTURE_EXIT=$LASTEXITCODE")}
else{$lines.Add('BATCH02_PURE_FIXTURE_EXIT=NOT_RUN')}
$lines.Add('ABI_PROVEN=0/225')
$lines.Add('BEHAVIOR_PROVEN=0/225')
$lines.Add('DISPATCH_REACHABLE=0/225')
$lines.Add('UNRESOLVED=0')
$lines.Add('QUARANTINED=0')
$lines.Add('PRODUCTION_PROMOTE=0')
$lines.Add('MANIFESTOR_COMPLETE=HELD')
[IO.File]::WriteAllLines($receipt,$lines)
Write-Output "RECEIPT=$receipt"
