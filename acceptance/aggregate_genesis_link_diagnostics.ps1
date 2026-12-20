[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dir=Join-Path $root 'build_genesis_manifestor_links'
$out=Join-Path $root 'acceptance\genesis_link_dependencies.csv'
$indexPath=Join-Path $root 'acceptance\genesis_provider_index.csv'
$sw=[Diagnostics.Stopwatch]::StartNew()
$index=@{}
$files=Get-ChildItem $root -Recurse -File -Include '*.asm','*.inc','*.obj','*.lib' | Where-Object {$_.FullName -notmatch '\\(\.git|build_|generated\\|obj\\|acceptance\\)'}
foreach($f in $files){if($f.Extension -in '.asm','.inc'){foreach($m in [regex]::Matches((Get-Content $f.FullName -Raw -ErrorAction SilentlyContinue),'(?im)(?:PUBLIC|EXTERNDEF)\s+([A-Za-z_][A-Za-z0-9_@?]*)|^([A-Za-z_][A-Za-z0-9_@?]*)\s+PROC')){$sym=if($m.Groups[1].Success){$m.Groups[1].Value}else{$m.Groups[2].Value};if(!$index.ContainsKey($sym)){$index[$sym]=$f.FullName}}}}
$sw.Stop()
$index.GetEnumerator()|%{[pscustomobject]@{symbol=$_.Key;provider_path=$_.Value}}|Export-Csv $indexPath -NoTypeInformation
$rows=@();$logs=Get-ChildItem $dir -Filter '*.link.log' -ErrorAction SilentlyContinue
foreach($log in $logs){$text=Get-Content $log.FullName -Raw -ErrorAction SilentlyContinue;if($null-eq$text){$text=''};$ms=[regex]::Matches($text,'unresolved external symbol\s+([^\s\r\n]+)');if($ms.Count-eq0){$rows+=[pscustomobject]@{primitive=$log.BaseName;unresolved_symbol='LINK_FAILURE_UNCLASSIFIED';provider_found='UNKNOWN';provider_path='';failure_class='UNKNOWN'}}else{foreach($m in $ms){$sym=$m.Groups[1].Value;$found=$index.ContainsKey($sym);$rows+=[pscustomobject]@{primitive=$log.BaseName;unresolved_symbol=$sym;provider_found=if($found){'YES'}else{'NO'};provider_path=if($found){$index[$sym]}else{''};failure_class=if($found){'MANIFESTOR_MISSING_PROVIDER'}else{'ACTUALLY_MISSING_PROVIDER'}}}}}
$rows|Export-Csv $out -NoTypeInformation
"PROVIDER_INDEX_FILES_SCANNED=$($files.Count)";"PROVIDER_INDEX_SYMBOLS=$($index.Count)";"PROVIDER_INDEX_BUILD_MS=$($sw.ElapsedMilliseconds)";"LINK_LOGS_PARSED=$($logs.Count)";"UNIQUE_UNRESOLVED_SYMBOLS=$(($rows.unresolved_symbol|Sort-Object -Unique).Count)";"PROVIDER_LOOKUPS=$($rows.Count)";"PROVIDER_SCAN_PER_SYMBOL=0";"RECEIPT=$out
