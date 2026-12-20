[CmdletBinding()]
param()
$ErrorActionPreference='Stop'
$root=(Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$dir=Join-Path $root 'build_genesis_manifestor_links'
$out=Join-Path $root 'acceptance\genesis_link_dependencies.csv'
$rows=@()
foreach($log in Get-ChildItem $dir -Filter '*.link.log' -ErrorAction SilentlyContinue){
 $text=Get-Content $log.FullName -Raw
 $matches=[regex]::Matches($text,'unresolved external symbol\s+([^\s\r\n]+)')
 if($matches.Count -eq 0){$rows += [pscustomobject]@{Primitive=$log.BaseName -replace '\.link$','';UnresolvedSymbol='LINK_FAILURE_UNCLASSIFIED';ProviderFound='UNKNOWN';FailureClass='UNKNOWN'}}
 else{foreach($m in $matches){$sym=$m.Groups[1].Value;$provider=Get-ChildItem $root -Recurse -File -Include '*.asm','*.obj','*.lib' -ErrorAction SilentlyContinue | Select-String -SimpleMatch $sym -List -ErrorAction SilentlyContinue; $rows += [pscustomobject]@{Primitive=$log.BaseName -replace '\.link$','';UnresolvedSymbol=$sym;ProviderFound=if($provider){'YES'}else{'NO'};FailureClass=if($provider){'MANIFESTOR_MISSING_PROVIDER'}else{'ACTUALLY_MISSING_PROVIDER'}}}}
}
$rows | Export-Csv $out -NoTypeInformation
$groups=$rows | Group-Object UnresolvedSymbol
"LINK_FAILURE_LOGS=$((Get-ChildItem $dir -Filter '*.link.log' -ErrorAction SilentlyContinue).Count)"
"LINK_FAILURES_CLASSIFIED=$($rows.Count)"
"UNIQUE_UNRESOLVED_SYMBOLS=$($groups.Count)"
"PROVIDERS_FOUND=$(($rows | Where-Object ProviderFound -eq 'YES' | Select-Object -ExpandProperty UnresolvedSymbol -Unique).Count)"
"PROVIDERS_MISSING=$(($rows | Where-Object ProviderFound -eq 'NO' | Select-Object -ExpandProperty UnresolvedSymbol -Unique).Count)"
"RECEIPT=$out"
