param([string]$ExecutionRoot='F:\rawrxd\generated\genesis225-execution',[string]$Stage='F:\rawrxd\generated\downloads_stage')
$ErrorActionPreference='Stop'
$records=@{}
Get-ChildItem $ExecutionRoot -Recurse -Filter link.log -File | ForEach-Object {
  $id=$_.Directory.Name
  $symbols=Select-String -LiteralPath $_.FullName -Pattern 'unresolved external symbol ([^ ]+)' | ForEach-Object { $_.Matches[0].Groups[1].Value }
  foreach($s in ($symbols|Sort-Object -Unique)){ if(!$records.ContainsKey($s)){$records[$s]=[System.Collections.Generic.HashSet[string]]::new()}; [void]$records[$s].Add($id) }
}
$out=Join-Path $ExecutionRoot 'link_dependency_clusters.ini'; $lines=[System.Collections.Generic.List[string]]::new(); $lines.Add('[SUMMARY]'); $lines.Add("LINK_LOGS=$((Get-ChildItem $ExecutionRoot -Recurse -Filter link.log -File).Count)"); $lines.Add("UNIQUE_UNRESOLVED_SYMBOLS=$($records.Count)")
$n=0; foreach($s in ($records.Keys|Sort-Object)){ $n++; $provider=Get-ChildItem $Stage -Recurse -Include *.asm,*.inc -File | Select-String -SimpleMatch "PUBLIC $s" -List | Select-Object -First 1; $lines.Add("[SYMBOL_$n]"); $lines.Add("UNRESOLVED_SYMBOL=$s"); $lines.Add("AFFECTED_PRIMITIVES=$($records[$s].Count)"); $lines.Add("PROVIDER_FOUND=$([bool]$provider)"); $lines.Add("PROVIDER_PATH=$($provider.Path)"); $lines.Add('PROVIDER_ASSEMBLES=UNMEASURED'); $lines.Add('MANIFESTOR_INCLUDED_PROVIDER=NO'); $lines.Add('FAILURE_CLASS=DEPENDENCY_RESOLUTION'); $lines.Add('') }
Set-Content $out $lines -Encoding UTF8
"LINK_LOGS=$((Get-ChildItem $ExecutionRoot -Recurse -Filter link.log -File).Count)"; "UNIQUE_UNRESOLVED_SYMBOLS=$($records.Count)"; "OUTPUT=$out"
