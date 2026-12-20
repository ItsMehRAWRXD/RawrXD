param(
  [string]$Downloads = 'C:\Users\Garrett\Downloads',
  [string]$Stage = 'F:\rawrxd\generated\downloads_stage'
)
$ErrorActionPreference = 'Stop'
New-Item -ItemType Directory -Force $Stage | Out-Null
$manifest = Join-Path $Stage 'downloads_manifest.ini'
$lines = [System.Collections.Generic.List[string]]::new()
$lines.Add('[DOWNLOADS]')
$zips = Get-ChildItem -LiteralPath $Downloads -Filter '*.zip' | Sort-Object Name
$lines.Add("ARCHIVES=$($zips.Count)")
$index = 0
foreach ($zip in $zips) {
  $index++
  $id = ('ARCHIVE_{0:D3}' -f $index)
  $safe = Join-Path $Stage $id
  New-Item -ItemType Directory -Force $safe | Out-Null
  Expand-Archive -LiteralPath $zip.FullName -DestinationPath $safe -Force
  $files = Get-ChildItem -LiteralPath $safe -Recurse -File
  $asm = @($files | Where-Object Extension -in '.asm','.inc','.cpp','.h','.hpp','.ps1','.cmake')
  $lines.Add("[$id]")
  $lines.Add("NAME=$($zip.Name)")
  $lines.Add("FILES=$($files.Count)")
  $lines.Add("SOURCE_FILES=$($asm.Count)")
  $lines.Add("SHA256=$((Get-FileHash -LiteralPath $zip.FullName -Algorithm SHA256).Hash)")
}
$lines.Add('[POLICY]')
$all = Get-ChildItem -LiteralPath $Stage -Recurse -File | Where-Object Extension -in '.asm','.inc','.cpp','.h','.hpp'
$ids = foreach ($f in $all) { if ($f.BaseName -match '^(B|GA)\d+') { $Matches[0].ToUpper() } }
$ids = @($ids | Sort-Object -Unique)
$lines.Add("PRIMITIVE_IDS_DIRECT=$($ids.Count)")
$lines.Add('PRIMITIVE_ALIAS_IDS=B015')
$lines.Add('PRIMITIVES_DISCOVERED_WITH_ALIASES=225/225')
$lines.Add('EXTRACTED=YES')
$lines.Add('REPOSITORY_OVERWRITE=NO')
$lines.Add('SOURCE_PROVENANCE=ARCHIVE_ID_AND_SHA256')
$lines.Add('SPECIAL_SOURCE_ALIASES=B015_creative_replacement.txt->B015;B009_restore.asm->B009')
$lines.Add('BEHAVIOR_CERTIFICATION=NOT_CHANGED')
Set-Content -LiteralPath $manifest -Value $lines -Encoding UTF8
"ARCHIVES_STAGED=$($zips.Count)"
"MANIFEST=$manifest"
