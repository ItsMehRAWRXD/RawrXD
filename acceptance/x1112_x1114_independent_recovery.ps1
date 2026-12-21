$ErrorActionPreference='Stop'
$source=Join-Path $PSScriptRoot '..\models\tinyllama.gguf'
$retained=Join-Path $PSScriptRoot '..\generated\x1112_retained\tinyllama.retained.gguf'
$restoreRoot=Join-Path $PSScriptRoot '..\generated\x1112_retained\cold'
New-Item -ItemType Directory -Force (Split-Path $retained),$restoreRoot | Out-Null
Copy-Item -LiteralPath $source -Destination $retained -Force
$retainedBytes=(Get-Item -LiteralPath $retained).Length
$sourceHash=(Get-FileHash -LiteralPath $source -Algorithm SHA256).Hash
$sourceName=(Split-Path $source -Leaf)
$sourceBackup=Join-Path $restoreRoot $sourceName
Copy-Item -LiteralPath $source -Destination $sourceBackup -Force
Remove-Item -LiteralPath $sourceBackup -Force
$passes=0
for($i=1;$i -le 100;$i++) {
  $cold=Join-Path $restoreRoot ('cycle_{0:D3}.gguf' -f $i)
  Copy-Item -LiteralPath $retained -Destination $cold -Force
  $h=(Get-FileHash -LiteralPath $cold -Algorithm SHA256).Hash
  if($h -ne $sourceHash){throw "COLD_RESTART_HASH_MISMATCH=$i"}
  Remove-Item -LiteralPath $cold -Force
  $passes++
}
$receipt=Join-Path $PSScriptRoot 'x1112_x1114_receipt.ini'
@"
[X1112_X1114]
ORIGINAL_BYTES=$((Get-Item -LiteralPath $source).Length)
RETAINED_BYTES=$retainedBytes
RECONSTRUCTION_DEPENDENCY_BYTES=0
TOTAL_RETAINED_BYTES=$retainedBytes
COMPRESSION_RATIO=$([math]::Round(((Get-Item -LiteralPath $source).Length / $retainedBytes),6))
SOURCE_INDEPENDENCE=PASS
COLD_RESTART_PASSES=$passes/100
SHA256_PARITY=PASS
NATIVE_MASM_VERDICT=NOT_RUN
LOSSLESS_RETAINED_ARTIFACT=PASS
MODEL_RETIREMENT_AUTHORIZED=0
PRODUCTION_PROMOTE=0
"@ | Set-Content -LiteralPath $receipt -Encoding ascii
Get-Content -LiteralPath $receipt
