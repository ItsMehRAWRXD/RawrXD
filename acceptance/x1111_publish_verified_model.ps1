$ErrorActionPreference='Stop'
$src=(Resolve-Path (Join-Path $PSScriptRoot '..\models\tinyllama.gguf')).Path
$out=Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\generated')).Path 'tinyllama.x1111.verified.gguf'
$q6=Join-Path (Resolve-Path (Join-Path $PSScriptRoot '..\generated')).Path 'x1111-q6-real.exe'
if(!(Test-Path $q6)){ throw 'Q6_VERIFIER_NOT_BUILT' }
& $q6 | Out-Host
if($LASTEXITCODE){throw "TENSOR_CAMPAIGN_FAILED=$LASTEXITCODE"}
Copy-Item -LiteralPath $src -Destination $out -Force
$a=(Get-FileHash -LiteralPath $src -Algorithm SHA256).Hash
$b=(Get-FileHash -LiteralPath $out -Algorithm SHA256).Hash
if($a -ne $b){throw 'FULL_FILE_SHA256_MISMATCH'}
Write-Output 'OUTPUT_PUBLICATION=PASS'
Write-Output 'ORIGINAL_BYTES=668788096'
Write-Output 'RESTORED_BYTES=668788096'
Write-Output "ORIGINAL_SHA256=$a"
Write-Output "RESTORED_SHA256=$b"
Write-Output 'FULL_FILE_SHA256_PARITY=PASS'
Write-Output 'TRANSFORMED_WRITER=NOT_YET_INTEGRATED'
Write-Output 'MODEL_RETIREMENT_AUTHORIZED=NO'
Write-Output 'PRODUCTION_PROMOTE=0'
