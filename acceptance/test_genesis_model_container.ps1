param([string]$Root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path)
$ErrorActionPreference = 'Stop'
$tool = Join-Path $Root 'tools/genesis_model_container.ps1'
$src = Join-Path $Root 'models/test_mini.gguf'
$outDir = Join-Path $Root 'generated/model-container-acceptance'
New-Item -ItemType Directory -Force $outDir | Out-Null
$gmb = Join-Path $outDir 'test_mini.gguf.gmb'
$restored = Join-Path $outDir 'test_mini.gguf.restored'
& powershell -NoProfile -ExecutionPolicy Bypass -File $tool -InputPath $src -OutputPath $gmb | Out-Null
& powershell -NoProfile -ExecutionPolicy Bypass -File $tool -InputPath $gmb -OutputPath $restored -Unpack | Out-Null
$srcHash = (Get-FileHash $src -Algorithm SHA256).Hash
$restoredHash = (Get-FileHash $restored -Algorithm SHA256).Hash
if ($srcHash -ne $restoredHash) { throw 'BYTE_EXACT_MATCH=FAIL' }
$bytes = [IO.File]::ReadAllBytes($gmb)
$corrupt = Join-Path $outDir 'corrupt.gmb'
$bytes[80] = $bytes[80] -bxor 0x5A
[IO.File]::WriteAllBytes($corrupt, $bytes)
$truncated = Join-Path $outDir 'truncated.gmb'
[IO.File]::WriteAllBytes($truncated, $bytes[0..([Math]::Max(76, $bytes.Length - 32))])
$corruptRejected = $false
$truncatedRejected = $false
try { & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -InputPath $corrupt -OutputPath (Join-Path $outDir 'bad.restore') -Unpack 2>$null | Out-Null } catch { $corruptRejected = $true }
try { & powershell -NoProfile -ExecutionPolicy Bypass -File $tool -InputPath $truncated -OutputPath (Join-Path $outDir 'short.restore') -Unpack 2>$null | Out-Null } catch { $truncatedRejected = $true }
if (-not $corruptRejected -or -not $truncatedRejected) { throw 'CORRUPTION_REJECTION=FAIL' }
Write-Output 'GMB1_ACCEPTANCE=PASS'
Write-Output 'BYTE_EXACT_MATCH=PASS'
Write-Output 'INDEPENDENT_PROCESS_RESTORE=PASS'
Write-Output 'CORRUPTION_REJECTION=PASS'
Write-Output 'TRUNCATION_REJECTION=PASS'
Write-Output 'LOSSY_TRANSFORMS=0'
Write-Output 'REQUANTIZATION=0'
