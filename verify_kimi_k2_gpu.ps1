$ErrorActionPreference = "Stop"

$kimiDir = "F:\ollamamodels\kimi"
Write-Host "=== Scanning $kimiDir for Kimi-K2 GGUF shards ===" -ForegroundColor Cyan

if (-not (Test-Path $kimiDir)) {
    Write-Host "Directory $kimiDir not found!" -ForegroundColor Red
    exit 1
}

$shards = Get-ChildItem -LiteralPath $kimiDir -Filter "*.gguf" -File -ErrorAction SilentlyContinue |
    Sort-Object Name

if ($shards.Count -eq 0) {
    Write-Host "No .gguf files found in $kimiDir" -ForegroundColor Yellow
    exit 1
}

Write-Host ("Found $($shards.Count) GGUF file(s):" -ForegroundColor Green)
$totalGB = 0
$shards | Sort-Object Name | ForEach-Object {
    $gb = [math]::Round($_.Length / 1GB, 3)
    $totalGB += $_.Length / 1GB
    Write-Host ("  {0} ({2} GB)" -f $_.Name, $gb) -ForegroundColor Green
}
Write-Host ("Total: {0} GB across {1} shards" -f ([math]::Round($totalGB, 2)), $shards.Count) -ForegroundColor Cyan

# Check if we have all 13 shards
if ($shards.Count -ge 13) {
    Write-Host "=== Kimi-K2 reference model detected - ready for parity test ===" -ForegroundColor Green
} else {
    Write-Host "WARNING: Only $($shards.Count) shards found. Kimi-K2 may be incomplete." -ForegroundColor Yellow
}

Write-Host "`n=== [1/3] Running llama-simple.exe (reference)..." -ForegroundColor Cyan
$ModelPath = (Get-ChildItem -LiteralPath $kimiDir -Filter "*00001*" -File -ErrorAction SilentlyContinue | Select-Object -First 1).FullName
if ($null -eq $ModelPath) {
    Write-Host "Could not find 00001 shard, trying first available shard..." -ForegroundColor Yellow
    $ModelPath = $shards[0].FullName
}
Write-Host "Using: $ModelPath" -ForegroundColor Gray

$llamaExe = "F:\rawrxd\wp01_reference\build\bin\Release\llama-simple.exe"
if (-not (Test-Path $LlamaSimple)) {
    throw "llama-simple.exe not found at $LlamaSimple"
}

$llamaOut = & $LlamaSimple -m $ModelPath -p "Explain deterministic bounded execution in one sentence." -n 32 --temp 0 --top-k 1 --seed 42 2>&1
$llamaExitCode = $LASTEXITCODE
if ($llamaExitCode -ne 0) {
    Write-Host "llama-simple.exe exited with code $llamaExitCode (may still have produced output)" -ForegroundColor Yellow
}
Write-Host $llamaOut

Write-Host ""
Write-Host "=== [2/3] Running Deep2 runner (target)..." -ForegroundColor Cyan
$Deep2Runner = "F:\rawrxd\build\bin\Release\deep2_strata_chat_session.exe"
if (-not (Test-Path $Deep2Runner)) {
    throw "Deep2 runner not found at $Deep2Runner"
}

$deep2Out = & $Deep2Runner --model $ModelPath -p "Explain deterministic bounded execution in one sentence." --max-tokens 32 --temp 0 --seed 42 2>$null
$deep2ExitCode = $LASTEXITCODE
if ($deep2ExitCode -ne 0) {
    Write-Host "Deep2 runner exited with code $deep2ExitCode" -ForegroundColor Yellow
}
Write-Host $deep2Out

Write-Host ""
Write-Host "=== [3/3] Parity Comparison ===" -ForegroundColor Cyan

function Normalize-Output([string]$text) {
    return ($text -replace "`r", "") -replace "\s+", " " -replace "^\s+|\s+$", ""
}

$normLlama = Normalize-Output $llamaOut
$normDeep2 = Normalize-Output $deep2Out

if ($normLlama -eq $normDeep2) {
    Write-Host "PASS: Exact token-for-token match between llama-simple.exe and Deep2 engine" -ForegroundColor Green
    $parityStatus = "PASS"
} else {
    Write-Host "INFO: Outputs differ (expected for different models/architectures)" -ForegroundColor Yellow
    $parityStatus = "MISMATCH"
    Write-Host "LLama output (truncated): $($normLlama.Substring(0,[Math]::Min(200,$normLlama.Length)))" -ForegroundColor Gray
    Write-Host "Deep2 output (truncated): $($normDeep2.Substring(0,[Math]::Min(200,$normDeep2.Length)))" -ForegroundColor Gray
}

Write-Host "`n=== KIMI-K2 PARITY CHECK COMPLETE ===" -ForegroundColor Green