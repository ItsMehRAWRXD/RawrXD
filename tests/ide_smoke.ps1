param(
    [Parameter(Mandatory)][string]$Exe,
    [Parameter(Mandatory)][string]$WorkDir,
    [Parameter(Mandatory)][string]$Case,
    [string]$Backend = 'ollama',
    [string]$Model = '',
    [ValidateSet('pass','fail')][string]$Expect = 'pass',
    [int]$TimeoutS = 180,
    [int]$MaxTokens = 8,
    [string]$FabricBudgetMb = '',
    [string]$OllamaUrl = '',
    [string]$ChatTimeoutS = '',
    [string]$ExpectDetail = '',
    [switch]$Features,
    [switch]$RequireOllama,
    [string]$Args2 = ''
)
$ErrorActionPreference = 'Stop'
if ($Model -and $Backend -in 'deep2','fabric' -and $Expect -eq 'pass' -and -not (Test-Path $Model)) {
    "CASE=$Case RESULT=SKIP reason=model_missing $Model"
    exit 77
}
if ($RequireOllama) {
    try { $null = Invoke-RestMethod -Uri 'http://127.0.0.1:11434/api/tags' -TimeoutSec 3 }
    catch { "CASE=$Case RESULT=SKIP reason=ollama_unavailable"; exit 77 }
}
$dir = Join-Path $WorkDir $Case
if (Test-Path $dir) { Remove-Item -Recurse -Force $dir }
New-Item -ItemType Directory -Force (Join-Path $dir '.rawrxd'), (Join-Path $dir 'profile') | Out-Null
$receipt = Join-Path $dir 'receipt.txt'
$env:RAWRXD_CHAT_SMOKE_RECEIPT = $receipt
$env:RAWRXD_IDE_LOG = Join-Path $dir 'ide.log'
$env:RAWRXD_LOG_DIR = $dir
$env:RAWRXD_SMOKE_TIMEOUT_S = "$TimeoutS"
$env:RAWRXD_CHAT_MAX_TOKENS = "$MaxTokens"
$env:RAWRXD_GREEDY = '1'
$env:RAWRXD_FABRIC_BUDGET_MB = $FabricBudgetMb
$env:RAWRXD_OLLAMA_URL = $OllamaUrl
$env:RAWRXD_CHAT_TIMEOUT_S = $ChatTimeoutS
$env:RAWRXD_SMOKE_FEATURES = if ($Features) { '1' } else { '' }
$env:RAWRXD_CHAT_BACKEND = ''
$env:RAWRXD_MODEL_PATH = ''
$argList = "--chat-smoke --smoke-backend=$Backend --smoke-model=$Model --user-data-dir=$dir\profile $Args2"
$p = Start-Process -FilePath $Exe -ArgumentList $argList -WorkingDirectory $dir -PassThru `
    -RedirectStandardOutput (Join-Path $dir 'stdout.log') -RedirectStandardError (Join-Path $dir 'stderr.log')
$null = $p.Handle
if (-not $p.WaitForExit(($TimeoutS + 90) * 1000)) {
    Stop-Process -Id $p.Id -Force
    "CASE=$Case RESULT=FAIL reason=hung" | Tee-Object (Join-Path $dir 'result.txt')
    exit 1
}
$code = $p.ExitCode
$text = if (Test-Path $receipt) { Get-Content $receipt -Raw } else { '' }
$ok = if ($Expect -eq 'pass') { $code -eq 0 -and $text -match 'OVERALL=PASS' -and $text -match 'LAST_OUTCOME=1' }
      else { $code -eq 2 -and $text -match 'OVERALL=FAIL' -and $text -match 'LAST_OUTCOME=-1' }
$route = Select-String -Path (Join-Path $dir 'stderr.log') -Pattern '^\[CHAT_ROUTE\]' | Select-Object -First 1
if ($ok -and $Expect -eq 'pass') {
    $want = if ($Backend -eq 'fabric') { 'deep2' } else { $Backend }
    if (-not $route -or $route.Line -notmatch "backend=$want ") { $ok = $false }
}
if ($ok -and $Expect -eq 'pass' -and $Backend -eq 'fabric') {
    if ($text -notmatch 'FABRIC=fabric=on' -or $text -notmatch 'whole_shard_views=0') { $ok = $false }
}
if ($ok -and $Features -and ($text -notmatch 'FEATURE_AUTOCOMPLETE_CANCEL=PASS' -or $text -match 'FEATURE_\w+=FAIL')) { $ok = $false }
if ($ok -and $ExpectDetail) {
    $logs = $text + (Get-Content (Join-Path $dir 'stderr.log') -Raw)
    if ($logs -notmatch $ExpectDetail) { $ok = $false }
}
$verdict = if ($ok) { 'PASS' } else { 'FAIL' }
"CASE=$Case RESULT=$verdict expect=$Expect exit=$code route=$($route.Line)" | Tee-Object (Join-Path $dir 'result.txt')
$text
if ($ok) { exit 0 } else { exit 1 }
