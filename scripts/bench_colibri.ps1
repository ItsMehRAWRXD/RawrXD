#requires -Version 5.1
<#
.SYNOPSIS
  Benchmarks the Colibri backend through its OpenAI-compatible server.
  Real model, real tokens, no synthetic result.
#>
[CmdletBinding()]
param(
    [string]$Coli = 'F:\rawrxd\3rdparty\colibri\c\coli.cmd',
    [int]$MaxTokens = 128,
    [string]$Prompt = 'Count from 1 to 120, one number per line.'
)
$ErrorActionPreference = 'Stop'

$server = Start-Process -FilePath $Coli -ArgumentList @('serve','--model','G:\ColibriModels\qwen36-35b') -PassThru -WindowStyle Hidden
try {
    $ready = $false
    for ($i = 0; $i -lt 120; $i++) {
        try {
            $models = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/v1/models' -TimeoutSec 3
            if ($models.data -and $models.data.Count -gt 0) { $ready = $true; break }
        } catch { }
        Start-Sleep -Seconds 2
    }
    if (-not $ready) { throw 'colibri server did not become ready' }

    $model = $models.data[0].id
    $body = @{
        model     = $model
        messages  = @(@{ role = 'user'; content = $Prompt })
        stream    = $false
        max_tokens = $MaxTokens
    } | ConvertTo-Json -Depth 6

    $warm = @{ model = $model; messages = @(@{ role='user'; content='warmup' }); stream=$false; max_tokens=8 } | ConvertTo-Json -Depth 6
    Invoke-RestMethod -Uri 'http://127.0.0.1:8000/v1/chat/completions' -Method Post -Body $warm -ContentType 'application/json' -TimeoutSec 300 | Out-Null

    $sw = [System.Diagnostics.Stopwatch]::StartNew()
    $response = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/v1/chat/completions' `
        -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 300
    $sw.Stop()

    $text = $response.choices[0].message.content
    $tokens = $response.usage.completion_tokens
    $seconds = [Math]::Max(0.001, $sw.Elapsed.TotalSeconds)
    $tps = [Math]::Round($tokens / $seconds, 2)

    $dir = 'F:\rawrxd\evidence'
    $receipt = Join-Path $dir 'colibri_bench.txt'
    @(
        "MODEL=$model"
        "TOKENS=$tokens"
        "SECONDS=$([Math]::Round($seconds,3))"
        "TPS=$tps"
        "RESPONSE=$text"
        "OVERALL=PASS"
    ) | Set-Content -LiteralPath $receipt -Encoding UTF8

    Write-Host "MODEL=$model TOKENS=$tokens TPS=$tps"
    Get-Content $receipt
}
finally {
    try { & $Coli stop 2>$null | Out-Null } catch { }
    if (-not $server.HasExited) { $server.Kill() }
}