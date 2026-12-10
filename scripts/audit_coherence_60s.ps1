param(
    [string]$ReportDir    = "F:\rawrxd\evidence\reap_ollama_audit_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [switch]$DeleteBroken
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

# All REAP models
$reapModels = @(
    "reap-reduced:latest",
    "kimi-k2-reap-q3k-template-test:latest",
    "kimi-k2-reap-q3k-experimental:latest",
    "kimi-k2-reap-merged-8:latest",
    "kimi-k2-reap-merged-v5:latest",
    "qwen3next-reap128-1m:latest",
    "qwen3next-reap128-fixed:latest",
    "reap16-laguna-poolside:latest",
    "reap16-laguna-corrected:latest",
    "qwen3next-reap128:latest",
    "qwen3next-reap16:latest",
    "ctx64k-reap16-nemotron-3_5_latest:latest",
    "ctx64k-reap16-glm-4_7-flash_latest:latest",
    "reap16-laguna-s-2_1:latest",
    "reap16-ornith-1_5:latest",
    "reap16-nemotron-3_5:latest",
    "reap16-glm-4_7-flash:latest",
    "reap16-qwen3_6-35b:latest"
)

$summary = @()

foreach ($model in $reapModels) {
    $safeName = $model -replace '[^a-zA-Z0-9._-]', '_'
    Write-Host "`n=== Auditing $model ===" -ForegroundColor Cyan

    # Extract Modelfile to inspect TEMPLATE
    $modelfile = (& ollama show $model --modelfile 2>&1) -join "`n"
    $modelfile | Set-Content (Join-Path $ReportDir "$safeName.modelfile.txt") -Encoding UTF8
    $hasTemplate = ($modelfile -match '(?m)^TEMPLATE\s+')

    # Live coherence test (60s timeout to capture actual output or crash)
    $job = Start-Job -ScriptBlock {
        param($m)
        "What is 2 + 2? Reply with just the single digit." | ollama run $m --nowordwrap 2>&1
    } -ArgumentList $model

    $completed = Wait-Job $job -Timeout 60
    $response = ""
    $status = "PASS"
    $reason = ""

    if (-not $completed) {
        Stop-Job $job
        Remove-Job $job -Force
        $status = "FAIL_HANG"
        $reason = "Timed out after 60s with no response"
    } else {
        $response = ((Receive-Job $job) -join " ").Trim()
        Remove-Job $job -Force
        if ([string]::IsNullOrWhiteSpace($response)) {
            $status = "FAIL_EMPTY"
            $reason = "Returned empty output"
        } elseif ($response -notmatch '\b4\b' -or $response -match '([!?.])\1{5,}|(.)\2{12,}') {
            $status = "FAIL_INCOHERENT"
            $reason = "Incoherent or repetitive output: $($response.Substring(0, [Math]::Min(200, $response.Length)))"
        } elseif ($response -match 'exit status 0xe06d7363|llama-server process has terminated|Internal Server Error') {
            $status = "FAIL_CRASH"
            $reason = "Model crashed ollama server (C++ exception)"
        }
    }

    Write-Host "[$status] $model | template=$hasTemplate | $reason" -ForegroundColor $(if ($status -eq "PASS") { "Green" } else { "Red" })

    $entry = [ordered]@{
        model           = $model
        status          = $status
        reason          = $reason
        has_template    = $hasTemplate
        sample_response = $response
        deleted         = $false
    }

    if ($status -ne "PASS" -and $DeleteBroken) {
        Write-Host "Deleting broken model: $model" -ForegroundColor Yellow
        & ollama rm $model
        if ($LASTEXITCODE -eq 0) { $entry.deleted = $true }
    }

    $summary += $entry
}

$jsonOut = Join-Path $ReportDir "reap_ollama_audit_summary.json"
$summary | ConvertTo-Json -Depth 5 | Set-Content $jsonOut -Encoding UTF8
Write-Host "`nAudit complete. Summary saved to: $jsonOut" -ForegroundColor Cyan