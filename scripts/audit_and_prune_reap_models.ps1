param(
    [string]$ModelDumpExe = "F:\rawrxd\tools\gguf_meta_dump.exe",
    [string]$ReportDir    = "F:\rawrxd\evidence\reap_ollama_audit_$(Get-Date -Format 'yyyyMMdd_HHmmss')",
    [switch]$DeleteBroken
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $ReportDir | Out-Null

# Target all REAP-pruned models from ollama list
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

    # 1. Extract Modelfile to locate GGUF blob path & inspect TEMPLATE
    $modelfile = (& ollama show $model --modelfile 2>&1) -join "`n"
    $modelfile | Set-Content (Join-Path $ReportDir "$safeName.modelfile.txt") -Encoding UTF8

    $blobPath = $null
    if ($modelfile -match '(?m)^FROM\s+(.+)$') {
        $blobPath = $matches[1].Trim().Trim('"')
    }
    $hasTemplate = ($modelfile -match '(?m)^TEMPLATE\s+')

    # 2. Run modeldump.exe on the backing GGUF blob before any deletion
    $dumpLog = Join-Path $ReportDir "$safeName.modeldump.txt"
    $anomaliesFound = $false
    if ($blobPath -and (Test-Path $blobPath) -and (Test-Path $ModelDumpExe)) {
        & $ModelDumpExe /HEADERS /MOE /ROUTER /ANOMALIES $blobPath *> $dumpLog
        $dumpText = Get-Content $dumpLog -Raw
        if ($dumpText -match "\[ANOMALY\]|\[ERROR\]|MISMATCH|DEAD") {
            $anomaliesFound = $true
        }
    } else {
        "Blob or modeldump.exe missing: blob=$blobPath, exe=$ModelDumpExe" | Set-Content $dumpLog -Encoding UTF8
    }

    # 3. Live coherence & responsiveness test (30s timeout)
    $job = Start-Job -ScriptBlock {
        param($m)
        "What is 2 + 2? Reply with just the single digit." | ollama run $m --nowordwrap 2>&1
    } -ArgumentList $model

    $completed = Wait-Job $job -Timeout 30
    $response = ""
    $status = "PASS"
    $reason = ""

    if (-not $completed) {
        Stop-Job $job
        Remove-Job $job -Force
        $status = "FAIL_HANG"
        $reason = "Timed out after 30s with no response"
    } else {
        $response = ((Receive-Job $job) -join " ").Trim()
        Remove-Job $job -Force
        if ([string]::IsNullOrWhiteSpace($response)) {
            $status = "FAIL_EMPTY"
            $reason = "Returned empty output"
        } elseif ($response -notmatch '\b4\b' -or $response -match '([!?.])\1{5,}|(.)\2{12,}') {
            $status = "FAIL_INCOHERENT"
            $reason = "Incoherent or repetitive output: $($response.Substring(0, [Math]::Min(120, $response.Length)))"
        }
    }

    Write-Host "[$status] $model | template=$hasTemplate | anomalies=$anomaliesFound | $reason" -ForegroundColor $(if ($status -eq "PASS") { "Green" } else { "Red" })

    $entry = [ordered]@{
        model           = $model
        status          = $status
        reason          = $reason
        has_template    = $hasTemplate
        dump_anomalies  = $anomaliesFound
        blob_path       = $blobPath
        dump_log        = $dumpLog
        sample_response = $response
        deleted         = $false
    }

    # 4. Delete broken non-template models only when -DeleteBroken is explicitly passed
    if ($status -ne "PASS" -and $DeleteBroken) {
        Write-Host "Deleting broken model: $model" -ForegroundColor Yellow
        & ollama rm $model
        if ($LASTEXITCODE -eq 0) { $entry.deleted = $true }
    }

    $summary += $entry
}

$jsonOut = Join-Path $ReportDir "reap_ollama_audit_summary.json"
$summary | ConvertTo-Json -Depth 5 | Set-Content $jsonOut -Encoding UTF8
Write-Host "`nAudit complete. Full dumps & summary saved to: $jsonOut" -ForegroundColor Cyan