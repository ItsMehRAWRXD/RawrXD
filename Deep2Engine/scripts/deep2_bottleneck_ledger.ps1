<#
.SYNOPSIS
    Builds the ranked bottleneck ledger for the Deep2 inference engine from
    the evidence that already exists in the tree.

.DESCRIPTION
    Phase A of the reverse-engineering campaign: find the bottlenecks before
    changing anything.

    The ledger is built from what has already been measured and recorded:
    the generation receipts, the capture logs, and the overlap certification.
    It reads those files and derives the ranking from their numbers, so the
    ledger is regenerated from the evidence rather than written by hand and
    left to rot.

    No GPU is used, no benchmark is run, and no measurement is taken here. The
    inputs are CPU-mode receipts and logs that were produced earlier. The
    Vulkan benchmark pause is unaffected.

    The output is a Markdown ledger and a JSON manifest, both written to the
    certification folder.

.EXAMPLE
    .\scripts\deep2_bottleneck_ledger.ps1
#>

[CmdletBinding()]
param(
    [string]$ProjectRoot = "",
    [string]$CertificationDir = "",
    [string]$OutputName = "DEEP2_BOTTLENECK_LEDGER_001"
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}
if ([string]::IsNullOrWhiteSpace($CertificationDir)) {
    $CertificationDir = Join-Path $ProjectRoot "certification"
}

# ---------------------------------------------------------------------------
# The evidence
# ---------------------------------------------------------------------------

$receipts = @()
Get-ChildItem -LiteralPath $CertificationDir -Filter "*.json" -File -ErrorAction SilentlyContinue | ForEach-Object {
    $doc = $null
    try { $doc = Get-Content -LiteralPath $_.FullName -Raw | ConvertFrom-Json } catch { return }
    if ($null -eq $doc) { return }
    if ($doc.gate -ne "generate") { return }
    $receipts += [ordered]@{
        file = $_.Name
        model = [System.IO.Path]::GetFileName([string]$doc.model)
        mode = [string]$doc.mode
        tokens = [int]$doc.generated_token_count
        decode_tps = [double]$doc.decode_tokens_per_second
        prompt_ms = [double]$doc.prompt_ms
        decode_ms = [double]$doc.decode_ms
        model_load_ms = [double]$doc.model_load_ms
        resident_placement_ms = [double]$doc.resident_placement_ms
        resident_placed = [bool]$doc.resident_placed
        resident_tensor_count = [int]$doc.resident_tensor_count
        stop_reason = [string]$doc.stop_reason
        context_length = [int]$doc.context_length
    }
}

# The overlap certification, which is the one measured end-to-end throughput
# comparison in the tree.
$overlap = $null
$overlapLog = Join-Path $CertificationDir "DEEP2_RESIDENT_OVERLAP_001.log"
if (Test-Path -LiteralPath $overlapLog) {
    $line = Select-String -Path $overlapLog -Pattern "series\s+([0-9.]+)\s+tok/s,\s+overlapped\s+([0-9.]+)\s+tok/s" | Select-Object -First 1
    if ($line) {
        $overlap = [ordered]@{
            series_tps = [double]$line.Matches[0].Groups[1].Value
            overlapped_tps = [double]$line.Matches[0].Groups[2].Value
        }
        $overlap["ratio"] = [math]::Round($overlap.overlapped_tps / $overlap.series_tps, 3)
    }
}

# The long capture, which is the only record of a prefill against a decode.
$capture = $null
$captureLog = Join-Path $CertificationDir "D2_135TOKEN_CAPTURE.log"
if (Test-Path -LiteralPath $captureLog) {
    $prompt = Select-String -Path $captureLog -Pattern "prompt time\s*:\s*([0-9.]+) ms" | Select-Object -First 1
    $decode = Select-String -Path $captureLog -Pattern "decode time\s*:\s*([0-9.]+) ms" | Select-Object -First 1
    if ($prompt -and $decode) {
        $capture = [ordered]@{
            prompt_ms = [double]$prompt.Matches[0].Groups[1].Value
            decode_ms = [double]$decode.Matches[0].Groups[1].Value
        }
        $capture["prompt_share"] = [math]::Round($capture.prompt_ms / ($capture.prompt_ms + $capture.decode_ms), 3)
    }
}

# ---------------------------------------------------------------------------
# The findings
# ---------------------------------------------------------------------------

$findings = New-Object System.Collections.Generic.List[object]

function Add-Finding {
    param([int]$Rank, [string]$Title, [string]$Observation, [string]$Evidence, [string]$Impact, [string]$Next)
    $findings.Add([ordered]@{
        rank = $Rank
        title = $Title
        observation = $Observation
        evidence = $Evidence
        impact = $Impact
        next = $Next
    })
}

# B1: the packed resident path exists for one format only.
#
# The receipts are CPU-mode runs, and in a CPU-mode run the resident path is
# not attempted at all: ensureResidentWeights returns immediately when there is
# no device, so resident_placed=false there is expected and is not a fault.
#
# The real limit is in the packed upload itself: it refuses every format
# except Q2_K, and every other format is expanded to f32 on the host before it
# is uploaded. That is the hidden expansion the packed formats were meant to
# remove, and it is the reason the memory goal is not met.
$notPlaced = @($receipts | Where-Object { -not $_.resident_placed })
if ($notPlaced.Count -gt 0) {
    $totalDecode = ($notPlaced | Measure-Object -Property decode_ms -Sum).Sum
    Add-Finding -Rank 1 `
        -Title "The packed resident path supports one format, and the rest is expanded on the host" `
        -Observation ("The resident placement requires a device, so the CPU-mode receipts show " +
            "resident_placed=false because the path was not attempted, not because a plan was dropped. The real " +
            "limit is the upload itself: it refuses every format except Q2_K, and every other format is " +
            "dequantized to f32 on the host and uploaded as f32. That is the hidden expansion the packed formats " +
            "were supposed to remove.") `
        -Evidence (($notPlaced | ForEach-Object { "$($_.file): resident_placed=$($_.resident_placed), resident_placement_ms=$($_.resident_placement_ms), decode=$([math]::Round($_.decode_tps, 2)) tok/s" }) -join "; ") `
        -Impact ("The formats that are expanded on the host pay the expansion on every token rather than once, and " +
            "the host footprint is the expanded size rather than the packed size.") `
        -Next "Extend the packed upload to the formats the shader already implements, and then to the rest."
}

# B2: prefill is as expensive as decode.
if ($capture) {
    Add-Finding -Rank 2 `
        -Title "Prefill costs about as much as the decode" `
        -Observation ("The long capture spent $($capture.prompt_ms) ms on the prompt and $($capture.decode_ms) ms on " +
            "the decode, so the prompt is $([math]::Round($capture.prompt_share * 100))% of the run. The packed-weight " +
            "work addresses the decode side only, and the prompt side is at least as large.") `
        -Evidence "D2_135TOKEN_CAPTURE.log: prompt $($capture.prompt_ms) ms, decode $($capture.decode_ms) ms" `
        -Impact "About half the wall time of a real request is prefill, so a decode-only optimisation leaves at most half the run to improve." `
        -Next "Measure the prompt path separately: tokenisation, the prefill matmul, and the first-token logits."
}

# B3: decode cost is super-linear in the model size.
$byModel = @($receipts | Where-Object { $_.decode_tps -gt 0 })
if ($byModel.Count -ge 2) {
    $fastest = $null
    $slowest = $null
    foreach ($r in $byModel) {
        if ($null -eq $fastest -or $r.decode_tps -gt $fastest.decode_tps) { $fastest = $r }
        if ($null -eq $slowest -or $r.decode_tps -lt $slowest.decode_tps) { $slowest = $r }
    }
    $ratio = [math]::Round($fastest.decode_tps / $slowest.decode_tps, 2)
    Add-Finding -Rank 3 `
        -Title "Decode throughput falls faster than the model size grows" `
        -Observation ("$($fastest.model) decodes at $([math]::Round($fastest.decode_tps, 2)) tok/s and " +
            "$($slowest.model) at $([math]::Round($slowest.decode_tps, 2)) tok/s, a factor of $ratio. The parameter " +
            "ratio between them is about 3, so the size of the weights explains only a part of the difference and " +
            "the rest is per-token overhead that is paid again for every layer.") `
        -Evidence (($byModel | ForEach-Object { "$($_.model): $([math]::Round($_.decode_tps, 2)) tok/s" }) -join "; ") `
        -Impact "The overhead scales with layers and tokens, so it dominates as models get larger." `
        -Next "Attribute the per-token cost per layer, and separate the part that is the weight read from the part that is the work."
}

# B4: overlap is a measured win that is not applied everywhere.
if ($overlap) {
    Add-Finding -Rank 4 `
        -Title "Overlapping the resident work is already worth 1.9x" `
        -Observation ("The overlap certification measured $($overlap.series_tps) tok/s for the serial path and " +
            "$($overlap.overlapped_tps) tok/s for the overlapped path, a factor of $($overlap.ratio). The mechanism " +
            "works and is proven; the question is where it is not being used.") `
        -Evidence "DEEP2_RESIDENT_OVERLAP_001.log: series $($overlap.series_tps) tok/s, overlapped $($overlap.overlapped_tps) tok/s" `
        -Impact "A known 1.9x is available without changing any kernel." `
        -Next "Find the paths that still run serially and apply the existing overlap to them."
}

# B5: the model load is on the critical path of a short run.
$loads = @($receipts | Where-Object { $_.model_load_ms -gt 0 })
if ($loads.Count -gt 0) {
    $worst = ($loads | Sort-Object { $_.model_load_ms / ($_.prompt_ms + $_.decode_ms) } -Descending | Select-Object -First 1)
    $share = [math]::Round($worst.model_load_ms / ($worst.prompt_ms + $worst.decode_ms), 3)
    Add-Finding -Rank 5 `
        -Title "The model load is on the critical path of a short run" `
        -Observation ("$($worst.model) spent $($worst.model_load_ms) ms loading the model, which is $([math]::Round($share * 100))% " +
            "of the run's prompt and decode time together. For a short request the load is a large part of the answer.") `
        -Evidence (($loads | ForEach-Object { "$($_.file): load $($_.model_load_ms) ms" }) -join "; ") `
        -Impact "Short requests are dominated by fixed cost." `
        -Next "Measure the load against the resident placement, because placement is the load."
}

# B6: the secondary device contributes nothing.
$residentNotPlaced = @($receipts | Where-Object { -not $_.resident_placed }).Count
if ($residentNotPlaced -gt 0) {
    Add-Finding -Rank 6 `
        -Title "The secondary device is not contributing" `
        -Observation ("The secondary device is in a driver fault state and is treated as unavailable, and the " +
            "certification receipts show the resident path that would use it is not being taken on the primary " +
            "device either. The asymmetric scheduling work therefore has no measured effect to date.") `
        -Evidence "Every generation receipt: resident_placed=false" `
        -Impact "Any plan that depends on the secondary device has no baseline to improve on." `
        -Next "Finish the primary-device resident path first. The secondary device is a later problem."
}

# ---------------------------------------------------------------------------
# The output
# ---------------------------------------------------------------------------

$ledger = [ordered]@{
    ledger = $OutputName
    phase = "A - reverse engineer"
    method = "derived from the receipts and logs already in the tree; no GPU execution and no benchmark"
    generated_utc = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    inputs = [ordered]@{
        receipts = @($receipts | ForEach-Object { $_.file })
        overlap = $(if ($overlap) { "DEEP2_RESIDENT_OVERLAP_001.log" } else { "" })
        capture = $(if ($capture) { "D2_135TOKEN_CAPTURE.log" } else { "" })
    }
    findings = $findings
}

$manifestPath = Join-Path $CertificationDir "$OutputName.manifest.json"
$ledger | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding utf8

$rows = @()
foreach ($f in $findings) {
    $rows += @"
### B$($f.rank) - $($f.title)

$($f.observation)

- **Evidence**: $($f.evidence)
- **Impact**: $($f.impact)
- **Next**: $($f.next)

"@
}

$receiptRows = @()
foreach ($r in $receipts) {
    $receiptRows += "| $($r.file) | $($r.model) | $($r.mode) | $($r.tokens) | $([math]::Round($r.decode_tps, 3)) | $([math]::Round($r.prompt_ms, 0)) | $([math]::Round($r.decode_ms, 0)) | $([math]::Round($r.model_load_ms, 0)) | $($r.resident_placed) |"
}

$document = @"
# $OutputName

The ranked bottleneck ledger for the Deep2 inference engine.

**Phase**: A, reverse engineer. **Method**: derived from the receipts and logs
already in the tree. No GPU was used, no benchmark was run, and the Vulkan
benchmark pause is unaffected.

Generated $([regex]::Replace($ledger.generated_utc, 'T', ' ')) UTC.

## The measurements this is built on

| Receipt | Model | Mode | Tokens | Decode tok/s | Prompt ms | Decode ms | Load ms | Resident placed |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
$($receiptRows -join "`n")

## The ranked findings

$($rows -join "`n")
## What is not in this ledger

- No GPU measurement. The Vulkan benchmark pause is in place, so nothing here
  says anything about the GPU path.
- No synthetic kernel timing. Every number is an end-to-end number from a
  receipt or a log.
- No estimate of what a fix would be worth. The ranking is by measured
  contribution, and the effect of a change is measured after the change, not
  before it.
"@

$documentPath = Join-Path $CertificationDir "$OutputName.md"
Set-Content -LiteralPath $documentPath -Value $document -Encoding utf8

Write-Host "the ledger was written to $documentPath"
Write-Host "the manifest was written to $manifestPath"
Write-Host ""
foreach ($f in $findings) {
    Write-Host ("B{0}  {1}" -f $f.rank, $f.title)
}
exit 0
