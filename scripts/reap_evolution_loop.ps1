# ==============================================================================
# F:\rawrxd\scripts\reap_evolution_loop.ps1
# Never-Ending Self-Adjusting Evolutionary REAP Expert Search & Ledger
# ==============================================================================
param(
    [Parameter(Mandatory=$true)][string]$BaseModelPath,
    [string]$ArchiveDir     = "E:\reap_evolution_archive",
    [string]$ReapBuilderExe = "F:\rawrxd\build\bin\reap_zero_mla_test.exe",
    [string]$ModelDumpExe   = "F:\rawrxd\tools\gguf_meta_dump.exe",
    [int]$NumLayers         = 47,
    [int]$ExpertsPerLayer   = 64,
    [int]$TopK              = 6,
    [double]$TargetKeepRate = 0.65,
    [int]$MaxGenerations    = 0       # 0 = run continuously until stopped
)

$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Force -Path $ArchiveDir | Out-Null

$LedgerPath = Join-Path $ArchiveDir "reap_genome_archive.json"
$rng = [System.Random]::new()

# Initialize or load persistent self-adjusting ledger
if (Test-Path $LedgerPath) {
    $Ledger = Get-Content $LedgerPath -Raw | ConvertFrom-Json -AsHashtable
} else {
    # Expert utility weights [layer][expert] initialized to 1.0
    $weights = @()
    for ($l = 0; $l -lt $NumLayers; $l++) {
        # Protect early (0..3) and late (L-4..L-1) layers with higher initial prior
        $prior = if ($l -lt 4 -or $l -ge ($NumLayers - 4)) { 1.45 } else { 1.0 }
        $row = @()
        for ($e = 0; $e -lt $ExpertsPerLayer; $e++) { $row += $prior }
        $weights += ,$row
    }
    $Ledger = [ordered]@{
        base_model        = $BaseModelPath
        generation        = 0
        total_trials      = 0
        passed_trials     = 0
        expert_weights    = $weights
        hall_of_fame      = @()   # Top Pareto-optimal combinations (size vs PPL vs speed)
        rejected_hashes   = @()   # Never re-test identical failed masks
    }
}

function Save-Ledger {
    $Ledger | ConvertTo-Json -Depth 8 | Set-Content $LedgerPath -Encoding UTF8
}

function Get-MaskHash {
    param($LayerMasks)
    $flat = ($LayerMasks | ForEach-Object { $_ -join "" }) -join "|"
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($flat)
    return ([BitConverter]::ToString($sha.ComputeHash($bytes)) -replace "-", "").Substring(0, 16)
}

# Sample or mutate a genome using self-adjusting expert weights
function New-CandidateGenome {
    param([double]$ExploreRate = 0.25)

    $masks = @()
    $useParent = ($Ledger.hall_of_fame.Count -gt 0 -and $rng.NextDouble() -gt $ExploreRate)
    $parentA = if ($useParent) { $Ledger.hall_of_fame[$rng.Next(0, [Math]::Min(5, $Ledger.hall_of_fame.Count))] } else { $null }
    $parentB = if ($useParent -and $Ledger.hall_of_fame.Count -gt 1) { $Ledger.hall_of_fame[$rng.Next(0, [Math]::Min(5, $Ledger.hall_of_fame.Count))] } else { $parentA }

    for ($l = 0; $l -lt $NumLayers; $l++) {
        $layerRow = New-Object int[] $ExpertsPerLayer
        $scores = @()

        for ($e = 0; $e -lt $ExpertsPerLayer; $e++) {
            $w = [double]$Ledger.expert_weights[$l][$e]
            if ($parentA) {
                # Uniform crossover between two hall-of-fame parents + Gaussian jitter
                $inherited = if ($rng.NextDouble() -lt 0.5) { $parentA.masks[$l][$e] } else { $parentB.masks[$l][$e] }
                $score = ($inherited * 0.75) + ($w * 0.25) + (($rng.NextDouble() - 0.5) * 0.35)
            } else {
                # Weighted Gumbel-top-k sampling from learned expert survival priors
                $u = [Math]::Max(1e-6, $rng.NextDouble())
                $gumbel = -[Math]::Log(-[Math]::Log($u))
                $score = [Math]::Log([Math]::Max(0.05, $w)) + ($gumbel * 0.55)
            }
            $scores += [pscustomobject]@{ idx = $e; score = $score }
        }

        # Enforce hard floor: never fewer than TopK + 2 experts per layer
        $minKeep = [Math]::Max($TopK + 2, [int][Math]::Round($ExpertsPerLayer * $TargetKeepRate))
        $selected = $scores | Sort-Object score -Descending | Select-Object -First $minKeep
        foreach ($s in $selected) { $layerRow[$s.idx] = 1 }
        $masks += ,$layerRow
    }

    return [ordered]@{
        hash  = (Get-MaskHash $masks)
        masks = $masks
    }
}

# Update expert survival priors based on trial outcome (reinforcement signal)
function Update-ExpertPriors {
    param($Masks, [bool]$Passed, [double]$FitnessScore)
    $lr = if ($Passed) { 0.04 * [Math]::Min(2.0, $FitnessScore) } else { -0.02 }
    for ($l = 0; $l -lt $NumLayers; $l++) {
        for ($e = 0; $e -lt $ExpertsPerLayer; $e++) {
            $kept = ($Masks[$l][$e] -eq 1)
            $cur = [double]$Ledger.expert_weights[$l][$e]
            if ($Passed -and $kept) {
                $cur = [Math]::Min(5.0, $cur + $lr)
            } elseif (-not $Passed -and -not $kept) {
                # Penalize dropping an expert when the resulting model collapsed
                $cur = [Math]::Min(5.0, $cur + [Math]::Abs($lr))
            }
            $Ledger.expert_weights[$l][$e] = [Math]::Round($cur, 4)
        }
    }
}

Write-Host "Starting Self-Adjusting REAP Evolution Loop on $BaseModelPath" -ForegroundColor Cyan
Write-Host "Archive & Ledger: $ArchiveDir" -ForegroundColor Cyan

while ($MaxGenerations -eq 0 -or $Ledger.generation -lt $MaxGenerations) {
    $Ledger.generation++
    $candidate = New-CandidateGenome

    if ($Ledger.rejected_hashes -contains $candidate.hash) {
        continue
    }

    $Ledger.total_trials++
    $trialDir = Join-Path $ArchiveDir "trial_$($Ledger.generation)_$($candidate.hash)"
    New-Item -ItemType Directory -Force -Path $trialDir | Out-Null

    $maskFile = Join-Path $trialDir "expert_mask.json"
    $candidate | ConvertTo-Json -Depth 5 | Set-Content $maskFile -Encoding UTF8
    $outModel = Join-Path $trialDir "candidate.reapsc"

    Write-Host "`n[Gen $($Ledger.generation) | Trial $($Ledger.total_trials)] Testing genome $($candidate.hash)..." -ForegroundColor Yellow

    # 1. Build pruned candidate using existing REAP packer with the sampled mask
    & $ReapBuilderExe --base-model $BaseModelPath --mask-json $maskFile --out $outModel *> (Join-Path $trialDir "build.log")
    if ($LASTEXITCODE -ne 0 -or -not (Test-Path $outModel)) {
        $Ledger.rejected_hashes += $candidate.hash
        Remove-Item $trialDir -Recurse -Force
        Save-Ledger
        continue
    }

    # 2. Evaluate coherence, perplexity, and decode throughput
    $evalJson = Join-Path $trialDir "eval_metrics.json"
    & $ReapBuilderExe --eval-candidate $outModel --json-out $evalJson *> (Join-Path $trialDir "eval.log")

    $passed = $false
    $fitness = 0.0
    $sizeGb = [Math]::Round((Get-Item $outModel).Length / 1GB, 2)

    if ($LASTEXITCODE -eq 0 -and (Test-Path $evalJson)) {
        $metrics = Get-Content $evalJson -Raw | ConvertFrom-Json
        if ($metrics.coherent -eq $true -and $metrics.ppl_delta_pct -le 12.0) {
            $passed = $true
            # Higher fitness = lower PPL penalty + smaller GB + higher tokens/sec
            $fitness = (100.0 / (1.0 + [Math]::Max(0.0, $metrics.ppl_delta_pct))) * ($metrics.decode_tps / 100.0)
        }
    }

    Update-ExpertPriors -Masks $candidate.masks -Passed $passed -FitnessScore $fitness

    if ($passed) {
        $Ledger.passed_trials++
        $record = [ordered]@{
            hash          = $candidate.hash
            generation    = $Ledger.generation
            size_gb       = $sizeGb
            ppl_delta_pct = $metrics.ppl_delta_pct
            decode_tps    = $metrics.decode_tps
            fitness       = [Math]::Round($fitness, 4)
            artifact_path = $outModel
            masks         = $candidate.masks
        }
        $Ledger.hall_of_fame += $record
        # Keep top 15 combinations ranked by fitness
        $Ledger.hall_of_fame = @($Ledger.hall_of_fame | Sort-Object { $_.fitness } -Descending | Select-Object -First 15)
        Write-Host "[KEEP] Genome $($candidate.hash) | Size=${sizeGb}GB | dPPL=+$($metrics.ppl_delta_pct)% | $($metrics.decode_tps) t/s | Fitness=$($record.fitness)" -ForegroundColor Green
    } else {
        $Ledger.rejected_hashes += $candidate.hash
        Remove-Item $trialDir -Recurse -Force
        Write-Host "[DROP] Genome $($candidate.hash) failed coherence/PPL gate; priors updated & temp files pruned." -ForegroundColor DarkGray
    }

    Save-Ledger
}