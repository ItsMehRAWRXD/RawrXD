#requires -Version 7.0
[CmdletBinding()]
param(
    [string]$RepoRoot = 'F:\RawrXD',
    [string]$EvidenceRoot = '',
    [string]$TraceFile = '',
    [double]$BaselineTPS = 0.8,
    [double]$TargetTPS = 100,
    [switch]$Generate
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$ManifestId = 'RAWRXD_PIPELINE_REVERSE_001'

$RepoRoot = (Resolve-Path -LiteralPath $RepoRoot).Path

if (-not $EvidenceRoot) {
    $EvidenceRoot = Join-Path $RepoRoot "evidence\$ManifestId"
}

$LASTEXITCODE = 0
$Commit = (& git -C $RepoRoot rev-parse HEAD |
    Select-Object -First 1)

if ($LASTEXITCODE -ne 0) {
    throw 'Cannot establish repository identity.'
}

$SourceRoots = @(
    'src', 'include', 'kernels',
    'shaders', 'tools', 'tests'
)

$Extensions = @(
    '.cpp', '.cc', '.c', '.h', '.hpp',
    '.asm', '.inc', '.comp', '.glsl',
    '.ps1', '.cmake'
)

$Spec = @(
    @{ Id='P01'; Domain='Vulkan'; Name='Fence waits'; Pattern='vkWaitForFences|WaitForFence'; Priority=0 }
    @{ Id='P02'; Domain='Vulkan'; Name='Queue idle'; Pattern='vkQueueWaitIdle'; Priority=0 }
    @{ Id='P03'; Domain='Vulkan'; Name='Device idle'; Pattern='vkDeviceWaitIdle'; Priority=0 }
    @{ Id='P04'; Domain='Vulkan'; Name='Submission granularity'; Pattern='vkQueueSubmit2?|EndBatchImpl'; Priority=0 }
    @{ Id='P05'; Domain='Vulkan'; Name='Command allocation'; Pattern='vkAllocateCommandBuffers|vkFreeCommandBuffers'; Priority=1 }
    @{ Id='P06'; Domain='Vulkan'; Name='Descriptor churn'; Pattern='vkAllocateDescriptorSets|vkFreeDescriptorSets'; Priority=1 }
    @{ Id='P07'; Domain='Vulkan'; Name='Pipeline construction'; Pattern='vkCreateComputePipelines'; Priority=1 }
    @{ Id='P08'; Domain='Vulkan'; Name='Pipeline caching'; Pattern='VkPipelineCache|vkCreatePipelineCache'; Priority=2 }
    @{ Id='P09'; Domain='Concurrency'; Name='Global mutexes'; Pattern='std::mutex|recursive_mutex|CRITICAL_SECTION'; Priority=0 }
    @{ Id='P10'; Domain='Concurrency'; Name='Lock contention'; Pattern='lock_guard|unique_lock|EnterCriticalSection'; Priority=0 }
    @{ Id='P11'; Domain='Executor'; Name='Host activations'; Pattern='QueuedDot|float\s*\*\s*out|std::vector<float>'; Priority=0 }
    @{ Id='P12'; Domain='Transfer'; Name='Readbacks'; Pattern='Readback|DownloadBuffer|DeviceToHost'; Priority=0 }
    @{ Id='P13'; Domain='Transfer'; Name='Activation uploads'; Pattern='UploadActivation|HostToDevice|UploadBuffer'; Priority=0 }
    @{ Id='P14'; Domain='Memory'; Name='Host copies'; Pattern='memcpy|memmove|CopyMemory'; Priority=1 }
    @{ Id='P15'; Domain='Residency'; Name='Weight uploads'; Pattern='UploadWeight|EnsureWeight|ResolveWeight'; Priority=0 }
    @{ Id='P16'; Domain='Memory'; Name='Weight allocation'; Pattern='vkAllocateMemory|VRAMAllocation'; Priority=0 }
    @{ Id='P17'; Domain='REAP'; Name='Materialization'; Pattern='Materialize|materializeTensor|decodeInto'; Priority=0 }
    @{ Id='P18'; Domain='Vulkan'; Name='Tiling'; Pattern='rowsPerTile|tileRows|tileBytes'; Priority=0 }
    @{ Id='P19'; Domain='Quantization'; Name='Weight expansion'; Pattern='dequantize|Dequantize|ExpandToFloat'; Priority=1 }
    @{ Id='P20'; Domain='Quantization'; Name='Activation quantization'; Pattern='quantize_row_q8|Q8_K|QuantizeActivation'; Priority=1 }
    @{ Id='P21'; Domain='REAPSELF'; Name='Entropy decode'; Pattern='DecodeEntropy|DispatchEntropyDecode'; Priority=0 }
    @{ Id='P22'; Domain='REAPSELF'; Name='Decode allocation'; Pattern='readLogicalRange|acquireBlock|decoded\.resize'; Priority=0 }
    @{ Id='P23'; Domain='REAPSELF'; Name='Duplicate reconstruction'; Pattern='decodeInto|DecodeBlock|acquireBlock'; Priority=1 }
    @{ Id='P24'; Domain='Storage'; Name='Blocking storage'; Pattern='ReadFile|ifstream|fread|pread'; Priority=0 }
    @{ Id='P25'; Domain='Cache'; Name='Integrity hashing'; Pattern='SHA256|Sha256|BCryptHashData'; Priority=1 }
    @{ Id='P26'; Domain='Cache'; Name='Cache contention'; Pattern='cacheMutex|cacheMu_|evict|Evict'; Priority=1 }
    @{ Id='P27'; Domain='Beaconism'; Name='Prediction misses'; Pattern='Predict|predictionMiss|Beaconism'; Priority=0 }
    @{ Id='P28'; Domain='Beaconism'; Name='Late prefetch'; Pattern='Prefetch|prefetch'; Priority=0 }
    @{ Id='P29'; Domain='Beaconism'; Name='Prefetch horizon'; Pattern='lookahead|LookAhead|prefetchDepth'; Priority=1 }
    @{ Id='P30'; Domain='Beaconism'; Name='Speculation waste'; Pattern='speculative|Speculative'; Priority=1 }
    @{ Id='P31'; Domain='Residency'; Name='Premature eviction'; Pattern='Evict|TrimResidency|ReleaseLease'; Priority=0 }
    @{ Id='P32'; Domain='Residency'; Name='Duplicate residency'; Pattern='EnsureResident|AcquireLease|ResidentWeight'; Priority=0 }
    @{ Id='P33'; Domain='Residency'; Name='Lease reclamation'; Pattern='ReleaseLease|Reclaim|Retire'; Priority=0 }
    @{ Id='P34'; Domain='Beaconism'; Name='Admission serialization'; Pattern='Admission|ReserveMemory|reservation'; Priority=0 }
    @{ Id='P35'; Domain='Beaconism'; Name='Budget accounting'; Pattern='memoryBudget|vramBudget|ramBudget|ResidencyBudget'; Priority=0 }
    @{ Id='P36'; Domain='MultiGPU'; Name='Cross-device copies'; Pattern='PeerCopy|CrossDevice|TransferBetween'; Priority=1 }
    @{ Id='P37'; Domain='MultiGPU'; Name='Load imbalance'; Pattern='GpuScheduler|DevicePlacement|gpuIndex'; Priority=1 }
    @{ Id='P38'; Domain='MultiGPU'; Name='Transfer overlap'; Pattern='TransferQueue|timelineSemaphore|VkSemaphore'; Priority=0 }
    @{ Id='P39'; Domain='MoE'; Name='Router execution'; Pattern='DispatchMoeTopKDevice|RouterLogits|routeExperts'; Priority=0 }
    @{ Id='P40'; Domain='MoE'; Name='Expert accumulation'; Pattern='expertAccum|AccumulateExpert|moeDown'; Priority=0 }
    @{ Id='P41'; Domain='MoE'; Name='Expert resolution'; Pattern='moeGate|moeUp|moeDown|ResolveExpert'; Priority=0 }
    @{ Id='P42'; Domain='MoE'; Name='Expert batching'; Pattern='ExpertBatch|DispatchExperts|BatchExpert'; Priority=0 }
    @{ Id='P43'; Domain='Attention'; Name='Attention intermediates'; Pattern='OpAttention|attentionScores|softmax'; Priority=1 }
    @{ Id='P44'; Domain='Attention'; Name='KV cache churn'; Pattern='KVCache|kvCache|kv_cache'; Priority=0 }
    @{ Id='P45'; Domain='Prefill'; Name='Prefill scheduling'; Pattern='Prefill|prefill'; Priority=0 }
    @{ Id='P46'; Domain='Executor'; Name='Dispatch multiplication'; Pattern='DispatchGemvQuant|OpLinear|MatVecBatch'; Priority=0 }
    @{ Id='P47'; Domain='SSM'; Name='Persistent SSM'; Pattern='forwardLayerGpuSSM|ssmLayerReady'; Priority=0 }
    @{ Id='P48'; Domain='SSM'; Name='Host SSM chain'; Pattern='DispatchSsm.*Host|Dispatch.*Conv.*Host'; Priority=0 }
    @{ Id='P49'; Domain='LMHead'; Name='Vocabulary tiling'; Pattern='computeLogits|LinearW_Range|lmHead'; Priority=0 }
    @{ Id='P50'; Domain='LMHead'; Name='Weight residency'; Pattern='output\.weight|lmHead'; Priority=0 }
    @{ Id='P51'; Domain='Sampling'; Name='Vocabulary readback'; Pattern='ReadbackLogits|DownloadLogits|logits\.data'; Priority=0 }
    @{ Id='P52'; Domain='Sampling'; Name='CPU sampling'; Pattern='SampleToken|sampleToken|top_k|TopK'; Priority=1 }
    @{ Id='P53'; Domain='Telemetry'; Name='Hot-path logging'; Pattern='std::cerr|std::cout|fprintf|OutputDebugString'; Priority=1 }
    @{ Id='P54'; Domain='Telemetry'; Name='Synchronous writes'; Pattern='std::endl|fflush|FlushFileBuffers'; Priority=1 }
    @{ Id='P55'; Domain='IDE'; Name='Duplicate requests'; Pattern='generateResponseAsync|generateStream|dispatchId'; Priority=1 }
    @{ Id='P56'; Domain='IDE'; Name='Streaming backpressure'; Pattern='Backpressure|backpressure|EmitToken'; Priority=1 }
    @{ Id='P57'; Domain='Runtime'; Name='Cold initialization'; Pattern='Initialize|CreatePipeline|LoadModel'; Priority=1 }
    @{ Id='P58'; Domain='Concurrency'; Name='Oversubscription'; Pattern='hardware_concurrency|thread_pool|ThreadPool'; Priority=1 }
    @{ Id='P59'; Domain='Runtime'; Name='CPU fallback'; Pattern='CPUFallback|cpuFallback|fallback'; Priority=0 }
    @{ Id='P60'; Domain='Memory'; Name='Resource reclamation'; Pattern='vkFreeMemory|vkDestroyBuffer|DeferredFree'; Priority=0 }
)

Write-Host "MANIFEST=$ManifestId"
Write-Host "REPO=$RepoRoot"
Write-Host "HEAD=$Commit"
Write-Host "BASELINE_TPS=$BaselineTPS"
Write-Host "TARGET_TPS=$TargetTPS"
Write-Host "GENERATE=$Generate"

$Files = @(
    foreach ($Root in $SourceRoots) {
        $Path = Join-Path $RepoRoot $Root

        if (Test-Path -LiteralPath $Path) {
            Get-ChildItem -LiteralPath $Path `
                -File -Recurse |
                Where-Object {
                    $_.Extension -in $Extensions
                }
        }
    }
)

$Findings = [System.Collections.Generic.List[object]]::new()
$ReadFailures = [System.Collections.Generic.List[object]]::new()

$Rules = @(
    foreach ($Rule in $Spec) {
        [pscustomobject]@{
            Spec = $Rule
            Regex = [regex]::new(
                $Rule.Pattern,
                [System.Text.RegularExpressions.RegexOptions]::IgnoreCase
            )
        }
    }
)

foreach ($File in $Files) {
    try {
        $Lines = [System.IO.File]::ReadAllLines($File.FullName)
    }
    catch {
        $ReadFailures.Add([pscustomobject]@{
            File = $File.FullName
            Error = $_.Exception.Message
        })
        continue
    }

    $Relative = [System.IO.Path]::GetRelativePath(
        $RepoRoot, $File.FullName
    )

    for ($i = 0; $i -lt $Lines.Length; $i++) {
        $Line = $Lines[$i]

        foreach ($Rule in $Rules) {
            if ($Rule.Regex.IsMatch($Line)) {
                $Findings.Add([pscustomobject]@{
                    Id = $Rule.Spec.Id
                    Domain = $Rule.Spec.Domain
                    Name = $Rule.Spec.Name
                    Priority = $Rule.Spec.Priority
                    File = $Relative
                    Line = $i + 1
                    Evidence = $Line.Trim()
                    Status = 'SOURCE_CANDIDATE'
                    RuntimeVerified = $false
                })
            }
        }
    }
}

$Trace = [System.Collections.Generic.List[object]]::new()
$RejectedEvents = 0

if ($TraceFile) {
    if (-not (Test-Path -LiteralPath $TraceFile)) {
        throw "Trace file not found: $TraceFile"
    }

    foreach ($Line in [System.IO.File]::ReadLines($TraceFile)) {
        try {
            $Event = $Line | ConvertFrom-Json -AsHashtable

            if (
                -not $Event.Contains('schema') -or
                $Event.schema -ne 'rawrxd.perf.v1' -or
                -not $Event.Contains('id') -or
                -not $Event.Contains('duration_us')
            ) {
                $RejectedEvents++
                continue
            }

            $Duration = [double]$Event.duration_us

            if (
                $Duration -lt 0 -or
                [double]::IsNaN($Duration) -or
                [double]::IsInfinity($Duration)
            ) {
                $RejectedEvents++
                continue
            }

            $Trace.Add($Event)
        }
        catch {
            $RejectedEvents++
        }
    }
}

$Ledger = @(
    foreach ($Rule in $Spec) {
        $Hits = @(
            $Findings |
                Where-Object Id -eq $Rule.Id
        )

        $Events = @(
            $Trace |
                Where-Object { $_.id -eq $Rule.Id }
        )

        $SumUs = 0.0
        $MaxUs = 0.0

        foreach ($Event in $Events) {
            $Duration = [double]$Event.duration_us
            $SumUs += $Duration
            $MaxUs = [Math]::Max($MaxUs, $Duration)
        }

        $Status = if ($Events.Count -gt 0) {
            'RUNTIME_OBSERVED'
        }
        elseif ($Hits.Count -gt 0) {
            'SOURCE_DISCOVERED'
        }
        else {
            'NOT_LOCATED'
        }

        [pscustomobject]@{
            Id = $Rule.Id
            Domain = $Rule.Domain
            Name = $Rule.Name
            Priority = $Rule.Priority
            SourceHits = $Hits.Count
            RuntimeEvents = $Events.Count
            InclusiveTotalMs = [Math]::Round($SumUs / 1000, 3)
            MaxEventMs = [Math]::Round($MaxUs / 1000, 3)
            Status = $Status
            Correction = 'PENDING'
            RuntimeAcceptance = 'UNVERIFIED'
        }
    }
)

$Ranked = @(
    $Ledger |
        Sort-Object `
            @{ Expression = 'Priority'; Descending = $false },
            @{ Expression = 'InclusiveTotalMs'; Descending = $true },
            @{ Expression = 'SourceHits'; Descending = $true }
)

$Receipt = [ordered]@{
    schema = 'rawrxd.pipeline.reverse.v1'
    manifest = $ManifestId
    commit = $Commit
    timestamp_utc = [DateTime]::UtcNow.ToString('o')
    source_files = $Files.Count
    source_read_failures = $ReadFailures.Count
    fault_classes = $Spec.Count
    source_candidates = $Findings.Count
    runtime_events = $Trace.Count
    rejected_events = $RejectedEvents
    baseline_tps_assumed = $BaselineTPS
    target_tps = $TargetTPS
    baseline_ms_per_token = 1000 / $BaselineTPS
    target_ms_per_token = 1000 / $TargetTPS
    performance_certified = $false
    source_modified = $false
    status = 'DISCOVERY_COMPLETE'
}

$Ranked |
    Format-Table Id, Domain, Name, SourceHits,
        RuntimeEvents, InclusiveTotalMs, Status -AutoSize

if (-not $Generate) {
    Write-Host 'MODE=DRY_RUN'
    Write-Host 'Run again with -Generate to write manifests.'
    return
}

New-Item -ItemType Directory `
    -Path $EvidenceRoot -Force | Out-Null

$Findings |
    Export-Csv (Join-Path $EvidenceRoot 'SOURCE_FINDINGS.csv') `
        -NoTypeInformation

$Ranked |
    Export-Csv (Join-Path $EvidenceRoot 'FAULT_LEDGER.csv') `
        -NoTypeInformation

$Ranked |
    ConvertTo-Json -Depth 8 |
    Set-Content (Join-Path $EvidenceRoot 'FAULT_LEDGER.json') `
        -Encoding utf8

ConvertTo-Json -InputObject @($ReadFailures.ToArray()) -Depth 8 |
    Set-Content (Join-Path $EvidenceRoot 'READ_FAILURES.json') `
        -Encoding utf8

$Receipt |
    ConvertTo-Json -Depth 8 |
    Set-Content (Join-Path $EvidenceRoot 'MASTER_RECEIPT.json') `
        -Encoding utf8

$Next = @(
    $Ranked |
        Select-Object -First 15 |
        ForEach-Object {
            "$($_.Id) | $($_.Domain) | $($_.Name) | $($_.Status)"
        }
)

$Next |
    Set-Content (Join-Path $EvidenceRoot 'NEXT_15.txt') `
        -Encoding utf8

Write-Host "MANIFEST_PATH=$EvidenceRoot"
Write-Host 'PERFORMANCE_CERTIFIED=0'
Write-Host 'SOURCE_MODIFIED=0'
Write-Host 'RAWRXD_PIPELINE_REVERSE=DISCOVERY_COMPLETE'