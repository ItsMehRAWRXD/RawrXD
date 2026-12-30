#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $RepoRoot = "F:\rawrxd",
    [string[]] $ShardRoot = @("F:\OllamaModels\DeepSeek-R1-Q4_K_M-COMPLETE", "F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M"),
    [string] $AuditRoot = "E:\nu3200_audit",
    [string] $IndexRoot = "E:\nu3200_idx",
    [string] $ExpectedSha = "",
    [Alias("TargetBytes")] [long] $CapacityBytes = 3435973836800
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $IndexRoot -Force | Out-Null

$gitHead = (& git -C $RepoRoot rev-parse --short=10 HEAD 2>$null)
if ($LASTEXITCODE -ne 0) { $gitHead = "UNKNOWN" }
$gitDirty = @(& git -C $RepoRoot status --porcelain 2>$null).Count -gt 0
$shards = @(foreach ($root in $ShardRoot) {
    if (Test-Path -LiteralPath $root -PathType Container) { Get-ChildItem -LiteralPath $root -Filter "*.gguf" -File | Sort-Object Name }
})
[long] $shardBytes = 0
foreach ($s in $shards) { $shardBytes += [long]$s.Length }

$receiptPath = Join-Path $IndexRoot "nu3200_release_signoff_receipt.json"
$manifestPath = Join-Path $AuditRoot "manifest.jsonl"
$indexPath = Join-Path $IndexRoot "tensor_index.jsonl"
$worklistPath = Join-Path $IndexRoot "nuimpl_gap_worklist.json"
$digestScript = Join-Path $RepoRoot "acceptance\nu3200\Test-Nu3200ReceiptDigests.ps1"
$gateScript = Join-Path $RepoRoot "acceptance\nu3200\Invoke-Nu3200GateCheck.ps1"
$digestExit = $null
$receipt = $null
if (Test-Path -LiteralPath $receiptPath -PathType Leaf) {
    $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
    if (-not $ExpectedSha) { $ExpectedSha = [string]$receipt.commit }
    if ((Test-Path -LiteralPath $digestScript -PathType Leaf) -and (Test-Path -LiteralPath $manifestPath -PathType Leaf)) {
        & pwsh -NoProfile -File $digestScript -ReceiptPath $receiptPath -ManifestPath $manifestPath | Out-Null
        $digestExit = $LASTEXITCODE
    }
}
$gateExit = $null
if (Test-Path -LiteralPath $gateScript -PathType Leaf) {
    & pwsh -NoProfile -File $gateScript -ReceiptPath $receiptPath -ManifestPath $manifestPath -TensorIndexPath $indexPath -WorklistPath $worklistPath -CapacityBytes $CapacityBytes | Out-Null
    $gateExit = $LASTEXITCODE
}

$blockers = [System.Collections.Generic.List[string]]::new()
if ($gitHead -ne $ExpectedSha) { $blockers.Add("COMMIT_DRIFT:$gitHead!=$ExpectedSha") }
if ($shards.Count -eq 0) { $blockers.Add("MISSING_SHARD_LINEAGE") }
if ($shardBytes -gt $CapacityBytes) { $blockers.Add("CAPACITY_EXCEEDED:$shardBytes") }
if ($null -eq $digestExit -or $digestExit -ne 0) { $blockers.Add("DIGEST_VERIFY_REQUIRED") }
if ($null -eq $receipt -or $receipt.PSObject.Properties.Name -notcontains "layout_verification" -or $receipt.layout_verification -ne "LAYOUT_VERIFIED") { $blockers.Add("LAYOUT_VERIFICATION_REQUIRED") }
if ($null -eq $receipt -or $receipt.fabric_integration -ne "VERIFIED") { $blockers.Add("FABRIC_INTEGRATION_NOT_ESTABLISHED") }
if ($null -ne $receipt -and [long]$receipt.occupied_bytes -ne $shardBytes) { $blockers.Add("OCCUPIED_MISMATCH") }
if ($gateExit -ne 0) { $blockers.Add("GATE_CHECK_HELD") }

$status = [ordered]@{
    schema_version = 2
    generated_utc = (Get-Date).ToUniversalTime().ToString("o")
    baseline_status = "HELD"
    evidence_status = if ($blockers.Count) { "INCOMPLETE" } else { "READY_FOR_REVIEW" }
    exit_code = 1
    release_lock = "PRESERVED"
    checked_utc = (Get-Date).ToUniversalTime().ToString("o")
    git_head = $gitHead; expected_head = $ExpectedSha; commit_matches = ($gitHead -eq $ExpectedSha)
    observed_commit = $gitHead; expected_commit = $ExpectedSha
    working_tree_dirty = $gitDirty; shard_root = $ShardRoot; shard_count = $shards.Count
    shard_bytes = $shardBytes; capacity_bytes = $CapacityBytes
    occupied_bytes = $shardBytes; unoccupied_bytes = [Math]::Max([long]0, $CapacityBytes - $shardBytes)
    combiner_semantics = if ($null -ne $receipt -and $receipt.PSObject.Properties.Name -contains "combiner_semantics") { $receipt.combiner_semantics } else { "UNVERIFIED" }
    digest_verify_exit = $digestExit
    gate_check_exit = $gateExit; promote = 0; certified = 0; release = "HELD"
    codes = @($blockers | ForEach-Object { ($_ -split ':', 2)[0] })
    blockers = $blockers
}
$outPath = Join-Path $IndexRoot "baseline_status.json"
$status | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $outPath -Encoding utf8
"BASELINE_STATUS=HELD evidence=$($status.evidence_status) blockers=$($blockers -join ';') report=$outPath"
exit 1
