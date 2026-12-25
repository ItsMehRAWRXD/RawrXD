#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $RepoRoot = "F:\rawrxd",
    [string] $ShardRoot = "F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M",
    [string] $AuditRoot = "E:\nu3200_audit",
    [string] $IndexRoot = "E:\nu3200_idx",
    [string] $ExpectedSha = "9b834bee49",
    [long] $TargetBytes = 3435973836800
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $IndexRoot -Force | Out-Null

$gitHead = (& git -C $RepoRoot rev-parse --short=10 HEAD 2>$null)
if ($LASTEXITCODE -ne 0) { $gitHead = "UNKNOWN" }
$gitDirty = @(& git -C $RepoRoot status --porcelain 2>$null).Count -gt 0
$shards = if (Test-Path -LiteralPath $ShardRoot -PathType Container) {
    @(Get-ChildItem -LiteralPath $ShardRoot -Filter "*.gguf" -File | Sort-Object Name)
} else { @() }
$shardBytes = if (@($shards).Count -gt 0) {
    [long](($shards | Measure-Object -Property Length -Sum).Sum)
} else { [long]0 }

$receiptPath = Join-Path $IndexRoot "nu3200_release_signoff_receipt.json"
$manifestPath = Join-Path $AuditRoot "manifest.jsonl"
$indexPath = Join-Path $IndexRoot "tensor_index.jsonl"
$worklistPath = Join-Path $IndexRoot "worklist.json"
$digestScript = Join-Path $RepoRoot "acceptance\nu3200\Verify-Nu3200ReceiptDigests.ps1"
$gateScript = Join-Path $RepoRoot "acceptance\nu3200\Invoke-Nu3200GateCheck.ps1"
$digestExit = $null
if ((Test-Path -LiteralPath $digestScript -PathType Leaf) -and (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
    & pwsh -NoProfile -File $digestScript -ReceiptPath $receiptPath -ManifestPath $manifestPath | Out-Null
    $digestExit = $LASTEXITCODE
}
$gateExit = $null
if (Test-Path -LiteralPath $gateScript -PathType Leaf) {
    & pwsh -NoProfile -File $gateScript -ReceiptPath $receiptPath -ManifestPath $manifestPath -TensorIndexPath $indexPath -WorklistPath $worklistPath | Out-Null
    $gateExit = $LASTEXITCODE
}

$blockers = [System.Collections.Generic.List[string]]::new()
if ($gitHead -ne $ExpectedSha) { $blockers.Add("COMMIT_DRIFT:$gitHead!=$ExpectedSha") }
if (@($shards).Count -eq 0) { $blockers.Add("MISSING_SHARD_LINEAGE") }
$shortfall = if ($TargetBytes -gt $shardBytes) { $TargetBytes - $shardBytes } else { [long]0 }
if ($shortfall -gt 0) { $blockers.Add("SHORTFALL_3200G:$shortfall") }
if ($null -eq $digestExit -or $digestExit -ne 0) { $blockers.Add("DIGEST_VERIFY_REQUIRED") }
$blockers.Add("COMBINER_ORACLE_REQUIRED")
$blockers.Add("FABRIC_INTEGRATION_NOT_ESTABLISHED")

$status = [ordered]@{
    schema_version = 1
    generated_utc = (Get-Date).ToUniversalTime().ToString("o")
    baseline_status = "HELD"
    exit_code = 1
    release_lock = "PRESERVED"
    checked_utc = (Get-Date).ToUniversalTime().ToString("o")
    git_head = $gitHead; expected_head = $ExpectedSha; commit_matches = ($gitHead -eq $ExpectedSha)
    observed_commit = $gitHead; expected_commit = $ExpectedSha
    working_tree_dirty = $gitDirty; shard_root = $ShardRoot; shard_count = @($shards).Count
    shard_bytes = $shardBytes; shortfall_bytes = $shortfall; digest_verify_exit = $digestExit
    gate_check_exit = $gateExit; promote = 0; certified = 0; release = "HELD"
    codes = @($blockers | ForEach-Object { ($_ -split ':', 2)[0] })
    blockers = $blockers
    shortfall_3200g_bytes = ([string]$shortfall)
}
$outPath = Join-Path $IndexRoot "baseline_status.json"
$status | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $outPath -Encoding utf8
"BASELINE_STATUS=HELD blockers=$($blockers -join ';') report=$outPath"
exit 1
