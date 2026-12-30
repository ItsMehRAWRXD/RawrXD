#Requires -Version 7.0
# Builds a NU-3200 evidence bundle for the given shard directories.
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $HeaderDump,
    [Parameter(Mandatory = $true)] [string] $OutRoot,
    [string[]] $ShardRoot = @("F:\OllamaModels\DeepSeek-R1-Q4_K_M-COMPLETE", "F:\OllamaModels\Kimi-K2-Instruct-0905-GGUF\Q4_K_M"),
    [string] $CombinerRun = "",
    [long] $CombinerWindow = 131072,
    [string] $RepoRoot = (Resolve-Path (Join-Path $PSScriptRoot "..\..")).Path,
    [string] $Python = $(if (Get-Command py -ErrorAction SilentlyContinue) { "py" } else { "python" })
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$tools = Join-Path $RepoRoot "tools\nu3200"
$accept = Join-Path $RepoRoot "acceptance\nu3200"
$utf8 = [Text.UTF8Encoding]::new($false)
New-Item -ItemType Directory -Path $OutRoot -Force | Out-Null
$OutRoot = (Resolve-Path -LiteralPath $OutRoot).Path
function Out-Path([string] $name) { Join-Path $OutRoot $name }
function Invoke-Step([string] $script, [string[]] $arguments) {
    & $Python $script @arguments | Out-Null
    if ($LASTEXITCODE -ne 0) { throw "$script failed with exit code $LASTEXITCODE" }
}

& (Join-Path $accept "Invoke-Nu3200Scan.ps1") -ShardDirectory $ShardRoot -HeaderDump $HeaderDump -OutputDirectory $OutRoot | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Fabric layout scan failed" }
$combo = Out-Path "combo_report.json"
$fabricManifest = Out-Path "fabric_manifest.bin"
$report = Get-Content -LiteralPath $combo -Raw | ConvertFrom-Json

$manifest = Out-Path "manifest.jsonl"
$rows = foreach ($s in $report.shards) {
    [ordered]@{
        schema_version = 2
        shard_id = "fabric_{0:D2}" -f [int]$s.fabric_shard_id
        shard_key = "$($s.backing.volume_serial):$($s.backing.file_id)"
        backend = "FabricSpace"
        path = $s.path
        bytes = [long]$s.length
        alignment = [long]$s.alignment
        data_offset = [long]$s.data_offset
        logical_offset = [long]$s.logical_offset
        header_sha256 = $s.header_sha256
        provider_assignment_status = "RUNTIME_OBSERVED"
    } | ConvertTo-Json -Compress
}
[IO.File]::WriteAllLines($manifest, [string[]]$rows, $utf8)

$index = Out-Path "tensor_index.jsonl"
Invoke-Step (Join-Path $tools "build_nu3200_inventory.py") @("--manifest", $manifest, "--out", $index)
Invoke-Step (Join-Path $tools "reconcile_nu3200_coverage.py") @("--manifest", $manifest, "--index", $index, "--out", (Out-Path "coverage_report.json"))
Invoke-Step (Join-Path $tools "verify_nu3200_spans.py") @("--manifest", $manifest, "--index", $index, "--out", (Out-Path "span_bounds_report.json"))
Invoke-Step (Join-Path $tools "audit_nu3200_shard_completeness.py") @("--manifest", $manifest, "--index", $index, "--out", (Out-Path "shard_completeness_report.json"))
Invoke-Step (Join-Path $tools "audit_nu3200_blk_symmetry.py") @("--manifest", $manifest, "--index", $index, "--out", (Out-Path "blk_symmetry_report.json"))
Invoke-Step (Join-Path $accept "compute_tensor_spans.py") @("--combo", $combo, "--out", (Out-Path "tensor_spans.jsonl"))
Invoke-Step (Join-Path $tools "nu3200_combiner_oracle.py") @("--combo", $combo, "--manifest", $fabricManifest, "--out", (Out-Path "trace_parity.json"))

$oracle = Get-Content -LiteralPath (Out-Path "trace_parity.json") -Raw | ConvertFrom-Json
$coverage = Get-Content -LiteralPath (Out-Path "coverage_report.json") -Raw | ConvertFrom-Json
if ($coverage.tensor_rows -ne $report.summary.tensor_count -or $coverage.tensor_logical_bytes -ne $report.summary.tensor_bytes) {
    throw "Tensor index disagrees with the Fabric layout report"
}
Copy-Item -LiteralPath (Out-Path "shard_completeness_report.json") -Destination (Out-Path "shard_audit.json") -Force
Copy-Item -LiteralPath (Out-Path "coverage_report.json") -Destination (Out-Path "inventory.json") -Force

$names = @("manifest.jsonl", "combo_report.json", "fabric_manifest.bin", "nu3200_scan_summary.json",
    "nuimpl_gap_worklist.json", "tensor_index.jsonl", "gguf_headers.json", "invalid_gguf_metadata.json",
    "coverage_report.json", "span_bounds_report.json", "shard_completeness_report.json",
    "blk_symmetry_report.json", "tensor_spans.jsonl", "trace_parity.json", "shard_audit.json", "inventory.json")
if (-not $CombinerRun) { $CombinerRun = Join-Path (Split-Path -Parent (Resolve-Path -LiteralPath $HeaderDump).Path) "nu_combiner_run.exe" }
if (-not (Test-Path -LiteralPath $CombinerRun -PathType Leaf)) { throw "Combiner runner not found: $CombinerRun" }
$shardPaths = [string[]]@($report.shards | ForEach-Object { [string]$_.path })
$combinerTrace = Out-Path "combiner_trace.json"
& $CombinerRun --out $combinerTrace --window $CombinerWindow @shardPaths
if ($LASTEXITCODE -ne 0) { throw "nu_combiner_run failed with exit code $LASTEXITCODE" }
Invoke-Step (Join-Path $tools "nu_combiner_semantics_oracle.py") (@("--trace", $combinerTrace, "--window", "$CombinerWindow", "--out", (Out-Path "combiner_oracle.json")) + $shardPaths)
$combinerOracle = Get-Content -LiteralPath (Out-Path "combiner_oracle.json") -Raw | ConvertFrom-Json
$names += @("combiner_trace.json", "combiner_oracle.json")
$artifacts = @($names | ForEach-Object {
    [ordered]@{ name = $_; sha256 = (Get-FileHash -LiteralPath (Out-Path $_) -Algorithm SHA256).Hash.ToLowerInvariant() }
})
$fabricOk = $report.status -eq "PASS" -and $report.unoccupied.verified_unmapped -and $oracle.status -eq "PASS"
$receipt = [ordered]@{
    schema_version = "nu3200.evidence.v2"
    generated_utc = [DateTime]::UtcNow.ToString("o")
    commit = (& git -C $RepoRoot rev-parse --short=10 HEAD)
    working_tree_dirty = (@(& git -C $RepoRoot status --porcelain).Count -gt 0)
    tool_sha256 = (Get-FileHash -LiteralPath $HeaderDump -Algorithm SHA256).Hash.ToLowerInvariant()
    shard_count = @($report.shards).Count
    tensor_count = [long]$report.summary.tensor_count
    capacity_bytes = [long]$report.summary.capacity_bytes
    occupied_bytes = [long]$report.summary.occupied_bytes
    unoccupied_bytes = [long]$report.summary.unoccupied_bytes
    occupied_percent = [double]$report.summary.occupied_percent
    unoccupied_verified_unmapped = [bool]$report.unoccupied.verified_unmapped
    layout_verification = $oracle.layout_verification
    combiner_semantics = $oracle.combiner_semantics
    combiner_oracle = $combinerOracle.status
    combiner_scope = $combinerOracle.combiner_scope
    combiner_read_coverage = $combinerOracle.read_coverage
    combiner_window_bytes = [long]$combinerOracle.window
    combiner_verified_bytes = [long]$combinerOracle.verified_bytes
    combiner_tensor_bytes = [long]$combinerOracle.tensor_bytes
    fabric_integration = if ($fabricOk) { "VERIFIED" } else { "NOT_ESTABLISHED" }
    fabric_integration_scope = "FabricSpace placement, backing files, sampled ReadAt parity and unmapped free range"
    manifest_digest_sha256 = $artifacts[0].sha256
    artifacts = $artifacts
    promote = 0
    certified = 0
    release = "HELD"
}
$receiptPath = Out-Path "nu3200_release_signoff_receipt.json"
[IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json -Depth 6), $utf8)
& pwsh -NoProfile -File (Join-Path $accept "Seal-Nu3200EvidenceReceipt.ps1") -ReceiptPath $receiptPath | Out-Null
if ($LASTEXITCODE -ne 0) { throw "Receipt sealing failed" }
& pwsh -NoProfile -File (Join-Path $accept "Test-Nu3200ReceiptDigests.ps1") -ReceiptPath $receiptPath -ManifestPath $manifest -OutReport (Out-Path "digest_verify.json")
if ($LASTEXITCODE -ne 0) { throw "Digest verification failed" }
& pwsh -NoProfile -File (Join-Path $accept "Invoke-Nu3200GateCheck.ps1") -ReceiptPath $receiptPath -ManifestPath $manifest `
    -TensorIndexPath $index -WorklistPath (Out-Path "nuimpl_gap_worklist.json")
$gate = $LASTEXITCODE
& pwsh -NoProfile -File (Join-Path $tools "Test-Nu3200ClosureBundle.ps1") -IndexRoot $OutRoot -AuditRoot $OutRoot
$closure = $LASTEXITCODE
"OCCUPIED_GIB={0:N2} UNOCCUPIED_GIB={1:N2} OCCUPIED_PERCENT={2}" -f ($receipt.occupied_bytes / 1GB), ($receipt.unoccupied_bytes / 1GB), $receipt.occupied_percent
if ($gate -ne 0 -or $closure -ne 0) { exit 1 }
