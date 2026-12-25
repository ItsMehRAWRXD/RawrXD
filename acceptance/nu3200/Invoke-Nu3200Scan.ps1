[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string] $ShardDirectory,

    [string] $HeaderDump = "gguf_3200g_header_dump.exe",
    [string] $OutputDirectory = "",
    [UInt64] $TargetGiB = 0,
    [UInt64] $HeaderCap = 33554432,
    [UInt64] $Alignment = 4096,
    [switch] $AllowMissing
)

$ErrorActionPreference = "Stop"

if (-not (Test-Path -LiteralPath $ShardDirectory -PathType Container)) {
    throw "Shard directory does not exist: $ShardDirectory"
}

$shards = @(Get-ChildItem -LiteralPath $ShardDirectory -Filter "*.gguf" -File |
    Sort-Object Name, FullName |
    Select-Object -ExpandProperty FullName)
if ($shards.Count -eq 0) {
    throw "No .gguf shards found in $ShardDirectory"
}

if (-not (Test-Path -LiteralPath $HeaderDump -PathType Leaf)) {
    $resolved = Get-Command $HeaderDump -ErrorAction SilentlyContinue
    if ($null -eq $resolved) {
        throw "Header dumper not found: $HeaderDump. Build or provide gguf_3200g_header_dump.exe."
    }
    $HeaderDump = $resolved.Source
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = $ShardDirectory
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$observedBytes = [UInt64]((Get-Item -LiteralPath $shards | Measure-Object -Property Length -Sum).Sum)
if ($TargetGiB -eq 0) {
    $TargetGiB = [UInt64][Math]::Ceiling($observedBytes / 1GB)
}

$reportPath = Join-Path $OutputDirectory "combo_report.json"
$synthPath = Join-Path $OutputDirectory "nuimpl_observed.bin"
$args = @(
    "--format", "json",
    "--align", $Alignment,
    "--header-cap", $HeaderCap,
    "--target-gib", $TargetGiB,
    "--synth-out", $synthPath
) + $shards

$jsonText = & $HeaderDump @args
if ($LASTEXITCODE -ne 0 -and -not $AllowMissing) {
    throw "Header scan failed with exit code $LASTEXITCODE"
}
$jsonText | Out-File -LiteralPath $reportPath -Encoding utf8

$report = $jsonText -join "`n" | ConvertFrom-Json
$reportSum = [UInt64](($report.shards | Measure-Object -Property observed_bytes -Sum).Sum)
$summary = [ordered]@{
    shard_directory = (Resolve-Path -LiteralPath $ShardDirectory).Path
    shard_count = $shards.Count
    disk_bytes = $observedBytes
    report_observed_bytes = $reportSum
    delta_bytes = [Int64]$observedBytes - [Int64]$reportSum
    target_gib = $TargetGiB
    header_cap = $HeaderCap
    alignment = $Alignment
    present_bytes = $report.summary.present_bytes
    unimplemented_bytes = $report.summary.unimplemented_bytes
    missing_shard_bytes = $report.summary.missing_shard_bytes
    overlap_count = $report.summary.overlap_count
    alignment_violations = $report.summary.alignment_violations
    synth_span_count = $report.summary.synth_span_count
    report_path = $reportPath
}

$bad = @($report.shards | Where-Object {
    (-not $_.present) -or $_.scan_status -ne "ok" -or
    ([UInt64]$_.data_offset -ge $HeaderCap)
})
$summary["failed_shards"] = $bad.Count
$summary["verdict"] = if ($bad.Count -eq 0 -and $summary.delta_bytes -eq 0 -and
    $summary.unimplemented_bytes -eq 0 -and $summary.missing_shard_bytes -eq 0 -and
    $summary.overlap_count -eq 0 -and $summary.alignment_violations -eq 0) { "PASS" } else { "REVIEW" }

$summary | ConvertTo-Json -Depth 5 | Out-File -LiteralPath (Join-Path $OutputDirectory "nu3200_scan_summary.json") -Encoding utf8
$bad | ConvertTo-Json -Depth 8 | Out-File -LiteralPath (Join-Path $OutputDirectory "nuimpl_gap_worklist.json") -Encoding utf8
$summary | ConvertTo-Json -Depth 5

if ($summary.verdict -ne "PASS") { exit 2 }
