[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)]
    [string[]] $ShardDirectory,

    [string] $HeaderDump = "gguf_3200g_header_dump.exe",
    [string] $OutputDirectory = "",
    [UInt64] $TargetGiB = 3200,
    [UInt64] $HeaderCap = 33554432,
    [UInt64] $Alignment = 4096,
    [switch] $AllowMissing
)

$ErrorActionPreference = "Stop"

$shards = @(foreach ($dir in $ShardDirectory) {
    if (-not (Test-Path -LiteralPath $dir -PathType Container)) {
        throw "Shard directory does not exist: $dir"
    }
    $found = @(Get-ChildItem -LiteralPath $dir -Filter "*.gguf" -File | Sort-Object Name, FullName)
    if ($found.Count -eq 0) { throw "No .gguf shards found in $dir" }
    $found
})

if (-not (Test-Path -LiteralPath $HeaderDump -PathType Leaf)) {
    $resolved = Get-Command $HeaderDump -ErrorAction SilentlyContinue
    if ($null -eq $resolved) {
        throw "Header dumper not found: $HeaderDump. Build or provide gguf_3200g_header_dump.exe."
    }
    $HeaderDump = $resolved.Source
}

if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    throw "OutputDirectory is required so evidence is not written beside the model shards."
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

[UInt64] $observedBytes = 0
foreach ($s in $shards) { $observedBytes += [UInt64]$s.Length }

$reportPath = Join-Path $OutputDirectory "combo_report.json"
$manifestPath = Join-Path $OutputDirectory "fabric_manifest.bin"
$dumpArgs = @(
    "--format", "json",
    "--align", $Alignment,
    "--header-cap", $HeaderCap,
    "--target-gib", $TargetGiB,
    "--manifest-out", $manifestPath
) + @($shards | ForEach-Object FullName)

$previous = [Console]::OutputEncoding
[Console]::OutputEncoding = [Text.UTF8Encoding]::new($false)
try {
    $jsonText = (& $HeaderDump @dumpArgs) -join "`n"
    $dumpExit = $LASTEXITCODE
} finally { [Console]::OutputEncoding = $previous }
if ($dumpExit -eq 2 -or [string]::IsNullOrWhiteSpace($jsonText)) {
    throw "Header scan failed with exit code $dumpExit"
}
[IO.File]::WriteAllText($reportPath, $jsonText + "`n", [Text.UTF8Encoding]::new($false))

$report = $jsonText | ConvertFrom-Json
[UInt64] $reportSum = 0
foreach ($s in $report.shards) { $reportSum += [UInt64]$s.observed_bytes }
$r = $report.summary
$summary = [ordered]@{
    shard_directory = @($ShardDirectory | ForEach-Object { (Resolve-Path -LiteralPath $_).Path })
    shard_count = $shards.Count
    disk_bytes = $observedBytes
    report_observed_bytes = $reportSum
    delta_bytes = [Int64]$observedBytes - [Int64]$reportSum
    target_gib = $TargetGiB
    header_cap = $HeaderCap
    alignment = $Alignment
    capacity_bytes = $r.capacity_bytes
    occupied_bytes = $r.occupied_bytes
    unoccupied_bytes = $r.unoccupied_bytes
    occupied_percent = $r.occupied_percent
    unoccupied_verified_unmapped = $report.unoccupied.verified_unmapped
    present_bytes = $r.present_bytes
    unimplemented_bytes = $r.unimplemented_bytes
    missing_shards = $r.missing_shards
    overlap_count = $r.overlap_count
    alignment_violations = $r.alignment_violations
    lineage_faults = $r.lineage_faults
    tensor_count = $r.tensor_count
    report_path = $reportPath
    fabric_manifest_path = $manifestPath
}

$bad = @($report.shards | Where-Object {
    (-not $_.present) -or $_.scan_status -ne "ok" -or
    ([UInt64]$_.data_offset -ge $HeaderCap)
})
$summary["failed_shards"] = $bad.Count
$summary["verdict"] = if ($dumpExit -eq 0 -and $bad.Count -eq 0 -and $summary.delta_bytes -eq 0 -and
    $summary.unimplemented_bytes -eq 0 -and $summary.missing_shards -eq 0 -and
    $summary.overlap_count -eq 0 -and $summary.alignment_violations -eq 0 -and
    $summary.lineage_faults -eq 0 -and $summary.unoccupied_verified_unmapped) { "PASS" } else { "REVIEW" }

$utf8 = [Text.UTF8Encoding]::new($false)
[IO.File]::WriteAllText((Join-Path $OutputDirectory "nu3200_scan_summary.json"), ($summary | ConvertTo-Json -Depth 5), $utf8)
$work = [ordered]@{ items = @($bad | ForEach-Object { [ordered]@{ path = $_.path; scan_status = $_.scan_status } }) }
[IO.File]::WriteAllText((Join-Path $OutputDirectory "nuimpl_gap_worklist.json"), ($work | ConvertTo-Json -Depth 5), $utf8)
$summary | ConvertTo-Json -Depth 5

if ($summary.verdict -ne "PASS" -and -not $AllowMissing) { exit 2 }
exit 0
