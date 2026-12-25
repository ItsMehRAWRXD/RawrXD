#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$AuditDir = 'E:\nu3200_audit',
    [string]$IndexDir = 'E:\nu3200_idx',
    [string]$OutPackJson = 'E:\nu3200_idx\evidence_pack.json',
    [string[]]$ExtraFiles = @()
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$candidates = [System.Collections.Generic.List[string]]::new()
foreach($name in @('manifest.jsonl')) { $candidates.Add((Join-Path $AuditDir $name)) }
foreach($name in @('tensor_index.jsonl','coverage_report.json','shard_completeness_report.json','span_bounds_report.json','blk_symmetry_report.json','combo_report.json','nu3200_scan_summary.json','nuimpl_gap_worklist.json','nu3200_release_signoff_receipt.json')) { $candidates.Add((Join-Path $IndexDir $name)) }
foreach($path in $ExtraFiles) { if(-not [string]::IsNullOrWhiteSpace($path)) { $candidates.Add($path) } }

$entries = foreach($path in ($candidates | Select-Object -Unique)) {
    if(Test-Path -LiteralPath $path -PathType Leaf) {
        $item=Get-Item -LiteralPath $path
        [pscustomobject]@{ path=$item.FullName; present=$true; bytes=[int64]$item.Length; sha256=(Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash.ToLowerInvariant(); last_write=$item.LastWriteTimeUtc.ToString('o') }
    } else {
        [pscustomobject]@{ path=$path; present=$false; bytes=[int64]0; sha256=$null; last_write=$null }
    }
}
$present=@($entries|Where-Object present)
$pack=[ordered]@{schema_version=1;captured_utc=[DateTime]::UtcNow.ToString('o');total_present_bytes=[int64](($entries|Measure-Object bytes -Sum).Sum);target_bytes_decimal=[int64]3200000000000;promote=0;certified=0;release_decision='HELD';fabric_integration='NOT_ESTABLISHED';combiner_semantics='ORACLE_REQUIRED';artifacts=@($entries)}
$dir=Split-Path -Parent $OutPackJson;if($dir){New-Item -ItemType Directory -Path $dir -Force|Out-Null};$pack|ConvertTo-Json -Depth 5|Set-Content -LiteralPath $OutPackJson -Encoding UTF8
Write-Output "EVIDENCE_PACK=$OutPackJson present=$($present.Count)/$(@($entries).Count) bytes=$($pack.total_present_bytes) RELEASE=HELD"
