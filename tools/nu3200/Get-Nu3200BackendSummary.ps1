#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$ManifestPath = "E:\nu3200_audit\manifest.jsonl",
    [string]$OutJsonPath = "E:\nu3200_idx\backend_summary.json"
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$rows = @{}
$lineNo = 0
foreach ($line in Get-Content -LiteralPath $ManifestPath -Encoding UTF8) {
    $lineNo++
    if ([string]::IsNullOrWhiteSpace($line)) { continue }
    $row = $line | ConvertFrom-Json
    if ($row.backend -notin @('MemoryBackend','FileBackend','PackagePhysicalBackend','RomPhysicalBackend')) {
        throw "Line $lineNo has an unknown backend: $($row.backend)"
    }
    $bytes = [int64]$row.bytes
    if ($bytes -lt 0) { throw "Line $lineNo has negative bytes" }
    $key = [string]$row.backend
    if (-not $rows.ContainsKey($key)) { $rows[$key] = [ordered]@{ backend=$key; shards=0; bytes=[int64]0 } }
    $rows[$key].shards++
    $rows[$key].bytes += $bytes
}
$backends = @($rows.Values | ForEach-Object {
    [pscustomobject]@{ backend=$_.backend; shards=[int]$_.shards; bytes=[int64]$_.bytes; gib=[math]::Round($_.bytes / 1GiB, 3) }
} | Sort-Object bytes -Descending)
$summary = [ordered]@{
    schema_version=1; generated_utc=[DateTime]::UtcNow.ToString('o')
    manifest_path=(Resolve-Path -LiteralPath $ManifestPath).Path
    total_shards=[int](($backends | Measure-Object shards -Sum).Sum)
    total_bytes=[int64](($backends | Measure-Object bytes -Sum).Sum)
    backends=$backends
    fabric_integration='NOT_ESTABLISHED'; release_decision='HELD'
}
$dir=Split-Path -Parent $OutJsonPath; if($dir){New-Item -ItemType Directory -Path $dir -Force|Out-Null}
$summary | ConvertTo-Json -Depth 5 | Set-Content -LiteralPath $OutJsonPath -Encoding UTF8
Write-Output $OutJsonPath
