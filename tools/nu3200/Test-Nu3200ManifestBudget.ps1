#Requires -Version 7.0
[CmdletBinding()]
param(
    [string]$ManifestPath = "E:\nu3200_audit\manifest.jsonl",
    [int64]$TargetDecimal = 3200000000000,
    [int64]$TargetBinary = 3200 * 1GiB
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$bad=@(); $total=[int64]0; $lineNo=0
foreach($line in Get-Content -LiteralPath $ManifestPath -Encoding UTF8){
    $lineNo++; if([string]::IsNullOrWhiteSpace($line)){continue}
    $row=$line|ConvertFrom-Json; $path=[string]$row.path; $bytes=[int64]$row.bytes
    $exists=Test-Path -LiteralPath $path -PathType Leaf
    if(-not $exists -or $bytes -le 0 -or $row.backend -notin @('MemoryBackend','FileBackend','PackagePhysicalBackend','RomPhysicalBackend')){
        $bad += [pscustomobject]@{line=$lineNo; shard_id=$row.shard_id; backend=$row.backend; bytes=$bytes; exists=$exists; path=$path}
    }
    $total += $bytes
}
$result=[ordered]@{total_bytes=$total; total_gib=[math]::Round($total/1GiB,3); meets_decimal_3200gb=($total -ge $TargetDecimal); meets_binary_3200gib=($total -ge $TargetBinary); invalid_entries=$bad.Count; fabric_integration='NOT_ESTABLISHED'; release_decision='HELD'}
$result|ConvertTo-Json
if($bad.Count -gt 0){$bad|Format-Table -AutoSize; exit 1}
if($total -lt $TargetDecimal){exit 2}
