#Requires -Version 7.0
[CmdletBinding(SupportsShouldProcess=$true)]
param([string]$ArchiveRoot='E:\nu3200_archive',[string]$RepoRoot='F:\rawrxd',[string]$RestoreRelPath='', [string]$OutReportJson='E:\nu3200_archive\archive_verify.json')
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop';$index=Join-Path $ArchiveRoot 'archive_index.jsonl';if(-not(Test-Path -LiteralPath $index -PathType Leaf)){throw "Archive index not found: $index"}
$results=@();$failures=0
foreach($line in Get-Content $index){if([string]::IsNullOrWhiteSpace($line)){continue};$r=$line|ConvertFrom-Json;$blob=[string]$r.archive_blob;$expected=([string]$r.sha256).ToLowerInvariant();$status='MISSING_BLOB';$actual=$null
 if(Test-Path -LiteralPath $blob -PathType Leaf){$actual=(Get-FileHash -LiteralPath $blob -Algorithm SHA256).Hash.ToLowerInvariant();$status=if($actual -eq $expected){'MATCH'}else{'HASH_MISMATCH'}}
 if($status -ne 'MATCH'){$failures++};$results+=[pscustomobject]@{source_rel=$r.source_rel;blob=$blob;status=$status;sha256=$actual}
 if($RestoreRelPath -and $status -eq 'MATCH' -and [string]$r.source_rel -ieq ($RestoreRelPath -replace '/','\')){$dest=Join-Path $RepoRoot $r.source_rel;if($PSCmdlet.ShouldProcess($dest,'Restore quarantined artifact')){New-Item -ItemType Directory (Split-Path $dest) -Force|Out-Null;Copy-Item $blob $dest -Force}}
}
$report=[ordered]@{verified_utc=[DateTime]::UtcNow.ToString('o');total=$results.Count;failures=$failures;passed=($failures -eq 0);entries=$results};$report|ConvertTo-Json -Depth 6|Set-Content $OutReportJson -Encoding UTF8;Write-Output "ARCHIVE_VERIFY=$(if($failures){'FAIL'}else{'PASS'}) total=$($results.Count) failures=$failures";if($failures){exit 1}
