#Requires -Version 7.0
[CmdletBinding()]
param([string]$IndexRoot='E:\nu3200_idx',[string]$AuditRoot='E:\nu3200_audit')
Set-StrictMode -Version Latest;$ErrorActionPreference='Stop'
$required=@((Join-Path $AuditRoot 'manifest.jsonl'),(Join-Path $IndexRoot 'shard_audit.json'),(Join-Path $IndexRoot 'tensor_index.jsonl'),(Join-Path $IndexRoot 'tensor_spans.jsonl'),(Join-Path $IndexRoot 'inventory.json'),(Join-Path $IndexRoot 'trace_parity.json'),(Join-Path $IndexRoot 'digest_verify.json'),(Join-Path $IndexRoot 'nu3200_release_signoff_receipt.json'))
$missing=@($required|Where-Object{ -not(Test-Path -LiteralPath $_ -PathType Leaf)})
if($missing.Count){Write-Output "CLOSURE_BUNDLE=INCOMPLETE missing=$($missing -join ',')";exit 1}
$r=Get-Content (Join-Path $IndexRoot 'nu3200_release_signoff_receipt.json') -Raw|ConvertFrom-Json;$d=Get-Content (Join-Path $IndexRoot 'digest_verify.json') -Raw|ConvertFrom-Json;$p=Get-Content (Join-Path $IndexRoot 'trace_parity.json') -Raw|ConvertFrom-Json
if(-not $d.passed -or [int]$d.failures -ne 0){Write-Output 'CLOSURE_BUNDLE=FAIL reason=DIGEST_MISMATCH';exit 1}
if($p.status -ne 'PASS' -or [int]$p.findings_count -ne 0){Write-Output 'CLOSURE_BUNDLE=FAIL reason=TRACE_PARITY_FAIL';exit 1}
if([int]$r.promote -ne 0 -or [int]$r.certified -ne 0 -or $r.release -ne 'HELD'){Write-Output 'CLOSURE_BUNDLE=FAIL reason=UNAPPROVED_FLAGS';exit 1}
Write-Output 'CLOSURE_BUNDLE=STAGED_FOR_HUMAN_SIGNOFF PROMOTE=0 CERTIFIED=0 RELEASE=HELD';exit 0
