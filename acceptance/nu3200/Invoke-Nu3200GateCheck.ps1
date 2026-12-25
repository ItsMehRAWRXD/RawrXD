#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $ReceiptPath = "nu3200_release_signoff_receipt.json",
    [string] $DigestScriptPath = "Test-Nu3200ReceiptDigests.ps1",
    [string] $ManifestPath = "manifest.jsonl",
    [string] $TensorIndexPath = "tensor_index.jsonl",
    [string] $WorklistPath = "nuimpl_gap_worklist.json",
    [long] $TargetBytesDecimal = 3200000000000
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$blockers = [System.Collections.Generic.List[string]]::new()

if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) {
    $blockers.Add("MISSING_RECEIPT")
} elseif (-not (Test-Path -LiteralPath $DigestScriptPath -PathType Leaf)) {
    $blockers.Add("MISSING_DIGEST_SCRIPT")
} else {
    & $DigestScriptPath -ReceiptPath $ReceiptPath -ManifestPath $ManifestPath
    if ($LASTEXITCODE -ne 0) { $blockers.Add("DIGEST_VERIFY_FAILED") }
}

$manifestBytes = [long]0
if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) {
    $blockers.Add("MISSING_MANIFEST")
} else {
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $entry = $line | ConvertFrom-Json } catch {
            $blockers.Add("INVALID_MANIFEST_JSON")
            break
        }
        if ($entry.PSObject.Properties.Name -contains "bytes") {
            try { $manifestBytes = checked($manifestBytes + [long]$entry.bytes) } catch {
                $blockers.Add("MANIFEST_BYTE_OVERFLOW")
                break
            }
        }
    }
    if ($manifestBytes -lt $TargetBytesDecimal) {
        $blockers.Add("COVERAGE_SHORTFALL:$manifestBytes/$TargetBytesDecimal")
    }
}

if (-not (Test-Path -LiteralPath $TensorIndexPath -PathType Leaf)) {
    $blockers.Add("MISSING_TENSOR_INDEX")
}

if (-not (Test-Path -LiteralPath $WorklistPath -PathType Leaf)) {
    $blockers.Add("MISSING_WORKLIST")
} else {
    try { $worklist = Get-Content -LiteralPath $WorklistPath -Raw | ConvertFrom-Json } catch {
        $blockers.Add("INVALID_WORKLIST_JSON")
        $worklist = @()
    }
    $openCount = if ($worklist -is [System.Array]) { @($worklist).Count } elseif ($worklist.PSObject.Properties.Name -contains "items") { @($worklist.items).Count } elseif ($worklist.PSObject.Properties.Name -contains "gaps") { @($worklist.gaps).Count } else { 0 }
    if ($openCount -gt 0) { $blockers.Add("OPEN_WORKLIST_ITEMS:$openCount") }
}

if (Test-Path -LiteralPath $ReceiptPath -PathType Leaf) {
    try { $receipt = Get-Content -LiteralPath $ReceiptPath -Raw | ConvertFrom-Json } catch {
        $blockers.Add("INVALID_RECEIPT_JSON")
        $receipt = $null
    }
    if ($null -ne $receipt) {
        if ($receipt.combiner_semantics -ne "VERIFIED_ORACLE") { $blockers.Add("COMBINER_SEMANTICS=$($receipt.combiner_semantics)") }
        if ($receipt.fabric_integration -ne "VERIFIED") { $blockers.Add("FABRIC_INTEGRATION=$($receipt.fabric_integration)") }
    }
}

if ($blockers.Count -gt 0) {
    "PROMOTE=0 CERTIFIED=0 RELEASE=HELD"
    "GATE_RESULT=HELD PROMOTE=0 CERTIFIED=0 RELEASE=HELD blockers=$($blockers -join ';')"
    exit 1
}

"PROMOTE=0 CERTIFIED=0 RELEASE=HELD"
"GATE_RESULT=READY_FOR_REVIEW PROMOTE=0 CERTIFIED=0 RELEASE=HELD"
exit 0
