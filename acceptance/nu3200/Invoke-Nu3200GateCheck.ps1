#Requires -Version 7.0
[CmdletBinding()]
param(
    [string] $ReceiptPath = "nu3200_release_signoff_receipt.json",
    [string] $DigestScriptPath = (Join-Path $PSScriptRoot "Test-Nu3200ReceiptDigests.ps1"),
    [string] $ManifestPath = "manifest.jsonl",
    [string] $TensorIndexPath = "tensor_index.jsonl",
    [string] $WorklistPath = "nuimpl_gap_worklist.json",
    [Alias("TargetBytesDecimal")] [long] $CapacityBytes = 3435973836800
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$blockers = [System.Collections.Generic.List[string]]::new()

if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) {
    $blockers.Add("MISSING_RECEIPT")
} elseif (-not (Test-Path -LiteralPath $DigestScriptPath -PathType Leaf)) {
    $blockers.Add("MISSING_DIGEST_SCRIPT")
} elseif (Test-Path -LiteralPath $ManifestPath -PathType Leaf) {
    & pwsh -NoProfile -File $DigestScriptPath -ReceiptPath $ReceiptPath -ManifestPath $ManifestPath | Out-Null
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
            try { $manifestBytes = [long]($manifestBytes + [long]$entry.bytes) } catch {
                $blockers.Add("MANIFEST_BYTE_OVERFLOW")
                break
            }
        }
    }
    if ($manifestBytes -le 0) { $blockers.Add("EMPTY_MANIFEST") }
    if ($manifestBytes -gt $CapacityBytes) { $blockers.Add("CAPACITY_EXCEEDED:$manifestBytes/$CapacityBytes") }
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
        $names = $receipt.PSObject.Properties.Name
        foreach ($field in @("layout_verification", "combiner_semantics", "fabric_integration", "occupied_bytes", "unoccupied_bytes", "unoccupied_verified_unmapped")) {
            if ($names -notcontains $field) { $blockers.Add("MISSING_FIELD:$field") }
        }
        if ($names -contains "layout_verification" -and $receipt.layout_verification -ne "LAYOUT_VERIFIED") { $blockers.Add("LAYOUT_VERIFICATION=$($receipt.layout_verification)") }
        # The combiner covers model-byte layout, reads and digests only.
        if ($names -contains "combiner_semantics" -and $receipt.combiner_semantics -ne "LAYOUT_VERIFIED") { $blockers.Add("COMBINER_SEMANTICS_UNSUPPORTED=$($receipt.combiner_semantics)") }
        if ($names -contains "combiner_oracle" -and $receipt.combiner_oracle -ne "PASS") { $blockers.Add("COMBINER_ORACLE=$($receipt.combiner_oracle)") }
        if ($names -contains "fabric_integration" -and $receipt.fabric_integration -ne "VERIFIED") { $blockers.Add("FABRIC_INTEGRATION=$($receipt.fabric_integration)") }
        if ($names -contains "occupied_bytes" -and [long]$receipt.occupied_bytes -ne $manifestBytes) { $blockers.Add("OCCUPIED_MISMATCH") }
        if ($names -contains "unoccupied_bytes" -and [long]$receipt.unoccupied_bytes -ne ($CapacityBytes - $manifestBytes)) { $blockers.Add("UNOCCUPIED_MISMATCH") }
        if ($names -contains "unoccupied_verified_unmapped" -and $receipt.unoccupied_verified_unmapped -ne $true) { $blockers.Add("UNOCCUPIED_NOT_PROVEN_UNMAPPED") }
    }
}

if ($blockers.Count -gt 0) {
    "PROMOTE=0 CERTIFIED=0 RELEASE=HELD"
    "GATE_RESULT=HELD PROMOTE=0 CERTIFIED=0 RELEASE=HELD blockers=$($blockers -join ';')"
    exit 1
}

"PROMOTE=0 CERTIFIED=0 RELEASE=HELD"
"GATE_RESULT=READY_FOR_REVIEW SCOPE=LAYOUT COMBINER_SEMANTICS=LAYOUT_VERIFIED PROMOTE=0 CERTIFIED=0 RELEASE=HELD"
exit 0
