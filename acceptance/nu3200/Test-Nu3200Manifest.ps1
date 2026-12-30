#Requires -Version 7.0
[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)] [string] $ManifestPath,
    [Parameter(Mandatory = $true)] [string] $AcceptanceRoot,
    [Alias('TargetBytesDecimal')] [long] $CapacityBytes = 3435973836800
)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
$errors = [System.Collections.Generic.List[string]]::new()
$root = [IO.Path]::GetFullPath((Resolve-Path -LiteralPath $AcceptanceRoot).Path)
$seen = [Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
$total = [long]0
$lineNumber = 0

if (-not (Test-Path -LiteralPath $ManifestPath -PathType Leaf)) { $errors.Add("MISSING_MANIFEST") }
else {
    foreach ($line in Get-Content -LiteralPath $ManifestPath) {
        $lineNumber++
        if ([string]::IsNullOrWhiteSpace($line)) { continue }
        try { $entry = $line | ConvertFrom-Json } catch { $errors.Add("INVALID_JSON_LINE:$lineNumber"); continue }
        if (-not ($entry.PSObject.Properties.Name -contains "bytes")) { $errors.Add("MISSING_BYTES:$lineNumber") }
        else {
            try { $total = [long]($total + [long]$entry.bytes) } catch { $errors.Add("INVALID_BYTES:$lineNumber") }
        }
        if ($entry.PSObject.Properties.Name -contains "shard_key") {
            if (-not $seen.Add([string]$entry.shard_key)) { $errors.Add("DUPLICATE_SHARD_KEY:$($entry.shard_key)") }
        }
        if ($entry.PSObject.Properties.Name -contains "path") {
            try {
                $candidate = [IO.Path]::GetFullPath([IO.Path]::Combine($root, [string]$entry.path))
                if (-not ($candidate.Equals($root, [StringComparison]::OrdinalIgnoreCase) -or $candidate.StartsWith($root + [IO.Path]::DirectorySeparatorChar, [StringComparison]::OrdinalIgnoreCase))) { $errors.Add("PATH_ESCAPE:$lineNumber") }
                elseif (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { $errors.Add("MISSING_SHARD:$($entry.path)") }
            } catch { $errors.Add("INVALID_PATH:$lineNumber") }
        }
        if ($entry.PSObject.Properties.Name -contains "sha256" -and [string]$entry.sha256 -notmatch '^[0-9a-fA-F]{64}$') { $errors.Add("INVALID_SHA256:$lineNumber") }
    }
}

if ($total -le 0) { $errors.Add("EMPTY_MANIFEST") }
if ($total -gt $CapacityBytes) { $errors.Add("CAPACITY_EXCEEDED:$total/$CapacityBytes") }
if ($errors.Count) {
    "MANIFEST_PREFLIGHT=BLOCKED PROMOTE=0 CERTIFIED=0 RELEASE=HELD errors=$($errors -join ';')"
    exit 1
}
"MANIFEST_PREFLIGHT=PASS bytes=$total unoccupied=$($CapacityBytes - $total) shards=$($seen.Count)"
exit 0
