#Requires -Version 7.0
[CmdletBinding()]
param([Parameter(Mandatory = $true)] [string] $ReceiptPath)

Set-StrictMode -Version Latest
$ErrorActionPreference = "Stop"
if (-not (Test-Path -LiteralPath $ReceiptPath -PathType Leaf)) { throw "Receipt not found: $ReceiptPath" }
$rawText = Get-Content -LiteralPath $ReceiptPath -Raw
function Assert-NoDuplicateJsonKeys([string] $json, [string] $path) {
    $stack = [Collections.Generic.Stack[object]]::new(); $i = 0
    while ($i -lt $json.Length) {
        $ch = $json[$i]
        if ([char]::IsWhiteSpace($ch)) { $i++; continue }
        if ($ch -eq '{') { $stack.Push(@{ keys = [Collections.Generic.HashSet[string]]::new([StringComparer]::Ordinal); key = $true }); $i++; continue }
        if ($ch -eq '[') { $stack.Push($null); $i++; continue }
        if ($ch -in @('}', ']')) { if ($stack.Count -eq 0) { throw "MALFORMED_JSON:$path" }; [void]$stack.Pop(); $i++; continue }
        if ($ch -eq '"') {
            $start = ++$i; $escaped = $false
            while ($i -lt $json.Length) { $c=$json[$i]; if ($escaped) {$escaped=$false} elseif ($c -eq '\\') {$escaped=$true} elseif ($c -eq '"') {break}; $i++ }
            if ($i -ge $json.Length) { throw "MALFORMED_JSON_STRING:$path" }
            $token = $json.Substring($start, $i-$start); $i++
            $j=$i; while ($j -lt $json.Length -and [char]::IsWhiteSpace($json[$j])) {$j++}
            if ($stack.Count -gt 0 -and $j -lt $json.Length -and $json[$j] -eq ':') { $frame=$stack.Peek(); if ($null -ne $frame -and $frame.key) { if (-not $frame.keys.Add($token)) { throw "DUPLICATE_JSON_KEY:$token" }; $frame.key=$false } }
            continue
        }
        if ($ch -eq ',') { if ($stack.Count -gt 0) { $frame=$stack.Peek(); if ($null -ne $frame) {$frame.key=$true} }; $i++; continue }
        $i++
    }
}
Assert-NoDuplicateJsonKeys $rawText $ReceiptPath
$raw = $rawText | ConvertFrom-Json
$claimed = [string]$raw.receipt_sha256
if ($claimed -notmatch "^[0-9a-f]{64}$") { throw "INVALID_RECEIPT_SHA256: $ReceiptPath" }
$copy = $raw.PSObject.Copy()
if ($copy.PSObject.Properties.Name -contains "receipt_sha256") { $copy.PSObject.Properties.Remove("receipt_sha256") }
$canonical = $copy | ConvertTo-Json -Depth 32 -Compress
$sha = [Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($canonical))
$computed = ([BitConverter]::ToString($sha) -replace "-", "").ToLowerInvariant()
if ($computed -ne $claimed) { throw "SEAL_MISMATCH: claimed=$claimed computed=$computed" }
"SEAL_OK: $ReceiptPath ($computed)"
