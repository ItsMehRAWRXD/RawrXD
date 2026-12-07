#requires -Version 5.1
# Fail-closed release integrity. This verifies a manifest's exact bytes but
# NEVER grants production certification without the independent runtime gates.
[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot '../evidence/release_manifest.json'),
    [string]$ArtifactsDir = (Join-Path $PSScriptRoot '../build/bin/Release'),
    [string]$ReceiptsDir = (Join-Path $PSScriptRoot '../evidence')
)
$ErrorActionPreference = 'Stop'
$fail = New-Object 'System.Collections.Generic.List[string]'

function Resolve-UnderRoot([string]$Root, [string]$Relative) {
    if ([string]::IsNullOrWhiteSpace($Relative) -or
        [IO.Path]::IsPathRooted($Relative) -or
        $Relative -match '^[A-Za-z]:' -or
        $Relative -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "unsafe manifest path: $Relative"
    }
    $base = [IO.Path]::GetFullPath($Root).TrimEnd([char[]]@([char]'/',[char]'\'))
    $resolved = [IO.Path]::GetFullPath((Join-Path $base $Relative))
    $prefix = $base + [IO.Path]::DirectorySeparatorChar
    if (-not $resolved.StartsWith($prefix, [StringComparison]::OrdinalIgnoreCase)) {
        throw "manifest path escapes root: $Relative"
    }
    return $resolved
}

function Check-Entry([object]$Entry, [string]$Root,
                     [string]$PathProperty, [hashtable]$Seen, [string]$Kind) {
    if ($null -eq $Entry) {
        $fail.Add("EMPTY $Kind entry")
        return
    }
    $relative = [string]$Entry.$PathProperty
    $expected = [string]$Entry.sha256
    if ([string]::IsNullOrWhiteSpace($relative) -or
        [string]::IsNullOrWhiteSpace($expected) -or
        $expected -notmatch '^[0-9a-fA-F]{64}$') {
        $fail.Add("INVALID $Kind entry or SHA-256: $relative")
        return
    }
    $key = $relative.ToLowerInvariant()
    if ($Seen.ContainsKey($key)) {
        $fail.Add("DUPLICATE $Kind path: $relative")
        return
    }
    $Seen[$key] = $true
    try {
        $path = Resolve-UnderRoot $Root $relative
        # Release artifacts must be plain filenames, not aliases to an
        # arbitrary path elsewhere under the install tree.
        if ($Kind -eq 'artifact' -and
            ($relative.Contains('/') -or $relative.Contains('\') -or
             $relative -eq '.' -or $relative -eq '..')) {
            throw "artifact must be a single basename: $relative"
        }
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
            $fail.Add("MISSING $Kind file: $relative")
            return
        }
        if ((Get-Item -LiteralPath $path).Length -eq 0) {
            $fail.Add("EMPTY $Kind file: $relative")
            return
        }
        # Do not certify via a symlink or junction escaping the trusted tree.
        $item = Get-Item -LiteralPath $path -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            $fail.Add("REPARSE POINT $Kind: $relative")
            return
        }
        $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
        if (-not $actual.Equals($expected, [StringComparison]::OrdinalIgnoreCase)) {
            $fail.Add("HASH MISMATCH $Kind: $relative")
        }
    } catch {
        $fail.Add("INVALID $Kind path: $relative ($($_.Exception.Message))")
    }
}

if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    $fail.Add("MISSING manifest: $Manifest")
} else {
    try {
        $m = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
        if ($null -eq $m -or $null -eq $m.artifacts -or
            @($m.artifacts).Count -eq 0) {
            $fail.Add('EMPTY artifact inventory in release manifest')
        } else {
            $seenArtifacts = @{}
            foreach ($a in @($m.artifacts)) {
                Check-Entry $a $ArtifactsDir 'name' $seenArtifacts 'artifact'
            }
        }
        # Receipts must be declared and SHA-pinned by the same release
        # manifest; a historical hardcoded F: receipt is not run evidence.
        if ($null -eq $m -or $null -eq $m.receipts -or
            @($m.receipts).Count -eq 0) {
            $fail.Add('MISSING SHA-256-pinned acceptance receipts')
        } else {
            $seenReceipts = @{}
            foreach ($r in @($m.receipts)) {
                Check-Entry $r $ReceiptsDir 'path' $seenReceipts 'receipt'
            }
        }
        if ($null -ne $m -and $m.certified -and
            [string]$m.certified -ne '0' -and
            [string]$m.certified -ne 'False') {
            $fail.Add('MANIFEST CERTIFIED without independent runtime gates')
        }
    } catch {
        $fail.Add("MANIFEST parse/validation failure: $($_.Exception.Message)")
    }
}
if ($fail.Count -eq 0) {
    Write-Host 'RELEASE_INTEGRITY=PASS'
    Write-Host 'CERTIFIED=0 (held: independent runtime gates not proven here)'
    exit 0
}
Write-Host 'RELEASE_INTEGRITY=FAIL'
foreach ($item in $fail) { Write-Host "  - $item" }
exit 3
