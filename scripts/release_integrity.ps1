#requires -Version 5.1
# Fail-closed release integrity. Validated bytes are NOT a GPU/runtime seal.
[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot '../evidence/release_manifest.json'),
    [string]$ArtifactsDir = (Join-Path $PSScriptRoot '../build/bin/Release'),
    [string]$ReceiptsDir = (Join-Path $PSScriptRoot '../evidence')
)
$ErrorActionPreference = 'Stop'
$errors = New-Object 'System.Collections.Generic.List[string]'

function Resolve-ReleasePath([string]$Root, [string]$Relative) {
    if ([string]::IsNullOrWhiteSpace($Relative) -or
        [IO.Path]::IsPathRooted($Relative) -or
        $Relative -match '^[A-Za-z]:' -or
        $Relative -match '(^|[\\/])\.\.([\\/]|$)') {
        throw "Unsafe release relative path: $Relative"
    }
    $base = [IO.Path]::GetFullPath($Root)
    $candidate = [IO.Path]::GetFullPath((Join-Path $base $Relative))
    $prefix = $base.TrimEnd([IO.Path]::DirectorySeparatorChar,
                             [IO.Path]::AltDirectorySeparatorChar) +
              [IO.Path]::DirectorySeparatorChar
    if (-not $candidate.StartsWith($prefix,
            [StringComparison]::OrdinalIgnoreCase)) {
        throw "Release path escapes root: $Relative"
    }
    # Do not follow a junction/symlink at any level of an acceptance path.
    $parent = Split-Path -Parent $candidate
    while ($parent.Length -ge $base.Length -and
           $parent.StartsWith($base, [StringComparison]::OrdinalIgnoreCase)) {
        if (Test-Path -LiteralPath $parent) {
            $p = Get-Item -LiteralPath $parent -Force
            if (($p.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw "Acceptance path parent is a reparse point: $parent"
            }
        }
        if ($parent -eq $base) { break }
        $parent = Split-Path -Parent $parent
    }
    return $candidate
}

function Verify-Entries([object[]]$Entries, [string]$Root,
                        [string]$Key, [string]$Kind) {
    if ($null -eq $Entries -or $Entries.Count -eq 0) {
        $errors.Add("Missing $Kind inventory")
        return
    }
    $seen = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($item in $Entries) {
        $relative = [string]$item.$Key
        $sha = [string]$item.sha256
        if ([string]::IsNullOrWhiteSpace($relative) -or
            $sha -notmatch '^[0-9a-fA-F]{64}$' -or
            -not $seen.Add($relative)) {
            $errors.Add("Invalid/duplicate $Kind entry: $relative")
            continue
        }
        try {
            if ($Kind -eq 'artifact' -and
                ($relative.Contains('/') -or $relative.Contains('\'))) {
                throw "Artifact path must be a basename"
            }
            $path = Resolve-ReleasePath $Root $relative
            if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
                throw "Missing file"
            }
            $file = Get-Item -LiteralPath $path -Force
            if ($file.Length -eq 0 -or
                (($file.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
                throw "Empty or redirected file"
            }
            $actual = (Get-FileHash -LiteralPath $path -Algorithm SHA256).Hash
            if (-not $actual.Equals($sha, [StringComparison]::OrdinalIgnoreCase)) {
                throw "SHA-256 mismatch"
            }
        } catch {
            $errors.Add("Invalid $Kind $relative : $($_.Exception.Message)")
        }
    }
}

if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
    $errors.Add("Missing release manifest: $Manifest")
} else {
    try {
        $m = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
        Verify-Entries @($m.artifacts) $ArtifactsDir 'name' 'artifact'
        Verify-Entries @($m.receipts) $ReceiptsDir 'path' 'receipt'
        if ([string]$m.certified -and [string]$m.certified -notin @('0','False')) {
            $errors.Add('Manifest attempts unsupported certification promotion')
        }
    } catch {
        $errors.Add("Manifest validation failure: $($_.Exception.Message)")
    }
}
if ($errors.Count) {
    Write-Host 'RELEASE_INTEGRITY=FAIL'
    foreach ($item in $errors) { Write-Host " - $item" }
    exit 3
}
Write-Host 'RELEASE_INTEGRITY=PASS'
Write-Host 'CERTIFIED=0 (runtime, dual-GPU and numerical parity gates still required)'
exit 0
