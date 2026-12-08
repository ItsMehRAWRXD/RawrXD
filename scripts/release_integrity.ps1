#requires -Version 5.1
# Release evidence verifier. Valid hashes bind evidence to this source revision,
# but do NOT themselves certify GPU runtime, GUI operation or a deployment.
[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot '../evidence/release_manifest.json'),
    [string]$ArtifactsDir = (Join-Path $PSScriptRoot '../build/bin/Release'),
    [string]$ReceiptsDir = (Join-Path $PSScriptRoot '../evidence/RECEIPTS_2026-11-25'),
    [string]$ExpectedCommitSha = $env:GITHUB_SHA
)
$ErrorActionPreference = 'Stop'
$failures = New-Object 'System.Collections.Generic.List[string]'
$requiredReceipts = @('RECEIPT_001.txt','RECEIPT_002_crash_filter.txt','INTEGRATION_RECEIPT.txt')

function Add-Failure([string]$reason) {
    [void]$script:failures.Add($reason)
}
function Test-Digest([string]$value, [int]$length) {
    return (-not [string]::IsNullOrWhiteSpace($value) -and
        $value.Length -eq $length -and $value -cmatch '^[0-9a-fA-F]+$' -and
        $value -notmatch '^0+$')
}
function Test-LeafName([string]$name) {
    if ([string]::IsNullOrWhiteSpace($name) -or $name.Length -gt 255 -or
        $name -match '[/\\:\x00-\x1f\x7f]' -or $name -in @('.','..') -or
        $name.EndsWith('.') -or $name.EndsWith(' ') -or
        $name.IndexOfAny([IO.Path]::GetInvalidFileNameChars()) -ge 0 -or
        $name -match '^(?i:con|prn|aux|nul|com[1-9]|lpt[1-9])(?:\..*)?$') {
        return $false
    }
    return $true
}
function Get-SafeFile([string]$directory, [string]$name) {
    if (-not (Test-LeafName $name)) { throw "unsafe basename: $name" }
    $root = [IO.Path]::GetFullPath($directory)
    $path = [IO.Path]::GetFullPath((Join-Path $root $name))
    if (-not [IO.Path]::GetDirectoryName($path).Equals(
        $root,[StringComparison]::OrdinalIgnoreCase)) {
        throw "file escapes release root: $name"
    }
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        throw "missing file: $name"
    }
    $item = Get-Item -LiteralPath $path -Force
    # Large REAPSELF model packages can exceed 10 GiB; artifact hashes
    # are streamed by Get-FileHash, so never impose an arbitrary model cap.
    # The mandatory JSON receipts below remain separately bounded to 1 MiB.
    if ($item.Length -le 0 -or
        (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw "invalid or redirected file: $name"
    }
    return $item
}
function Assert-FileHash([IO.FileInfo]$item, [string]$expected) {
    if (-not (Test-Digest $expected 64)) { throw "invalid expected SHA-256" }
    $length = $item.Length
    $lastWrite = $item.LastWriteTimeUtc
    $actual = (Get-FileHash -LiteralPath $item.FullName -Algorithm SHA256).Hash
    $after = Get-Item -LiteralPath $item.FullName -Force
    if ($after.Length -ne $length -or $after.LastWriteTimeUtc -ne $lastWrite -or
        (($after.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0)) {
        throw "file changed during verification: $($item.Name)"
    }
    if (-not $actual.Equals($expected,[StringComparison]::OrdinalIgnoreCase)) {
        throw "SHA-256 mismatch: $($item.Name)"
    }
}

try {
    if (-not (Test-Digest $ExpectedCommitSha 40)) {
        throw 'Missing or invalid expected source revision binding'
    }
    foreach ($root in @($ArtifactsDir,$ReceiptsDir)) {
        if (-not (Test-Path -LiteralPath $root -PathType Container)) {
            throw "missing release root: $root"
        }
        $item = Get-Item -LiteralPath $root -Force
        if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            throw "redirected release root: $root"
        }
    }
    $manifestItem = Get-SafeFile (Split-Path -Parent ([IO.Path]::GetFullPath($Manifest))) (
        [IO.Path]::GetFileName($Manifest))
    if ($manifestItem.Length -gt 16777216) { throw 'oversized release manifest' }
    $m = Get-Content -LiteralPath $manifestItem.FullName -Raw | ConvertFrom-Json
    if (-not (Test-Digest ([string]$m.commit_sha) 40) -or
        -not ([string]$m.commit_sha).Equals($ExpectedCommitSha,
             [StringComparison]::OrdinalIgnoreCase)) {
        throw 'release manifest source commit mismatch'
    }
    if ([string]$m.certified -notin @('','0','False')) {
        throw 'unverified release certificate promotion requested'
    }
    if ($null -eq $m.artifacts -or @($m.artifacts).Count -eq 0) {
        throw 'missing artifact inventory'
    }
    if ($null -eq $m.receipts -or @($m.receipts).Count -eq 0) {
        throw 'missing SHA-pinned receipt inventory'
    }

    $artifactNames = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    $artifactHashes = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($artifact in @($m.artifacts)) {
        $name = [string]$artifact.name
        if (-not (Test-LeafName $name) -or -not $artifactNames.Add($name)) {
            throw "invalid or duplicate artifact record: $name"
        }
        $hash = [string]$artifact.sha256
        $file = Get-SafeFile $ArtifactsDir $name
        Assert-FileHash $file $hash
        [void]$artifactHashes.Add($hash)
    }
    $receiptNames = [System.Collections.Generic.HashSet[string]]::new(
        [StringComparer]::OrdinalIgnoreCase)
    foreach ($receipt in @($m.receipts)) {
        # Shared portable manifest schema: receipts use {path,sha256}
        # (compatible with scripts/closure/verify_release_receipt_hashes.py).
        # The hashed receipt JSON itself must bind source and artifact SHA.
        $name = [string]$receipt.path
        if (-not (Test-LeafName $name) -or -not $receiptNames.Add($name)) {
            throw "invalid or duplicate receipt record: $name"
        }
        $file = Get-SafeFile $ReceiptsDir $name
        Assert-FileHash $file ([string]$receipt.sha256)
        if ($file.Length -gt 1048576) { throw "receipt too large: $name" }
        # Parse exactly the bytes whose hash we check. Never verify one
        # receipt version and then parse a second, mutable file snapshot.
        $receiptBytes = [IO.File]::ReadAllBytes($file.FullName)
        $shaProvider = [Security.Cryptography.SHA256]::Create()
        try {
            $snapshotHash = [BitConverter]::ToString(
                $shaProvider.ComputeHash($receiptBytes)).Replace('-','')
        } finally {
            $shaProvider.Dispose()
        }
        if (-not $snapshotHash.Equals([string]$receipt.sha256,
                                      [StringComparison]::OrdinalIgnoreCase)) {
            throw "receipt content changed between verification and parsing: $name"
        }
        $json = [Text.Encoding]::UTF8.GetString($receiptBytes).TrimStart([char]0xfeff)
        $data = $json | ConvertFrom-Json
        if (-not ([string]$data.commit_sha).Equals(
                $ExpectedCommitSha,[StringComparison]::OrdinalIgnoreCase)) {
            throw "receipt content source mismatch: $name"
        }
        if ([string]$data.status -cne 'PASS' -or
            [string]::IsNullOrWhiteSpace([string]$data.test) -or
            [string]$data.test -match '[\x00-\x1f\x7f]') {
            throw "receipt does not carry a valid successful named test: $name"
        }
        if (-not $artifactHashes.Contains([string]$data.artifact_sha256)) {
            throw "receipt artifact hash is not part of this release: $name"
        }
    }
    foreach ($required in $requiredReceipts) {
        if (-not $receiptNames.Contains($required)) {
            throw "missing mandatory receipt inventory entry: $required"
        }
    }
} catch {
    Add-Failure $_.Exception.Message
}

if ($failures.Count) {
    Write-Host 'RELEASE_INTEGRITY=FAIL'
    foreach ($reason in $failures) { Write-Host " - $reason" }
    exit 3
}
Write-Host 'RELEASE_INTEGRITY=EVIDENCE_VALID_CERTIFICATION_HELD'
Write-Host 'CERTIFIED=0 (physical model, AMD GPU, Win32 GUI, deployment and signing gates outstanding)'
exit 0
