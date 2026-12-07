# Fail-closed Deep2 release evidence admission. No certification is synthesized.
[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot '../src/deep2/Deep2ProductionManifest.json'),
    [string]$EvidenceDir = (Join-Path $PSScriptRoot '../evidence/deep2_release'),
    [string]$ExpectedCommitSha = ''
)
$ErrorActionPreference = 'Stop'
$errors = [System.Collections.Generic.List[string]]::new()

try {
    if ($ExpectedCommitSha -and ($ExpectedCommitSha -cnotmatch '^[0-9a-fA-F]{40} {
        throw 'expected source revision must be a full 40-character SHA'
    }
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "missing production manifest: $Manifest"
    }
    $manifestItem=Get-Item -LiteralPath $Manifest
    if ($manifestItem.Length -le 0 -or $manifestItem.Length -gt 16777216 -or ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'invalid production manifest file' }
    $config = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
    $required = @($config.certification.tests)
    if ($required.Count -eq 0 -or [int]$config.certification.required_pass -ne $required.Count) {
        throw 'certification test count and required_pass do not match'
    }
    if (@($required | Sort-Object -Unique).Count -ne $required.Count) {
        throw 'duplicate certification test names'
    }
    if (-not (Test-Path -LiteralPath $EvidenceDir -PathType Container)) {
        throw "missing evidence directory: $EvidenceDir"
    }
    if ((Get-Item -LiteralPath $EvidenceDir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'redirected evidence directory' }
    $sourceRevision = $null
    foreach ($name in $required) {
        if ($name -cnotmatch '^[a-zA-Z0-9_-]+$') {
            $errors.Add("unsafe certification test name: $name")
            continue
        }
        $receiptPath = Join-Path $EvidenceDir "$name.json"
        if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
            $errors.Add("missing receipt: $name")
            continue
        }
        try {
            $receiptItem = Get-Item -LiteralPath $receiptPath
            if ($receiptItem.Length -le 0 -or $receiptItem.Length -gt 1048576 -or ($receiptItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'invalid receipt file' }
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.test -cne $name -or $receipt.result -cne 'PASS') {
                throw 'wrong test name or non-PASS result'
            }
            $revision = [string]$receipt.commit_sha
            if ($revision -cnotmatch '^[0-9a-fA-F]{40}$' -or $revision -match '^0+$') {
                throw 'missing full source revision'
            }
            if ($ExpectedCommitSha -and $revision -ine $ExpectedCommitSha) {
                throw 'receipt source revision does not match expected commit'
            }
            if ($null -eq $sourceRevision) { $sourceRevision = $revision.ToLowerInvariant() }
            elseif ($sourceRevision -cne $revision.ToLowerInvariant()) {
                throw 'mixed source revisions in certification receipts'
            }
            $expectedHash = [string]$receipt.artifact_sha256
            if ($expectedHash -cnotmatch '^[0-9a-fA-F]{64}$' -or $expectedHash -match '^0+$') {
                throw 'invalid artifact SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -cnotmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..' -or
                $artifact -imatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $item = Get-Item -LiteralPath $artifactPath
            if ($item.Length -le 0 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'empty or redirected receipt artifact' }
            if ($null -eq $receipt.PSObject.Properties['artifact_bytes']) {
                throw 'receipt missing explicit artifact byte count'
            }
            $declaredBytes = [string]$receipt.artifact_bytes
            if ($declaredBytes -cnotmatch '^[1-9][0-9]*$' -or
                [uint64]$declaredBytes -ne [uint64]$item.Length) {
                throw 'receipt artifact byte count mismatch'
            }
            $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($actualHash -ine $expectedHash) {
                throw 'receipt artifact hash mismatch'
            }
        } catch {
            $errors.Add("invalid receipt $name : $($_.Exception.Message)")
        }
    }
} catch {
    $errors.Add($_.Exception.Message)
}

if ($errors.Count -gt 0) {
    Write-Host 'DEEP2_RELEASE_EVIDENCE=HELD'
    $errors | ForEach-Object { Write-Host "BLOCKED: $_" }
    exit 3
}
Write-Host 'DEEP2_RELEASE_EVIDENCE=PASS'
Write-Host "DEEP2_CERTIFIED_TEST_COUNT=$($required.Count)"
exit 0
 -or $ExpectedCommitSha -match '^0+ {
        throw 'expected source revision must be a full 40-character SHA'
    }
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "missing production manifest: $Manifest"
    }
    $manifestItem=Get-Item -LiteralPath $Manifest
    if ($manifestItem.Length -le 0 -or $manifestItem.Length -gt 16777216 -or ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'invalid production manifest file' }
    $config = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
    $required = @($config.certification.tests)
    if ($required.Count -eq 0 -or [int]$config.certification.required_pass -ne $required.Count) {
        throw 'certification test count and required_pass do not match'
    }
    if (@($required | Sort-Object -Unique).Count -ne $required.Count) {
        throw 'duplicate certification test names'
    }
    if (-not (Test-Path -LiteralPath $EvidenceDir -PathType Container)) {
        throw "missing evidence directory: $EvidenceDir"
    }
    if ((Get-Item -LiteralPath $EvidenceDir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'redirected evidence directory' }
    $sourceRevision = $null
    foreach ($name in $required) {
        if ($name -cnotmatch '^[a-zA-Z0-9_-]+$') {
            $errors.Add("unsafe certification test name: $name")
            continue
        }
        $receiptPath = Join-Path $EvidenceDir "$name.json"
        if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
            $errors.Add("missing receipt: $name")
            continue
        }
        try {
            $receiptItem = Get-Item -LiteralPath $receiptPath
            if ($receiptItem.Length -le 0 -or $receiptItem.Length -gt 1048576 -or ($receiptItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'invalid receipt file' }
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.test -cne $name -or $receipt.result -cne 'PASS') {
                throw 'wrong test name or non-PASS result'
            }
            $revision = [string]$receipt.commit_sha
            if ($revision -cnotmatch '^[0-9a-fA-F]{40}$' -or $revision -match '^0+$') {
                throw 'missing full source revision'
            }
            if ($ExpectedCommitSha -and $revision -ine $ExpectedCommitSha) {
                throw 'receipt source revision does not match expected commit'
            }
            if ($null -eq $sourceRevision) { $sourceRevision = $revision.ToLowerInvariant() }
            elseif ($sourceRevision -cne $revision.ToLowerInvariant()) {
                throw 'mixed source revisions in certification receipts'
            }
            $expectedHash = [string]$receipt.artifact_sha256
            if ($expectedHash -cnotmatch '^[0-9a-fA-F]{64}$' -or $expectedHash -match '^0+$') {
                throw 'invalid artifact SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -cnotmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..' -or
                $artifact -imatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $item = Get-Item -LiteralPath $artifactPath
            if ($item.Length -le 0 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'empty or redirected receipt artifact' }
            if ($null -eq $receipt.PSObject.Properties['artifact_bytes']) {
                throw 'receipt missing explicit artifact byte count'
            }
            $declaredBytes = [string]$receipt.artifact_bytes
            if ($declaredBytes -cnotmatch '^[1-9][0-9]*$' -or
                [uint64]$declaredBytes -ne [uint64]$item.Length) {
                throw 'receipt artifact byte count mismatch'
            }
            $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($actualHash -ine $expectedHash) {
                throw 'receipt artifact hash mismatch'
            }
        } catch {
            $errors.Add("invalid receipt $name : $($_.Exception.Message)")
        }
    }
} catch {
    $errors.Add($_.Exception.Message)
}

if ($errors.Count -gt 0) {
    Write-Host 'DEEP2_RELEASE_EVIDENCE=HELD'
    $errors | ForEach-Object { Write-Host "BLOCKED: $_" }
    exit 3
}
Write-Host 'DEEP2_RELEASE_EVIDENCE=PASS'
Write-Host "DEEP2_CERTIFIED_TEST_COUNT=$($required.Count)"
exit 0
)) {
        throw 'expected source revision must be a full 40-character SHA'
    }
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "missing production manifest: $Manifest"
    }
    $manifestItem=Get-Item -LiteralPath $Manifest
    if ($manifestItem.Length -le 0 -or $manifestItem.Length -gt 16777216 -or ($manifestItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'invalid production manifest file' }
    $config = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
    $required = @($config.certification.tests)
    if ($required.Count -eq 0 -or [int]$config.certification.required_pass -ne $required.Count) {
        throw 'certification test count and required_pass do not match'
    }
    if (@($required | Sort-Object -Unique).Count -ne $required.Count) {
        throw 'duplicate certification test names'
    }
    if (-not (Test-Path -LiteralPath $EvidenceDir -PathType Container)) {
        throw "missing evidence directory: $EvidenceDir"
    }
    if ((Get-Item -LiteralPath $EvidenceDir).Attributes -band [IO.FileAttributes]::ReparsePoint) { throw 'redirected evidence directory' }
    $sourceRevision = $null
    foreach ($name in $required) {
        if ($name -cnotmatch '^[a-zA-Z0-9_-]+$') {
            $errors.Add("unsafe certification test name: $name")
            continue
        }
        $receiptPath = Join-Path $EvidenceDir "$name.json"
        if (-not (Test-Path -LiteralPath $receiptPath -PathType Leaf)) {
            $errors.Add("missing receipt: $name")
            continue
        }
        try {
            $receiptItem = Get-Item -LiteralPath $receiptPath
            if ($receiptItem.Length -le 0 -or $receiptItem.Length -gt 1048576 -or ($receiptItem.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'invalid receipt file' }
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.test -cne $name -or $receipt.result -cne 'PASS') {
                throw 'wrong test name or non-PASS result'
            }
            $revision = [string]$receipt.commit_sha
            if ($revision -cnotmatch '^[0-9a-fA-F]{40}$' -or $revision -match '^0+$') {
                throw 'missing full source revision'
            }
            if ($ExpectedCommitSha -and $revision -ine $ExpectedCommitSha) {
                throw 'receipt source revision does not match expected commit'
            }
            if ($null -eq $sourceRevision) { $sourceRevision = $revision.ToLowerInvariant() }
            elseif ($sourceRevision -cne $revision.ToLowerInvariant()) {
                throw 'mixed source revisions in certification receipts'
            }
            $expectedHash = [string]$receipt.artifact_sha256
            if ($expectedHash -cnotmatch '^[0-9a-fA-F]{64}$' -or $expectedHash -match '^0+$') {
                throw 'invalid artifact SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -cnotmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..' -or
                $artifact -imatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $item = Get-Item -LiteralPath $artifactPath
            if ($item.Length -le 0 -or ($item.Attributes -band [IO.FileAttributes]::ReparsePoint)) { throw 'empty or redirected receipt artifact' }
            if ($null -eq $receipt.PSObject.Properties['artifact_bytes']) {
                throw 'receipt missing explicit artifact byte count'
            }
            $declaredBytes = [string]$receipt.artifact_bytes
            if ($declaredBytes -cnotmatch '^[1-9][0-9]*$' -or
                [uint64]$declaredBytes -ne [uint64]$item.Length) {
                throw 'receipt artifact byte count mismatch'
            }
            $actualHash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($actualHash -ine $expectedHash) {
                throw 'receipt artifact hash mismatch'
            }
        } catch {
            $errors.Add("invalid receipt $name : $($_.Exception.Message)")
        }
    }
} catch {
    $errors.Add($_.Exception.Message)
}

if ($errors.Count -gt 0) {
    Write-Host 'DEEP2_RELEASE_EVIDENCE=HELD'
    $errors | ForEach-Object { Write-Host "BLOCKED: $_" }
    exit 3
}
Write-Host 'DEEP2_RELEASE_EVIDENCE=PASS'
Write-Host "DEEP2_CERTIFIED_TEST_COUNT=$($required.Count)"
exit 0
