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
    if ($ExpectedCommitSha -cnotmatch '^[0-9a-fA-F]{40}
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "missing production manifest: $Manifest"
    }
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
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.test -cne $name -or $receipt.result -cne 'PASS') {
                throw 'wrong test name or non-PASS result'
            }
            $revision = [string]$receipt.commit_sha
            if ($revision -cnotmatch '^[0-9a-fA-F]{40}$') {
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
            if ($expectedHash -cnotmatch '^[0-9a-fA-F]{64}$') {
                throw 'invalid artifact SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -cnotmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $artifactItem = Get-Item -LiteralPath $artifactPath
            if (($artifactItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'linked artifact is not an immutable release file'
            }
            if ($null -ne $receipt.PSObject.Properties['artifact_bytes']) {
                $declaredBytes = [string]$receipt.artifact_bytes
                if ($declaredBytes -cnotmatch '^(0|[1-9][0-9]*)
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
 -or
                    [uint64]$declaredBytes -ne [uint64]$artifactItem.Length) {
                    throw 'receipt artifact byte count mismatch'
                }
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
) {
        throw 'certification requires an explicit full 40-character source revision'
    }
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "missing production manifest: $Manifest"
    }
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
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
            if ($receipt.test -cne $name -or $receipt.result -cne 'PASS') {
                throw 'wrong test name or non-PASS result'
            }
            $revision = [string]$receipt.commit_sha
            if ($revision -cnotmatch '^[0-9a-fA-F]{40}$') {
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
            if ($expectedHash -cnotmatch '^[0-9a-fA-F]{64}$') {
                throw 'invalid artifact SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -cnotmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $artifactItem = Get-Item -LiteralPath $artifactPath
            if (($artifactItem.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                throw 'linked artifact is not an immutable release file'
            }
            if ($null -ne $receipt.PSObject.Properties['artifact_bytes']) {
                $declaredBytes = [string]$receipt.artifact_bytes
                if ($declaredBytes -cnotmatch '^(0|[1-9][0-9]*)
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
 -or
                    [uint64]$declaredBytes -ne [uint64]$artifactItem.Length) {
                    throw 'receipt artifact byte count mismatch'
                }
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
