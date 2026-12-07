# RawrXD Deep2 release certification gate.
# No receipts are fabricated here: absent, malformed or mismatched evidence blocks release.
[CmdletBinding()]
param(
    [string]$Manifest = (Join-Path $PSScriptRoot '../src/deep2/Deep2ProductionManifest.json'),
    [string]$EvidenceDir = (Join-Path $PSScriptRoot '../evidence/deep2_release'),
    [string]$ExpectedCommitSha = ''
)

$ErrorActionPreference = 'Stop'
$errors = [System.Collections.Generic.List[string]]::new()
try {
    if (-not (Test-Path -LiteralPath $Manifest -PathType Leaf)) {
        throw "missing production manifest: $Manifest"
    }
    if ($ExpectedCommitSha -and $ExpectedCommitSha -notmatch '^[0-9a-fA-F]{40}
    $required = @($config.certification.tests)
    if ($required.Count -eq 0 -or [int]$config.certification.required_pass -ne $required.Count) {
        throw 'certification test count and required_pass do not match'
    }
    if (@($required | Select-Object -Unique).Count -ne $required.Count) {
        throw 'duplicate certification test names'
    }
    foreach ($name in $required) {
        if ($name -notmatch '^[a-zA-Z0-9_-]+$') {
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
            if ($receipt.commit_sha -notmatch '^[0-9a-fA-F]{40}$') {
                throw 'missing full source revision'
            }
            if ($ExpectedCommitSha -and ([string]$receipt.commit_sha) -ine $ExpectedCommitSha) {
                throw 'receipt source revision does not match expected commit'
            }
            if ($receipt.artifact_sha256 -notmatch '^[0-9a-fA-F]{64}
                throw 'invalid binary SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -notmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $hash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($hash -cne ([string]$receipt.artifact_sha256).ToUpperInvariant()) {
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
        throw 'expected source revision must be a full 40-character SHA'
    }
    $config = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
    $required = @($config.certification.tests)
    if ($required.Count -eq 0 -or [int]$config.certification.required_pass -ne $required.Count) {
        throw 'certification test count and required_pass do not match'
    }
    if (@($required | Select-Object -Unique).Count -ne $required.Count) {
        throw 'duplicate certification test names'
    }
    foreach ($name in $required) {
        if ($name -notmatch '^[a-zA-Z0-9_-]+$') {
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
            if ($receipt.commit_sha -notmatch '^[0-9a-fA-F]{40}$') {
                throw 'missing full source revision'
            }
            if ($receipt.artifact_sha256 -notmatch '^[0-9a-fA-F]{64}$') {
                throw 'invalid binary SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -notmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $hash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($hash -cne ([string]$receipt.artifact_sha256).ToUpperInvariant()) {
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
                throw 'invalid binary SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -notmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $hash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($hash -cne ([string]$receipt.artifact_sha256).ToUpperInvariant()) {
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
        throw 'expected source revision must be a full 40-character SHA'
    }
    $config = Get-Content -LiteralPath $Manifest -Raw | ConvertFrom-Json
    $required = @($config.certification.tests)
    if ($required.Count -eq 0 -or [int]$config.certification.required_pass -ne $required.Count) {
        throw 'certification test count and required_pass do not match'
    }
    if (@($required | Select-Object -Unique).Count -ne $required.Count) {
        throw 'duplicate certification test names'
    }
    foreach ($name in $required) {
        if ($name -notmatch '^[a-zA-Z0-9_-]+$') {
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
            if ($receipt.commit_sha -notmatch '^[0-9a-fA-F]{40}$') {
                throw 'missing full source revision'
            }
            if ($receipt.artifact_sha256 -notmatch '^[0-9a-fA-F]{64}$') {
                throw 'invalid binary SHA-256'
            }
            $artifact = [string]$receipt.artifact
            if ($artifact -notmatch '^[a-zA-Z0-9_.-]+$' -or
                $artifact -eq '.' -or $artifact -eq '..') {
                throw 'unsafe or missing artifact basename'
            }
            $artifactPath = Join-Path $EvidenceDir $artifact
            if (-not (Test-Path -LiteralPath $artifactPath -PathType Leaf)) {
                throw 'receipt artifact missing'
            }
            $hash = (Get-FileHash -LiteralPath $artifactPath -Algorithm SHA256).Hash
            if ($hash -cne ([string]$receipt.artifact_sha256).ToUpperInvariant()) {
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
