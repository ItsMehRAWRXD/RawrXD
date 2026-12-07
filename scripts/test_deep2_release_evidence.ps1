# Positive and negative controls for the Deep2 release evidence verifier.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([System.IO.Path]::GetTempPath()) ('rawrxd-cert-fixture-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Force -Path $root | Out-Null
try {
    $manifestPath = Join-Path $root 'manifest.json'
    $binaryPath = Join-Path $root 'runtime.bin'
    [System.IO.File]::WriteAllBytes($binaryPath, [byte[]](1, 2, 3, 4))
    $manifest = @{certification=@{tests=@('smoke');required_pass=1}} | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($manifestPath, $manifest)
    $hash = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash
    $receipt = @{test='smoke';result='PASS';commit_sha=('a' * 40);
                 artifact='runtime.bin';artifact_sha256=$hash}
    $receiptPath = Join-Path $root 'smoke.json'
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root
    if ($LASTEXITCODE -ne 0) { throw 'valid evidence was rejected' }
    $receipt.artifact_sha256 = '0' * 64
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root
    if ($LASTEXITCODE -ne 3) { throw 'hash mismatch was not rejected' }
    Remove-Item -LiteralPath $receiptPath
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root
    if ($LASTEXITCODE -ne 3) { throw 'missing receipt was not rejected' }
    Write-Host 'DEEP2_RELEASE_NEGATIVE_CONTROLS=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
