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
                 artifact='runtime.bin';artifact_sha256=$hash;artifact_bytes=4}
    $receiptPath = Join-Path $root 'smoke.json'
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root
    if ($LASTEXITCODE -ne 3) { throw 'unbound certification evidence was accepted' }
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 0) { throw 'valid bound evidence was rejected' }
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 0) { throw 'matching source revision was rejected' }
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('b' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'mismatched source revision was accepted' }
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha 'bad-sha'
    if ($LASTEXITCODE -ne 3) { throw 'invalid requested source revision was accepted' }
    # One source revision is required across every named certificate receipt.
    $second = @{test='second';result='PASS';commit_sha=('b' * 40);
                artifact='runtime.bin';artifact_sha256=$hash;artifact_bytes=4}
    $twoTests = @{certification=@{tests=@('smoke','second');required_pass=2}} | ConvertTo-Json -Depth 5
    [System.IO.File]::WriteAllText($manifestPath, $twoTests)
    $secondPath = Join-Path $root 'second.json'
    [System.IO.File]::WriteAllText($secondPath, ($second | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'mixed source revisions were accepted' }
    $second.commit_sha = 'a' * 40
    [System.IO.File]::WriteAllText($secondPath, ($second | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 0) { throw 'coherent two-receipt manifest rejected' }
    [System.IO.File]::WriteAllText($manifestPath,
        (@{certification=@{tests=@('smoke','smoke');required_pass=2}} | ConvertTo-Json -Depth 5))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'duplicate certification test names accepted' }
    Remove-Item -LiteralPath $secondPath
    [System.IO.File]::WriteAllText($manifestPath, $manifest)
    $receipt.artifact = '../runtime.bin'
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'path-escaping artifact receipt accepted' }
    $receipt.artifact = 'NUL.txt'
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'reserved Windows artifact basename was accepted' }
    # These must be rejected by basename validation, not by a coincidental
    # missing-file error on a particular operating system.
    if ('NUL.txt' -inotmatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$' -or
        'com1.bin' -inotmatch '^(CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])(\..*)?$') {
        throw 'reserved Windows device-name regex is not matching extensions'
    }
    $receipt.artifact = 'runtime.bin.'
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'trailing-dot artifact alias was accepted' }
    $receipt.artifact = 'runtime.bin'
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    $receipt.commit_sha = '0' * 40
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'zero source revision accepted' }
    $receipt.commit_sha = 'a' * 40
    [IO.File]::WriteAllBytes($binaryPath,[byte[]]@())
    $receipt.artifact_sha256 = (Get-FileHash -LiteralPath $binaryPath -Algorithm SHA256).Hash
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'empty artifact with matching digest accepted' }
    [IO.File]::WriteAllBytes($binaryPath,[byte[]](1,2,3,4))
    $receipt.artifact_sha256 = $hash
    $receipt.artifact_bytes = 4
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 0) { throw 'matching artifact length rejected' }
    $receipt.artifact_bytes = 3
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'incorrect artifact length accepted' }
    $receipt.Remove('artifact_bytes')
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'missing mandatory artifact byte count was accepted' }
    $receipt.artifact_bytes = 4
    $receipt.result = 'FAIL'
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'non-PASS evidence accepted' }
    $receipt.result = $null
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'null receipt result accepted' }
    $receipt.result = 'PASS'
    $receipt.test = 'other'
    [IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'wrong receipt identity accepted' }
    $receipt.test = 'smoke'
    $receipt.artifact_sha256 = '0' * 64
    [System.IO.File]::WriteAllText($receiptPath, ($receipt | ConvertTo-Json))
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'hash mismatch was not rejected' }
    Remove-Item -LiteralPath $receiptPath
    & (Join-Path $PSScriptRoot 'verify_deep2_release_evidence.ps1') -Manifest $manifestPath -EvidenceDir $root -ExpectedCommitSha ('a' * 40)
    if ($LASTEXITCODE -ne 3) { throw 'missing receipt was not rejected' }
    Write-Host 'DEEP2_RELEASE_NEGATIVE_CONTROLS=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
