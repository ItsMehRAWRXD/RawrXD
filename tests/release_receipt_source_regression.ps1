#requires -Version 5.1
# Uses real on-disk artifact and JSON receipts; no mocked verifier.
$ErrorActionPreference = 'Stop'
$verifier = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '../scripts/release_integrity.ps1'))
$root = Join-Path ([IO.Path]::GetTempPath()) ('RawrXD-receipt-test-' + [Guid]::NewGuid().ToString('N'))
$artifacts = Join-Path $root 'artifacts'
$receipts = Join-Path $root 'receipts'
$manifest = Join-Path $root 'release_manifest.json'
$sha = '1234567890abcdef1234567890abcdef12345678'
$names = @('RECEIPT_001.txt','RECEIPT_002_crash_filter.txt','INTEGRATION_RECEIPT.txt')
$checks = 0
New-Item -ItemType Directory -Path $artifacts,$receipts -Force | Out-Null
$artifact = Join-Path $artifacts 'rawr.exe'
[IO.File]::WriteAllBytes($artifact,[byte[]](1,2,3,4,5,6,7,8))
$artifactHash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash.ToLowerInvariant()

function Write-Receipt([string]$name, [string]$commit, [string]$status,
                       [string]$artifactDigest) {
    @{ commit_sha=$commit; status=$status; test="native-$name";
       artifact_sha256=$artifactDigest } |
       ConvertTo-Json -Compress | Set-Content -LiteralPath (Join-Path $receipts $name)
}
function Fresh-Manifest {
    $rows = @()
    foreach ($name in $names) {
        Write-Receipt $name $sha 'PASS' $artifactHash
        $rows += @{path=$name;
            sha256=(Get-FileHash -LiteralPath (Join-Path $receipts $name) -Algorithm SHA256).Hash.ToLowerInvariant()}
    }
    return @{ commit_sha=$sha; certified=0;
        artifacts=@(@{name='rawr.exe';sha256=$artifactHash}); receipts=$rows }
}
function Save-Manifest($data) {
    $data | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest
}
function Expect([string]$label, [int]$exitCode, [string]$expectedCommit=$sha) {
    $result = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $verifier -Manifest $manifest -ArtifactsDir $artifacts -ReceiptsDir $receipts -ExpectedCommitSha $expectedCommit 2>&1
    $actual = $LASTEXITCODE
    if ($actual -ne $exitCode) {
        throw "FAIL $label expected=$exitCode got=$actual output=$($result -join ' ')"
    }
    if ($exitCode -eq 0 -and ($result -join ' ') -notmatch 'CERTIFIED=0') {
        throw "FAIL $label accepted but fabricated promotion evidence"
    }
    $script:checks++
    Write-Host "PASS $label"
}

try {
    $m=Fresh-Manifest; Save-Manifest $m
    Expect 'complete SHA-pinned manifest and receipts are evidence-valid only' 0

    $m=Fresh-Manifest; $m.commit_sha='2222222222222222222222222222222222222222'
    Save-Manifest $m; Expect 'manifest wrong source SHA' 3

    $m=Fresh-Manifest; Save-Manifest $m
    Expect 'invalid expected source SHA' 3 '0000000000000000000000000000000000000000'

    $m=Fresh-Manifest; $m.certified=1
    Save-Manifest $m; Expect 'fabricated certification promotion' 3

    $m=Fresh-Manifest; $m.artifacts=@()
    Save-Manifest $m; Expect 'empty artifact list' 3

    $m=Fresh-Manifest; $m.artifacts[0].name='../rawr.exe'
    Save-Manifest $m; Expect 'artifact path traversal' 3

    $m=Fresh-Manifest; $m.artifacts+=@{name='rawr.exe';sha256=$artifactHash}
    Save-Manifest $m; Expect 'duplicate artifact record' 3

    $m=Fresh-Manifest; $m.artifacts[0].sha256=('A'*64)
    Save-Manifest $m; Expect 'invalid artifact hash' 3

    $m=Fresh-Manifest; $m.receipts=@()
    Save-Manifest $m; Expect 'missing receipt inventory' 3

    $m=Fresh-Manifest; $m.receipts=@($m.receipts | Where-Object {$_.path -ne $names[2]})
    Save-Manifest $m; Expect 'missing mandatory integration receipt' 3

    $m=Fresh-Manifest; $m.receipts[0].path='../unsafe.txt'
    Save-Manifest $m; Expect 'receipt traversal' 3

    $m=Fresh-Manifest; $m.receipts += $m.receipts[0]
    Save-Manifest $m; Expect 'duplicate receipt entry' 3

    $m=Fresh-Manifest; $m.receipts[0].path='missing-receipt.txt'
    Save-Manifest $m; Expect 'missing receipt file despite an inventory entry' 3

    $m=Fresh-Manifest
    Write-Receipt $names[0] '2222222222222222222222222222222222222222' 'PASS' $artifactHash
    $m.receipts[0].sha256=(Get-FileHash -LiteralPath (Join-Path $receipts $names[0]) -Algorithm SHA256).Hash.ToLowerInvariant()
    Save-Manifest $m; Expect 'content receipt stale source even if hash matches' 3

    $m=Fresh-Manifest
    Write-Receipt $names[0] $sha 'FAIL' $artifactHash
    $m.receipts[0].sha256=(Get-FileHash -LiteralPath (Join-Path $receipts $names[0]) -Algorithm SHA256).Hash.ToLowerInvariant()
    Save-Manifest $m; Expect 'nonpassing receipt even if hash matches' 3

    $m=Fresh-Manifest
    Write-Receipt $names[0] $sha 'PASS' ('F'*64)
    $m.receipts[0].sha256=(Get-FileHash -LiteralPath (Join-Path $receipts $names[0]) -Algorithm SHA256).Hash.ToLowerInvariant()
    Save-Manifest $m; Expect 'receipt not bound to an artifact' 3

    $m=Fresh-Manifest
    [IO.File]::AppendAllText((Join-Path $receipts $names[0]),'changed!')
    Save-Manifest $m; Expect 'tampered receipt SHA' 3

    $m=Fresh-Manifest; Save-Manifest $m
    [IO.File]::WriteAllBytes($artifact,[byte[]](3,1,4,1,5))
    Expect 'tampered artifact SHA' 3

    if ($checks -ne 18) { throw "Expected 18 source-bound checks, got $checks" }
    Write-Host "RELEASE_RECEIPT_BINDING_NEGATIVE_PASS=$checks"
} finally {
    Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
}
