#requires -Version 5.1
# Portable, independent positive and negative controls for release_integrity.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ("rawrxd_release_integrity_" + [guid]::NewGuid().ToString('N'))
$artifacts = Join-Path $root 'artifacts'
$receipts = Join-Path $root 'receipts'
$manifest = Join-Path $root 'release_manifest.json'
$verifier = Join-Path $PSScriptRoot '../scripts/release_integrity.ps1'
$exe = (Get-Process -Id $PID).Path
$errors = 0
New-Item -ItemType Directory -Path $artifacts,$receipts -Force | Out-Null
New-Item -ItemType Directory -Path (Join-Path $receipts 'run') -Force | Out-Null
try {
    $artifact = Join-Path $artifacts 'rawr.exe'
    $receipt = Join-Path $receipts 'run/receipt.txt'
    Set-Content -LiteralPath $artifact -Value 'verified executable fixture' -Encoding ASCII
    Set-Content -LiteralPath $receipt -Value 'independent acceptance receipt' -Encoding ASCII
    $artifactHash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    $receiptHash = (Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash

    function Write-Manifest($m) {
        $m | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifest -Encoding UTF8
    }
    function Assert-Result([string]$case, [int]$expected) {
        $output = & $exe -NoProfile -NonInteractive -File $verifier -Manifest $manifest `
                      -ArtifactsDir $artifacts -ReceiptsDir $receipts 2>&1
        $actual = $LASTEXITCODE
        if ($actual -ne $expected) {
            Write-Host "FAIL $case: expected $expected got $actual"
            $output | Write-Host
            $script:errors++
        } else { Write-Host "PASS $case exit=$actual" }
    }
    $m = @{
        certified = 0
        artifacts = @(@{ name = 'rawr.exe'; sha256 = $artifactHash })
        receipts = @(@{ path = 'run/receipt.txt'; sha256 = $receiptHash })
    }
    Write-Manifest $m
    Assert-Result 'valid byte-pinned artifacts and receipts' 0

    Set-Content -LiteralPath $artifact -Value 'tampered executable fixture' -Encoding ASCII
    Assert-Result 'tampered artifact' 3
    Set-Content -LiteralPath $artifact -Value 'verified executable fixture' -Encoding ASCII

    $m.artifacts += @{ name = 'rawr.exe'; sha256 = $artifactHash }
    Write-Manifest $m
    Assert-Result 'duplicate artifact basename' 3
    $m.artifacts = @(@{ name = 'rawr.exe'; sha256 = $artifactHash })

    $m.receipts = @(@{ path = '../untrusted.txt'; sha256 = $receiptHash })
    Write-Manifest $m
    Assert-Result 'receipt traversal rejected' 3
    $m.receipts = @(@{ path = 'run/receipt.txt'; sha256 = $receiptHash })

    $m.artifacts[0].sha256 = 'NOT-A-SHA'
    Write-Manifest $m
    Assert-Result 'invalid SHA format' 3
    $m.artifacts[0].sha256 = $artifactHash

    $m.receipts = @()
    Write-Manifest $m
    Assert-Result 'missing acceptance receipts' 3
    $m.receipts = @(@{ path = 'run/receipt.txt'; sha256 = $receiptHash })

    $m.certified = 1
    Write-Manifest $m
    Assert-Result 'premature certification claim' 3
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
if ($errors) { exit 1 }
Write-Host 'RELEASE_INTEGRITY_FIXTURE_GATE=PASS'
exit 0
