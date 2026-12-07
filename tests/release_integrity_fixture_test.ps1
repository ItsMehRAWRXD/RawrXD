#requires -Version 5.1
# Positive/negative controls for the exact release artifact+receipt manifest.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd_release_' + [guid]::NewGuid().ToString('N'))
$artifacts = Join-Path $root 'artifacts'
$receipts = Join-Path $root 'receipts'
$manifest = Join-Path $root 'release_manifest.json'
$verifier = Join-Path $PSScriptRoot '../scripts/release_integrity.ps1'
$fail = 0
New-Item -ItemType Directory -Path $artifacts,$receipts -Force | Out-Null
try {
    $binary = Join-Path $artifacts 'rawr.exe'
    $receipt = Join-Path $receipts 'acceptance.txt'
    Set-Content -LiteralPath $binary -Value 'valid production fixture bytes'
    Set-Content -LiteralPath $receipt -Value 'genuine test fixture receipt'
    $hash = (Get-FileHash -LiteralPath $binary -Algorithm SHA256).Hash
    $receiptHash = (Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash
    function Save($data) {
        $data | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifest
    }
    function Expect($name, [int]$expected) {
        & powershell.exe -NoProfile -NonInteractive -File $verifier `
            -Manifest $manifest -ArtifactsDir $artifacts -ReceiptsDir $receipts |
            Out-Null
        if ($LASTEXITCODE -ne $expected) {
            Write-Host "FAIL $name exit=$LASTEXITCODE expected=$expected"
            $script:fail++
        } else { Write-Host "PASS $name" }
    }
    $m = @{
        certified = 0
        artifacts = @(@{name='rawr.exe'; sha256=$hash})
        receipts = @(@{path='acceptance.txt'; sha256=$receiptHash})
    }
    Save $m
    Expect 'exact artifact and receipt hashes' 0
    Set-Content -LiteralPath $binary -Value 'tampered payload'
    Expect 'tampered binary denied' 3
    Set-Content -LiteralPath $binary -Value 'valid production fixture bytes'
    $m.artifacts += @{name='rawr.exe';sha256=$hash}
    Save $m
    Expect 'duplicate artifact denied' 3
    $m.artifacts = @(@{name='rawr.exe';sha256=$hash})
    $m.receipts = @(@{path='../unsafe.txt';sha256=$receiptHash})
    Save $m
    Expect 'traversing receipt rejected' 3
    $m.receipts = @(@{path='acceptance.txt';sha256=$receiptHash})
    $m.artifacts[0].sha256 = 'INVALID-SHA'
    Save $m
    Expect 'invalid artifact SHA denied' 3
    $m.artifacts[0].sha256 = $hash
    $m.receipts = @()
    Save $m
    Expect 'missing acceptance receipts denied' 3
    $m.receipts = @(@{path='acceptance.txt';sha256=$receiptHash})
    $m.certified = 1
    Save $m
    Expect 'premature CERTIFIED claim denied' 3
} finally {
    Remove-Item -LiteralPath $root -Force -Recurse -ErrorAction SilentlyContinue
}
if ($fail) { exit 1 }
Write-Host 'RELEASE_INTEGRITY_FIXTURES=PASS'
exit 0
