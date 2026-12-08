# Independent fixtures. This script never promotes a production release.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-release-source-' + [guid]::NewGuid().ToString('N'))
$exe = Join-Path $PSScriptRoot 'release_integrity.ps1'
$sha = 'a' * 40
$cases = 0
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $bin = Join-Path $root 'artifacts'
    $rec = Join-Path $root 'receipts'
    New-Item -ItemType Directory -Path $bin,$rec | Out-Null
    $artifact = Join-Path $bin 'runtime.bin'
    [IO.File]::WriteAllBytes($artifact,[byte[]](1,2,3,4))
    $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    foreach ($name in @('RECEIPT_001.txt','RECEIPT_002_crash_filter.txt','INTEGRATION_RECEIPT.txt')) {
        [IO.File]::WriteAllText((Join-Path $rec $name),'source-bound synthetic fixture')
    }
    $manifest = Join-Path $root 'manifest.json'
    $model = @{commit_sha=$sha;artifacts=@(@{name='runtime.bin';sha256=$hash})}
    function Write-Manifest { [IO.File]::WriteAllText($manifest,($model | ConvertTo-Json -Depth 6)) }
    function Assert-Receipt([string]$revision,[int]$expected,[string]$case) {
        # release_integrity.ps1 reports through Write-Host (information stream 6);
        # capture it so the CERTIFICATION_HELD assertion sees the real verdict.
        $output = & $exe -Manifest $manifest -ArtifactsDir $bin -ReceiptsDir $rec -ExpectedCommitSha $revision 6>&1
        if ($LASTEXITCODE -ne $expected) {throw "$case expected $expected received $LASTEXITCODE"}
        if ($expected -eq 0 -and ($output -join ' ') -notmatch 'CERTIFICATION_HELD') {
            throw "$case incorrectly reported certification promotion"
        }
        $script:cases++
    }
    Write-Manifest
    Assert-Receipt $sha 0 'revision-bound evidence verification'
    Assert-Receipt '' 3 'missing expected source revision'
    Assert-Receipt ('b'*40) 3 'mismatched expected source revision'
    $model.commit_sha='0'*40; Write-Manifest
    Assert-Receipt $sha 3 'placeholder manifest revision'
    $model.commit_sha=$sha
    $model.artifacts[0].sha256='0'*64; Write-Manifest
    Assert-Receipt $sha 3 'placeholder artifact digest'
    $model.artifacts[0].sha256=$hash; Write-Manifest
    Remove-Item -LiteralPath (Join-Path $rec 'INTEGRATION_RECEIPT.txt')
    Assert-Receipt $sha 3 'missing mandatory receipt'
    Write-Host "RELEASE_SOURCE_BINDING_TESTS=PASS ($cases cases)"
    exit 0
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
