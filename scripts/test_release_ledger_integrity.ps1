# Synthetic fixtures only. No real certification receipt is created or promoted.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-release-ledger-' + [guid]::NewGuid().ToString('N'))
$hostExe = (Get-Process -Id $PID).Path
$count = 0
function Assert-Exit([string]$Script,[string[]]$ArgsList,[int]$Expected,[string]$Name) {
    $null = & $hostExe -NoProfile -File (Join-Path $repo $Script) @ArgsList
    if ($LASTEXITCODE -ne $Expected) { throw "$Name expected $Expected got $LASTEXITCODE" }
    # The expected exit (including a negative control's nonzero) is now asserted;
    # clear it so it cannot leak as this script's own result. Real failures throw above.
    $global:LASTEXITCODE = 0
    $script:count++
}
function Write-Json([string]$Path,$Object) {
    [IO.File]::WriteAllText($Path,($Object | ConvertTo-Json -Depth 8))
}
try {
    New-Item -ItemType Directory -Path $root | Out-Null
    $manifest = Join-Path $root 'cert-manifest.json'
    $artifact = Join-Path $root 'runtime.bin'
    [IO.File]::WriteAllBytes($artifact,[byte[]](1,2,3,4))
    $hash = (Get-FileHash -LiteralPath $artifact -Algorithm SHA256).Hash
    $a = @{test='first';result='PASS';commit_sha=('a'*40);artifact='runtime.bin';artifact_sha256=$hash;artifact_bytes=4}
    $b = @{test='second';result='PASS';commit_sha=('a'*40);artifact='runtime.bin';artifact_sha256=$hash;artifact_bytes=4}
    Write-Json $manifest @{certification=@{tests=@('first','second');required_pass=2}}
    $first = Join-Path $root 'first.json'
    $second = Join-Path $root 'second.json'
    $verify = 'scripts/verify_deep2_release_evidence.ps1'
    $vArgs = @('-Manifest',$manifest,'-EvidenceDir',$root,'-ExpectedCommitSha',('a'*40))
    Write-Json $first $a
    Write-Json $second $b
    Assert-Exit $verify $vArgs 0 'matching revisions'
    $b.commit_sha = 'b'*40; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'mixed revisions'
    $b.commit_sha = 'A'*40; Write-Json $second $b
    Assert-Exit $verify $vArgs 0 'case-normalized revision'
    $b.commit_sha = 'short'; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'short revision'
    $b.commit_sha = 'a'*40; $b.result = 'FAIL'; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'failed result'
    $b.result = 'PASS'; $b.test = 'wrong'; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'wrong test'
    $b.test = 'second'; $b.artifact_sha256 = '0'*64; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'bad artifact hash'
    $b.artifact_sha256 = $hash; $b.artifact = '../runtime.bin'; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'escaped artifact path'
    $b.artifact = 'missing.bin'; Write-Json $second $b
    Assert-Exit $verify $vArgs 3 'missing artifact'
    $b.artifact = 'runtime.bin'; Write-Json $second $b
    Remove-Item -LiteralPath $first
    Assert-Exit $verify $vArgs 3 'missing receipt'
    Write-Json $first $a
    Assert-Exit $verify $vArgs 0 'restored evidence'

    $package = Join-Path $root 'package'
    New-Item -ItemType Directory -Path $package | Out-Null
    $names = @('RawrXD-Win32IDE-Native-Ext.exe','deep2_agentic_loop.exe','Start-RawrXD.ps1','Verify-PortableRelease.ps1','ReleaseHash.ps1','README.md','msvcp140.dll','vcruntime140.dll','vcruntime140_1.dll')
    $entries = @()
    foreach ($name in $names) {
        $p = Join-Path $package $name
        [IO.File]::WriteAllText($p,"fixture $name")
        $entries += @{path=$name;size_bytes=(Get-Item -LiteralPath $p).Length;sha256=(Get-FileHash -LiteralPath $p -Algorithm SHA256).Hash}
    }
    $packageManifest = Join-Path $package 'manifest.json'
    $pkg = @{schema_version=1;files=$entries;ide_sha256=$entries[0].sha256}
    $portable = 'tools/release/Verify-PortableRelease.ps1'
    $pArgs = @('-PackageDirectory',$package)
    Write-Json $packageManifest $pkg
    Assert-Exit $portable $pArgs 0 'portable inventory valid'
    $alias = @{} + $entries[0]; $alias.path = './' + $entries[0].path
    $pkg.files = @($entries) + @($alias); Write-Json $packageManifest $pkg
    Assert-Exit $portable $pArgs 1 'canonical duplicate'
    $pkg.files = $entries; $entries[1].sha256 = 'not-a-hash'; Write-Json $packageManifest $pkg
    Assert-Exit $portable $pArgs 1 'malformed hash'
    $entries[1].sha256 = (Get-FileHash -LiteralPath (Join-Path $package $entries[1].path) -Algorithm SHA256).Hash
    Write-Json $packageManifest $pkg
    Assert-Exit $portable $pArgs 0 'portable inventory restored'
    $pkg.files = $null; Write-Json $packageManifest $pkg
    Assert-Exit $portable $pArgs 1 'null inventory'
    $pkg.files = $entries; Write-Json $packageManifest $pkg
    $fixture = Join-Path $package $entries[1].path
    $original = [IO.File]::ReadAllBytes($fixture)
    Remove-Item -LiteralPath $fixture
    Assert-Exit $portable $pArgs 1 'missing package artifact'
    [IO.File]::WriteAllBytes($fixture,[byte[]](0))
    Assert-Exit $portable $pArgs 1 'changed artifact length'
    [IO.File]::WriteAllBytes($fixture,$original)
    # Kicker B09: 15 release-manifest identity and canonical-size controls.
    function Fresh-Manifest {
        $newEntries = @($entries | ForEach-Object {
            @{path=[string]$_.path;size_bytes=[string]$_.size_bytes;sha256=[string]$_.sha256}
        })
        return @{schema_version=1;files=$newEntries;ide_sha256=[string]$entries[0].sha256}
    }
    $p = Fresh-Manifest; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 0 'fresh valid package'
    $p = Fresh-Manifest; $p.schema_version=2; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'unsupported schema'
    $p = Fresh-Manifest; $p.Remove('schema_version'); Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'missing schema'
    $p = Fresh-Manifest; $p.files=@(); Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'empty inventory'
    $p = Fresh-Manifest; $p.files=@($p.files | Where-Object { $_.path -ne 'README.md' }); Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'required README omitted'
    $p = Fresh-Manifest; $p.ide_sha256='0'*64; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'IDE identity mismatch'
    $p = Fresh-Manifest; $p.files[0].size_bytes='-1'; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'negative artifact size'
    $p = Fresh-Manifest; $p.files[0].size_bytes='0'+[string]$p.files[0].size_bytes; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'noncanonical leading zero length'
    $p = Fresh-Manifest; $p.files[0].size_bytes='1.0'; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'fractional artifact size'
    $p = Fresh-Manifest; $p.files[0].size_bytes=[string]([uint64]$p.files[0].size_bytes+1); Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'incorrect artifact size'
    $p = Fresh-Manifest; $p.files[0].sha256='bad'; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'malformed artifact digest'
    $p = Fresh-Manifest; $p.files[0].sha256='0'*64; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'false artifact digest'
    $p = Fresh-Manifest; $p.files[0].path='../escape.exe'; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'path traversal rejected'
    $p = Fresh-Manifest; $p.files[0].path='C:\\outside.exe'; Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'absolute path rejected'
    $p = Fresh-Manifest; $duplicate=@{} + $p.files[0]; $duplicate.path='./'+$duplicate.path
    $p.files=@($p.files)+@($duplicate); Write-Json $packageManifest $p
    Assert-Exit $portable $pArgs 1 'canonical path alias duplicate'
    Write-Host "RELEASE_LEDGER_ASSERTIONS=$count"
    if ($count -ne 33) { throw 'wrong test count' }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
