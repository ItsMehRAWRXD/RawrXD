param(
    [switch]$RequireReleaseGateFlag,
    [string]$RepoRoot = 'F:\rawrxd',
    [string]$OutDir = 'F:\rawrxd\build\release_audit',
    [string]$MapFile = '',
    [string]$ReceiptPath = 'F:\rawrxd\acceptance\receipts\probe_audit_summary.ini'
)
$ErrorActionPreference = 'Stop'
$build = Join-Path $RepoRoot 'assemble_and_link.ps1'
$source = Join-Path $RepoRoot 'src\asm\genesis\genesis_learn.asm'
$exe = Join-Path $OutDir 'genesis.exe'
$map = if ($MapFile) { $MapFile } else { Join-Path $OutDir 'release.map' }
$obj = Join-Path $OutDir 'objs'
New-Item -ItemType Directory -Force -Path (Split-Path $ReceiptPath), $OutDir | Out-Null

if ($RequireReleaseGateFlag) { $flag = 1 } else { $flag = 0 }
& pwsh -NoProfile -ExecutionPolicy Bypass -File $build -Config Release -ReleaseNoProbes $flag -OutDir $OutDir -ObjDir $obj -MapFile $map
$buildExit = $LASTEXITCODE

$patterns = @('TRACE_', 'g_RecordCalls', 'g_RecordReturn', 'g_RoleOut', 'g_RoleStore')
$sourceText = Get-Content -LiteralPath $source -Raw
$sourceMatches = @($patterns | Where-Object { $sourceText.Contains($_) }).Count
$binaryMatches = 0; $mapMatches = 0
if (Test-Path $exe) {
    $binaryText = [Text.Encoding]::ASCII.GetString([IO.File]::ReadAllBytes($exe))
    $binaryMatches = @($patterns | Where-Object { $binaryText.Contains($_) }).Count
}
if (Test-Path $map) {
    $mapText = Get-Content -LiteralPath $map -Raw
    $mapMatches = @($patterns | Where-Object { $mapText.Contains($_) }).Count
}
$status = if ($buildExit -eq 0 -and $binaryMatches -eq 0 -and $mapMatches -eq 0) { 'PASS' } else { 'HELD' }
$hash = if (Test-Path $exe) { (Get-FileHash $exe -Algorithm SHA256).Hash } else { 'NOT_BUILT' }
@(
    'RECEIPT=PROBE_AUDIT'
    "BUILD_EXIT=$buildExit"
    "GENESIS_RELEASE_NO_PROBES=$flag"
    "PROBE_CLEANUP_ATTESTATION=$status"
    "PROBE_SOURCE_MATCHES=$sourceMatches"
    "PROBE_BINARY_MATCHES=$binaryMatches"
    "PROBE_MAP_MATCHES=$mapMatches"
    "BINARY_SHA256=$hash"
    'PRODUCTION_PROMOTE=0'
    'CERTIFICATION=HELD'
) | Set-Content -LiteralPath $ReceiptPath -Encoding ASCII
Get-Content -LiteralPath $ReceiptPath
if ($status -ne 'PASS') { exit 2 }
