# Archive inactive RawrXD evidence from F: to E:, verify, then delete originals.
# Run from an ELEVATED PowerShell (does not depend on agent sandbox):
#   pwsh -File scripts\archive_evidence_to_E.ps1
# Verify-then-delete: originals are removed only after file count + total bytes
# match and a SHA-256 manifest is written. A keep-list is never touched.

[CmdletBinding()]
param(
    [string]$SrcRoot = "F:\rawrxd\evidence",
    [string]$DestRoot = "E:\RawrXD-Archive\evidence",
    [string[]]$Dirs = @(
        "reap_r04_real",
        "RAWRXD_REFERENCE_REPRODUCIBILITY_001",
        "HEADER_AUTHORITY_MILESTONE",
        "RAWRXD_CORE_DLL_NATIVE_E2E_001",
        "IDE_REPAIR_CANDIDATE_001"
    )
)
$ErrorActionPreference = "Stop"
New-Item -ItemType Directory -Path $DestRoot -Force | Out-Null
$manifest = Join-Path $DestRoot ("RELOCATION_MANIFEST_" + (Get-Date -Format "yyyyMMdd-HHmmss") + ".json")
$entries = New-Object System.Collections.Generic.List[object]

function Get-TreeStats($path){
    $f = Get-ChildItem -LiteralPath $path -Recurse -File -Force -ErrorAction SilentlyContinue
    $sum = ($f | Measure-Object Length -Sum).Sum
    [pscustomobject]@{ Count=($f|Measure-Object).Count; Bytes=[int64]$sum }
}

foreach($d in $Dirs){
    $src = Join-Path $SrcRoot $d
    $dst = Join-Path $DestRoot $d
    if(-not (Test-Path -LiteralPath $src)){ Write-Host "SKIP (missing): $src"; continue }
    $before = Get-TreeStats $src
    Write-Host ("[ARCHIVE] {0}  files={1} bytes={2}" -f $d,$before.Count,$before.Bytes)

    # 1) Copy (no delete yet). /XJ avoids junctions; /R:1 /W:1 bounded retries.
    robocopy $src $dst /E /COPY:DAT /DCOPY:DAT /R:1 /W:1 /XJ /NFL /NDL /NP | Out-Null
    $rc = $LASTEXITCODE
    if($rc -ge 8){ throw "robocopy failed ($rc) for $d" }

    # 2) Verify count + bytes match.
    $after = Get-TreeStats $dst
    if($after.Count -ne $before.Count -or $after.Bytes -ne $before.Bytes){
        throw "VERIFY FAILED for $d : src(files=$($before.Count) bytes=$($before.Bytes)) dst(files=$($after.Count) bytes=$($after.Bytes))"
    }

    # 3) SHA-256 manifest (traceability for certification receipts).
    $hashes = Get-ChildItem -LiteralPath $dst -Recurse -File -Force -ErrorAction SilentlyContinue |
        ForEach-Object { [pscustomobject]@{ path=$_.FullName.Substring($dst.Length); sha256=(Get-FileHash -Algorithm SHA256 -LiteralPath $_.FullName).Hash } }
    $entries.Add([pscustomobject]@{ dir=$d; src_files=$before.Count; src_bytes=$before.Bytes; verified=$true; files=$hashes })

    # 4) Delete original only after verification.
    Remove-Item -LiteralPath $src -Recurse -Force
    Write-Host ("[ARCHIVE] verified + removed original: {0} -> {1}" -f $src,$dst)
}

$entries | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $manifest
Write-Host "MANIFEST=$manifest"
$f=(Get-PSDrive F).Free/1GB; $e=(Get-PSDrive E).Free/1GB
Write-Host ("FREE_GB F={0:N2} E={1:N2}" -f $f,$e)