$ErrorActionPreference = "Stop"
$RgieDir = Split-Path -Parent $MyInvocation.MyCommand.Path
Set-Location $RgieDir

New-Item -ItemType Directory -Force -Path "$RgieDir\obj", "$RgieDir\bin", "$RgieDir\logs", "$RgieDir\evidence" | Out-Null

# 1. Record verified core & Genesis v1 baseline hashes (RGIE-R01)
$Hashes = @()
foreach ($Target in @(
    "$RgieDir\rgie_core.asm",
    "$RgieDir\obj\rgie_core.obj",
    "F:\rawrxd\ramf_proto.dll"
)) {
    if (Test-Path $Target) {
        $H = Get-FileHash -Path $Target -Algorithm SHA256
        $Hashes += [PSCustomObject]@{
            File      = $H.Path
            SHA256    = $H.Hash
            Bytes     = (Get-Item $Target).Length
            Timestamp = (Get-Date -Format "o")
        }
    }
}
$Hashes | Export-Csv -NoTypeInformation -Path "$RgieDir\evidence\baseline_hashes.csv"
Write-Host "Recorded baseline hashes to evidence\baseline_hashes.csv"

# 2. Inspect git history for clean pre-corruption commits of src/asm/rgie (RGIE-R02)
Push-Location "F:\rawrxd"
git status --short src/asm/rgie/
git log -n 5 --oneline -- src/asm/rgie/
Pop-Location