# ==============================================================================
# build_and_certify_all.ps1
# Assembles the MASM64 Hardware-Paced Dual-GPU Stack + Reconciles ResidencyManager
# and builds RawrXD-Win32IDE-Native & RawrXD-IDE in Release configuration.
# ==============================================================================
$ErrorActionPreference = "Stop"
Set-Location "F:\rawrxd"

$MsvcBin = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
$Ml64    = Join-Path $MsvcBin "ml64.exe"
$LibExe  = Join-Path $MsvcBin "lib.exe"

# 1. Assemble all MASM64 Hardware-Paced & Zero-Storage Modules
$RgieDir = "F:\rawrxd\src\asm\rgie"
$HwObjDir = Join-Path $RgieDir "obj_hw"
New-Item -ItemType Directory -Force -Path $HwObjDir | Out-Null

$HwModules = @(
    "rgie_houdini_streamer.asm",
    "rgie_scanout_hardware_specs.asm",
    "rgie_monitor_driven_scheduler.asm",
    "rgie_hid_zero_storage_seed.asm",
    "rgie_instruction_synth.asm",
    "rgie_gpu_dual_cert.asm"
)

$HwObjs = @()
foreach ($m in $HwModules) {
    $src = Join-Path $RgieDir $m
    if (Test-Path $src) {
        $obj = Join-Path $HwObjDir ([System.IO.Path]::GetFileNameWithoutExtension($m) + ".obj")
        & $Ml64 /c /nologo /W3 /Fo $obj $src
        if ($LASTEXITCODE -ne 0) { throw "ml64 failed on $m" }
        $HwObjs += $obj
        Write-Host "[MASM64 PASS] $m" -ForegroundColor Green
    }
}

if ($HwObjs.Count -gt 0) {
    $HwLib = Join-Path $RgieDir "rgie_hardware_paced.lib"
    & $LibExe /nologo /OUT:$HwLib $HwObjs
    if ($LASTEXITCODE -ne 0) { throw "lib.exe failed on $HwLib" }
    Write-Host "[MASM64 LIB] Archived $($HwObjs.Count) modules -> $HwLib" -ForegroundColor Cyan
}

# 2. Run ResidencyManager semantic reconciliation & IDE Release build if present
if (Test-Path "F:\rawrxd\recover_residency_and_build.ps1") {
    & "F:\rawrxd\recover_residency_and_build.ps1"
}