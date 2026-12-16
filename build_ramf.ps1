# RAMF Prototype Build Script
# Assembles MASM source → COFF object → DLL
# Requires: ml64.exe, link.exe (Visual Studio Build Tools)

param(
    [switch]$Clean,
    [switch]$Verbose
)

$ErrorActionPreference = "Stop"

# Toolchain paths (VS 2022 Build Tools)
$MSVC_ROOT = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207"
$ML64  = Join-Path $MSVC_ROOT "bin\Hostx64\x64\ml64.exe"
$LINK  = Join-Path $MSVC_ROOT "bin\Hostx64\x64\link.exe"
# Find kernel32.lib in Windows SDK
$SDK_LIB_ROOT = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64"
$LIB = Join-Path $SDK_LIB_ROOT "kernel32.lib"

# Verify toolchain
if (-not (Test-Path $ML64)) {
    Write-Host "[ERROR] ml64.exe not found at: $ML64" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $LINK)) {
    Write-Host "[ERROR] link.exe not found at: $LINK" -ForegroundColor Red
    exit 1
}
if (-not (Test-Path $LIB)) {
    Write-Host "[WARN] kernel32.lib not found at: $LIB - linking without libs" -ForegroundColor Yellow
    $LIB = $null
}

Write-Host "================================================" -ForegroundColor Cyan
Write-Host "  RAMF Prototype Build" -ForegroundColor Cyan
Write-Host "  MASM → COFF (.obj) → DLL" -ForegroundColor Cyan
Write-Host "================================================" -ForegroundColor Cyan

$ProjectRoot = $PSScriptRoot
$BuildDir = Join-Path $ProjectRoot "ramf_build"
$OutDll   = Join-Path $ProjectRoot "ramf_proto.dll"
$OutObj   = Join-Path $BuildDir "ramf_proto.obj"
$AsmFile  = Join-Path $ProjectRoot "ramf_proto.asm"
$AsmFile2 = Join-Path $ProjectRoot "genesis_core.asm"
$AsmFile3 = Join-Path $ProjectRoot "genesis_exec_graph.asm"
$AsmFile4 = Join-Path $ProjectRoot "genesis_curriculum.asm"

if ($Clean) {
    if (Test-Path $BuildDir) { Remove-Item $BuildDir -Recurse -Force }
    if (Test-Path $OutDll)   { Remove-Item $OutDll -Force }
    Write-Host "[OK] Clean complete" -ForegroundColor Green
    exit 0
}

New-Item -ItemType Directory -Force -Path $BuildDir | Out-Null

# --- Step 1: Assemble both MASM source files ---
Write-Host "`n[1/2] Assembling: $AsmFile" -ForegroundColor Cyan
$AsmArgs = @(
    "/c",
    "/nologo",
    "/W3",
    "/Zi",
    "/Fo$OutObj",
    $AsmFile
)

$result = & $ML64 $AsmArgs 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] MASM assembly failed (ramf_proto.asm)" -ForegroundColor Red
    Write-Host $result -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Object file: $OutObj" -ForegroundColor Green

$OutObj2 = Join-Path $BuildDir "genesis_core.obj"
Write-Host "`n[1/2b] Assembling: $AsmFile2" -ForegroundColor Cyan
$AsmArgs2 = @(
    "/c",
    "/nologo",
    "/W3",
    "/Zi",
    "/Fo$OutObj2",
    $AsmFile2
)

$result = & $ML64 $AsmArgs2 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] MASM assembly failed (genesis_core.asm)" -ForegroundColor Red
    Write-Host $result -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Object file: $OutObj2" -ForegroundColor Green

$OutObj3 = Join-Path $BuildDir "genesis_exec_graph.obj"
Write-Host "`n[1/2c] Assembling: $AsmFile3" -ForegroundColor Cyan
$AsmArgs3 = @(
    "/c",
    "/nologo",
    "/W3",
    "/Zi",
    "/Fo$OutObj3",
    $AsmFile3
)

$result = & $ML64 $AsmArgs3 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] MASM assembly failed (genesis_exec_graph.asm)" -ForegroundColor Red
    Write-Host $result -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Object file: $OutObj3" -ForegroundColor Green

$OutObj4 = Join-Path $BuildDir "genesis_curriculum.obj"
Write-Host "`n[1/2d] Assembling: $AsmFile4" -ForegroundColor Cyan
$AsmArgs4 = @(
    "/c",
    "/nologo",
    "/W3",
    "/Zi",
    "/Fo$OutObj4",
    $AsmFile4
)

$result = & $ML64 $AsmArgs4 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] MASM assembly failed (genesis_curriculum.asm)" -ForegroundColor Red
    Write-Host $result -ForegroundColor Red
    exit 1
}
Write-Host "[OK] Object file: $OutObj4" -ForegroundColor Green

# --- Step 2: Link to DLL ---
Write-Host "`n[2/2] Linking: $OutDll" -ForegroundColor Cyan
$LinkArgs = @(
    "/DLL",
    "/MACHINE:X64",
    "/NODEFAULTLIB",
    "/ENTRY:DllMain",
    "/LARGEADDRESSAWARE:NO",
    "/OPT:REF",
    "/OPT:ICF",
    "/OUT:$OutDll",
    "/MAP:$BuildDir\ramf_proto.map",
    "/DEBUG",
    "/PDB:$BuildDir\ramf_proto.pdb",
    "/EXPORT:DllMain",
    "/EXPORT:ramf_init",
    "/EXPORT:ramf_forward",
    "/EXPORT:ramf_token",
    "/EXPORT:ramf_query",
    "/EXPORT:ramf_learn",
    "/EXPORT:ramf_save",
    "/EXPORT:ramf_load",
    "/EXPORT:ramf_crc64",
    "/EXPORT:ramf_verify",
    "/EXPORT:ramf_get_api",
    "/EXPORT:ramf_free",
    "/EXPORT:ramf_publish_raw_eax",
    "/EXPORT:ramf_load_computed_crc",
    "/EXPORT:ramf_load_stored_crc",
    "/EXPORT:ramf_load_diag",
    "/EXPORT:ramf_load_stage",
    "/EXPORT:ramf_load_error",
    "/EXPORT:GenesisSize",
    "/EXPORT:GenesisInit",
    "/EXPORT:GenesisDictLookup",
    "/EXPORT:GenesisDictIntern",
    "/EXPORT:GenesisEdgeAdd",
    "/EXPORT:GenesisObserve",
    "/EXPORT:GenesisAcquireRawBuffer",
    "/EXPORT:GenesisAim",
    "/EXPORT:GenesisStep",
    "/EXPORT:GenesisTraverseNeighbors",
    "/EXPORT:GenesisCompileAndRun",
    "/EXPORT:CurriculumSize",
    "/EXPORT:CurriculumInit",
    "/EXPORT:CurriculumInternWord",
    "/EXPORT:CurriculumNormalizeUTF8",
    "/EXPORT:CurriculumConceptId",
    "/EXPORT:CurriculumContextCreate",
    "/EXPORT:CurriculumContextDestroy",
    "/EXPORT:CurriculumAssociateConcepts",
    "/EXPORT:CurriculumObserveText",
    "/EXPORT:CurriculumPersistState",
    "/EXPORT:CurriculumRestoreState",
    "/EXPORT:CurriculumEvidenceLog",
    "/EXPORT:CurriculumConfidenceScore",
    "/EXPORT:CurriculumDetectContradiction",
    "/EXPORT:CurriculumRankCandidates",
    "/EXPORT:CurriculumExecuteVerified",
    "/EXPORT:CurriculumFeedbackAndCorrection",
    "/EXPORT:CurriculumGeneralizationTest",
    $OutObj,
    $OutObj2,
    $OutObj3,
    $OutObj4
)
if ($LIB) { $LinkArgs += $LIB }

$result = & $LINK $LinkArgs 2>&1
if ($LASTEXITCODE -ne 0) {
    Write-Host "[FAIL] Link failed" -ForegroundColor Red
    Write-Host $result -ForegroundColor Red
    exit 1
}
Write-Host "[OK] DLL built: $OutDll" -ForegroundColor Green

if (Test-Path $OutDll) {
    $fi = Get-Item $OutDll
    $sizeKB = [math]::Round($fi.Length / 1KB, 2)
    Write-Host "  Size: $sizeKB KB" -ForegroundColor Gray
}

Write-Host "`n================================================" -ForegroundColor Cyan
Write-Host "  RAMF build complete" -ForegroundColor Green
Write-Host "================================================" -ForegroundColor Cyan
