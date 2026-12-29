$ErrorActionPreference = "Stop"

$root = "F:\rawrxd\src\asm\hexmag"
$vs = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools"
$tools = Join-Path $vs "VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"
$ml64 = Join-Path $tools "ml64.exe"
$cl   = Join-Path $tools "cl.exe"
$link = Join-Path $tools "link.exe"

if (!(Test-Path $ml64)) { throw "ml64.exe not found: $ml64" }
if (!(Test-Path $cl))   { throw "cl.exe not found: $cl" }
if (!(Test-Path $link)) { throw "link.exe not found: $link" }

$v1Ok = $false
$v2Ok = $false

foreach ($version in @("v1", "v2")) {
    Write-Host "========================================"
    Write-Host "VERIFYING $version"
    Write-Host "========================================"

    $dir = Join-Path $root $version
    Push-Location $dir

    # Clean stale artifacts
    foreach ($f in @("test_msvc.exe", "test_msvc.obj", "hexmag_moe.obj", "windows_receipt.txt")) {
        if (Test-Path $f) { Remove-Item $f -Force }
    }

    # Create MSVC-adapted test harness from the original Linux test.c
    $src = Get-Content -Raw -Path "test.c"
    $src = $src -replace '__attribute__\s*\(\s*\(\s*ms_abi\s*\)\s*\)', ''
    Set-Content -Path "test_msvc.c" -Value $src

    # Assemble
    & $ml64 /nologo /c /W3 /WX /Fohexmag_moe.obj hexmag_moe.asm
    if ($LASTEXITCODE -ne 0) { throw "ml64 failed for $version" }
    Write-Host "ML64=PASS"

    # Compile
    & $cl /nologo /O2 /W3 /WX /c /Fotest_msvc.obj test_msvc.c
    if ($LASTEXITCODE -ne 0) { throw "cl compile failed for $version" }
    Write-Host "CL_COMPILE=PASS"

    # Link
    & $link /nologo /machine:x64 /out:test_msvc.exe test_msvc.obj hexmag_moe.obj
    if ($LASTEXITCODE -ne 0) { throw "link failed for $version" }
    Write-Host "LINK=PASS"

    # Run
    & .\test_msvc.exe 2>&1 | Tee-Object -Variable runOutput
    $testExit = $LASTEXITCODE
    $runOutput | Out-File -FilePath "windows_receipt.txt" -Encoding utf8
    Add-Content -Path "windows_receipt.txt" -Value ("TEST_EXIT=" + $testExit)

    Write-Host ($runOutput -join "`n")

    if ($testExit -ne 0) { throw "test executable failed for $version (exit $testExit)" }

    # Check required markers
    $required = @("SPARSE_FORWARD=PASS", "ROUTING_TRIALS=10000 PASS", "INVALID_INPUT=PASS", "DENSE=PASS", "MIX=PASS")
    foreach ($marker in $required) {
        if (-not ($runOutput -like "*$marker*")) { throw "Missing marker '$marker' for $version" }
    }

    if ($version -eq "v2") {
        foreach ($marker in @("SWIGLU=PASS 201", "ROUTER_PROJECTION=PASS")) {
            if (-not ($runOutput -like "*$marker*")) { throw "Missing marker '$marker' for $version" }
        }
    }

    Add-Content -Path "windows_receipt.txt" -Value "WINDOWS_ACCEPTANCE=PASS"
    Write-Host "$version WINDOWS_ACCEPTANCE=PASS"

    if ($version -eq "v1") { $v1Ok = $true } else { $v2Ok = $true }

    Pop-Location
}

Write-Host ""
Write-Host "HEXMAG_WINDOWS_ACCEPTANCE=PASS"
Write-Host "V1_WINDOWS_ACCEPTANCE=PASS"
Write-Host "V2_WINDOWS_ACCEPTANCE=PASS"
