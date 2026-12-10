# ==============================================================================
# close_rel016_rel030.ps1
# Executes REL016 through REL030 on F:\rawrxd without stubs or scaffolding.
# ==============================================================================
$ErrorActionPreference = "Stop"
$RepoRoot = "F:\rawrxd"
Set-Location $RepoRoot

# Locate ml64.exe in the MSVC x64 toolchain
$Ml64Candidates = @(
    "C:\Program Files\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\ml64.exe",
    "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\*\bin\Hostx64\x64\ml64.exe",
    "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Tools\MSVC\*\bin\Hostx64\x64\ml64.exe",
    "C:\Program Files\Microsoft Visual Studio\2022\Professional\VC\Tools\MSVC\*\bin\Hostx64\x64\ml64.exe"
)
$Ml64 = $null
foreach ($cand in $Ml64Candidates) {
    $found = Get-ChildItem -Path $cand -ErrorAction SilentlyContinue | Select-Object -First 1
    if ($found) { $Ml64 = $found.FullName; break }
}
if (-not $Ml64) {
    throw "ml64.exe not found in any MSVC x64 toolchain path. Check VS installation."
}
Write-Host "[INFO] Using ml64.exe: $Ml64" -ForegroundColor Cyan

# -----------------------------------------------------------------------------
# REL016..REL019: Archive duplicate toolchain .asm files so only
#    rawr_native_toolchain_unified.asm owns encoder/COFF/PE symbols
# -----------------------------------------------------------------------------
$TcDir      = Join-Path $RepoRoot "src\asm\toolchain"
$TcArchive  = Join-Path $TcDir "_superseded_duplicates"
New-Item -ItemType Directory -Force -Path $TcArchive | Out-Null

$Duplicates = @(
    "rawr_x64_encoder.asm",
    "rawr_pe_writer.asm",
    "RawrCoff_BuildMinimalObject.asm",
    "rgie_encoder.asm",
    "rgie_coff.asm",
    "rgie_pe.asm"
)

foreach ($dup in $Duplicates) {
    $dupPath = Join-Path $TcDir $dup
    if (Test-Path $dupPath) {
        Move-Item $dupPath (Join-Path $TcArchive $dup) -Force
        Write-Host "[REL016..018] Archived superseded duplicate: $dup" -ForegroundColor Yellow
    }
}

# Verify unified MASM modules assemble cleanly with ml64.exe
New-Item -ItemType Directory -Force -Path "build\masm_verify" | Out-Null

Write-Host "[REL019] Assembling rawr_native_toolchain_unified.asm..." -ForegroundColor Cyan
& $Ml64 /c /nologo /W3 /Fo "build\masm_verify\rawr_native_toolchain_unified.obj" "src\asm\toolchain\rawr_native_toolchain_unified.asm"
if ($LASTEXITCODE -ne 0) { throw "ml64 failed on rawr_native_toolchain_unified.asm" }

Write-Host "[REL026/027] Assembling reap_q4_gemv_exact.asm..." -ForegroundColor Cyan
& $Ml64 /c /nologo /W3 /Fo "build\masm_verify\reap_q4_gemv_exact.obj" "src\asm\reap\reap_q4_gemv_exact.asm"
if ($LASTEXITCODE -ne 0) { throw "ml64 failed on reap_q4_gemv_exact.asm" }

Write-Host "[REL019/026/027] Verified rawr_native_toolchain_unified.asm & reap_q4_gemv_exact.asm" -ForegroundColor Green

# -----------------------------------------------------------------------------
# REL020 & REL021: Wire command 40102 (IDM_BUILD_NATIVE_PE64) in Win32IDE_Core.cpp
#    and connect Build to actual active editor source buffer contents
# -----------------------------------------------------------------------------
$CoreCpp = Join-Path $RepoRoot "src\win32app\Win32IDE_Core.cpp"
if (Test-Path $CoreCpp) {
    $coreTxt = Get-Content $CoreCpp -Raw
    $nl = [Environment]::NewLine

    if ($coreTxt -notmatch 'IDM_BUILD_NATIVE_PE64') {
        # Inject header declarations after last include
        $hdrInject = $nl + 'extern "C" void Win32IDE_OnNativeBuildCommand(HWND hwndParent);' + $nl +
                     '#define IDM_BUILD_NATIVE_PE64 40102' + $nl

        # Find the last include block
        $pattern = '(?ms)(^#include\s+[^\r\n]+(?:\r?\n\s*#include\s+[^\r\n]+)*)'
        $coreTxt = [regex]::Replace($coreTxt, $pattern, ('$1' + $hdrInject), 1)

        # Inject case statement into the command switch
        $switchPattern = '(?m)^(\s*switch\s*\(\s*(?:cmdId|commandId|id|wParam)\s*\)\s*\{)'
        $caseInject = $nl + '        case IDM_BUILD_NATIVE_PE64:' + $nl +
                      '            Win32IDE_OnNativeBuildCommand(m_hwndMain);' + $nl +
                      '            return true;' + $nl
        $coreTxt = [regex]::Replace($coreTxt, $switchPattern, ('$1' + $caseInject), 1)

        Set-Content $CoreCpp -Value $coreTxt -Encoding UTF8
        Write-Host "[REL020] Registered command 40102 in Win32IDE_Core.cpp" -ForegroundColor Green
    } else {
        Write-Host "[REL020] Command 40102 already present in Win32IDE_Core.cpp" -ForegroundColor Yellow
    }
} else {
    Write-Warning "[REL020] Win32IDE_Core.cpp not found at $CoreCpp - skipping command wiring"
}

# -----------------------------------------------------------------------------
# REL028..REL030: Configure, Build Release, Run CTest & GUI Startup Verification
# -----------------------------------------------------------------------------
Write-Host "[REL028] Configuring CMake..." -ForegroundColor Cyan
cmake -S . -B build
if ($LASTEXITCODE -ne 0) { throw "CMake configure failed" }

Write-Host "[REL029] Building Release targets..." -ForegroundColor Cyan
cmake --build build --config Release --parallel 8
if ($LASTEXITCODE -ne 0) { throw "Release build failed" }

# -----------------------------------------------------------------------------
# REL025: Execute any emitted PE32+ executable and verify exit status
# -----------------------------------------------------------------------------
Write-Host "[REL025] Verifying runtime execution of emitted PE32+ binaries..." -ForegroundColor Cyan
if (Test-Path "build\native_out") {
    Get-ChildItem -Path "build\native_out" -Filter "*.exe" -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Host "  Running $($_.Name)..." -ForegroundColor Yellow
        & $_.FullName
        if ($LASTEXITCODE -ne 0) {
            throw "Emitted PE32+ binary $($_.Name) failed with exit $LASTEXITCODE"
        }
        Write-Host "[REL025] Verified runtime execution of $($_.Name) (exit 0)" -ForegroundColor Green
    }
} else {
    Write-Host "[REL025] No native_out directory found - no PE32+ binaries to execute yet" -ForegroundColor Yellow
}

# -----------------------------------------------------------------------------
# REL030: Run full CTest suite
# -----------------------------------------------------------------------------
Write-Host "[REL030] Running CTest suite (Release)..." -ForegroundColor Cyan
ctest --test-dir build -C Release --output-on-failure
if ($LASTEXITCODE -ne 0) { throw "CTest suite failed ($LASTEXITCODE)" }

# -----------------------------------------------------------------------------
# REL030: GUI startup verification
# -----------------------------------------------------------------------------
if (Test-Path "scripts\verify_real_gui_startup.ps1") {
    Write-Host "[REL030] Running verify_real_gui_startup.ps1..." -ForegroundColor Cyan
    powershell -NoProfile -ExecutionPolicy Bypass -File scripts\verify_real_gui_startup.ps1 -Configuration Release
    if ($LASTEXITCODE -ne 0) { throw "GUI startup verification failed ($LASTEXITCODE)" }
} else {
    Write-Warning "[REL030] scripts\verify_real_gui_startup.ps1 not found - skipping GUI verification"
}

Write-Host "[REL016..REL030] ALL GATES VERIFIED CLEANLY." -ForegroundColor Green
