$ErrorActionPreference = "Stop"

$repoRoot = "F:\rawrxd"
$srcFile  = Join-Path $repoRoot "tools\entropy_gpu_parity_test.cpp"
$outDir   = Join-Path $repoRoot "build\bin-msvc\Release"
$objDir   = Join-Path $repoRoot "build\obj-isolated\entropy_parity"
$exePath  = Join-Path $outDir "reap_vulkan_dual_gpu_entropy_parity.exe"
$pkgPath  = "E:\reap_build\cd01_gemma3\gemma3.reapsc"

New-Item -ItemType Directory -Force -Path $outDir | Out-Null
New-Item -ItemType Directory -Force -Path $objDir | Out-Null

# 1. Locate vcvarsall.bat via vswhere
$vswhere = "${env:ProgramFiles(x86)}\Microsoft Visual Studio\Installer\vswhere.exe"
if (-not (Test-Path $vswhere)) {
    Write-Error "[FAIL] vswhere.exe not found at $vswhere"
    exit 1
}
$vsPath = & $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$vcvars = Join-Path $vsPath "VC\Auxiliary\Build\vcvarsall.bat"
if (-not (Test-Path $vcvars)) {
    Write-Error "[FAIL] vcvarsall.bat not found at $vcvars"
    exit 1
}

# 2. Extract exact compile/link flags from existing .tlog if present
$tlogCl   = Get-ChildItem -Path (Join-Path $repoRoot "build") -Recurse -Filter "CL.command.1.tlog" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "entropy_gpu_parity" } | Select-Object -First 1
$tlogLink = Get-ChildItem -Path (Join-Path $repoRoot "build") -Recurse -Filter "link.command.1.tlog" -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "entropy_gpu_parity" } | Select-Object -First 1

$vkInc = if ($env:VULKAN_SDK) { "/I`"$($env:VULKAN_SDK)\Include`"" } else { "" }
$vkLibPath = if ($env:VULKAN_SDK) { "/LIBPATH:`"$($env:VULKAN_SDK)\Lib`"" } else { "" }
$vkLib = "vulkan-1.lib"

if ($tlogCl -and $tlogLink) {
    Write-Host "[INFO] Reusing exact flags from $($tlogCl.FullName)"
    $rawCl   = (Get-Content $tlogCl.FullName -Encoding Unicode | Where-Object { $_ -match "entropy_gpu_parity_test\.cpp" } | Select-Object -First 1)
    $rawLink = (Get-Content $tlogLink.FullName -Encoding Unicode | Where-Object { $_ -match "reap_vulkan_dual_gpu_entropy_parity\.exe" } | Select-Object -First 1)

    $clFlags   = ($rawCl -replace '(/Fo|/Fd|/Fe)"[^"]*"', '' -replace '(/Fo|/Fd|/Fe)\S+', '' -replace '"?[^"\s]*entropy_gpu_parity_test\.cpp"?', '').Trim()
    $linkFlags = ($rawLink -replace '/OUT:"[^"]*"', '' -replace '/OUT:\S+', '' -replace '"?[^"\s]*entropy_gpu_parity_test\.obj"?', '').Trim()
} else {
    Write-Host "[INFO] No .tlog found; using canonical Release x64 flags"
    $clFlags   = "/c /std:c++20 /O2 /EHsc /MD /W3 /DNDEBUG /I`"$repoRoot\include`" /I`"$repoRoot\src`" $vkInc /I`"$repoRoot\3rdparty\ggml\include`" /I`"$repoRoot\3rdparty\ggml\src`" /I`"$repoRoot\tools\deep2_debugger`" /external:I `"C:/VulkanSDK/1.4.357.0/include`""
    $vulkanLibPath = if ($env:VULKAN_SDK) { "`"$($env:VULKAN_SDK)\Lib\$vkLib`"" } else { "vulkan-1.lib" }
    $libPaths = "/LIBPATH:`"$repoRoot\build\Release`" /LIBPATH:`"$repoRoot\build\3rdparty\ggml\src\Release`" /LIBPATH:`"$repoRoot\build\3rdparty\ggml\src\ggml-vulkan\Release`" $vkLibPath /LIBPATH:`"$repoRoot\build\cmake-product-msvc-tests`""
    $libs = "$vulkanLibPath deep2_engine_lib.lib rawrxd_gpu_compute.lib ggml.lib ggml-cpu.lib ggml-vulkan.lib ggml-base.lib rawrxd_compression_core.lib rawr_b282_b291_closure.lib kernel32.lib user32.lib gdi32.lib winspool.lib shell32.lib ole32.lib oleaut32.lib uuid.lib comdlg32.lib advapi32.lib"
    $linkFlags = "/SUBSYSTEM:CONSOLE /OPT:REF /OPT:ICF $libPaths $libs /MANIFEST /MANIFESTUAC:`"level='asInvoker' uiAccess='false'`" /manifest:embed /SUBSYSTEM:CONSOLE /OPT:REF /OPT:ICF /LTCG /DYNAMICBASE /NXCOMPAT /IMPLIB:`"$repoRoot\build\Release\reap_vulkan_dual_gpu_entropy_parity.lib`" /MACHINE:X64 /guard:cf /guard:ehcont"
}

# Remove stale binary before rebuild
if (Test-Path $exePath) { Remove-Item $exePath -Force }

$objFile = Join-Path $objDir "entropy_gpu_parity_test.obj"
$pdbFile = Join-Path $objDir "entropy_gpu_parity_test.pdb"

$buildBat = Join-Path $objDir "run_msvc_build.cmd"
@"
@echo off
call "$vcvars" x64 >nul
if errorlevel 1 exit /b 1
cl.exe $clFlags /Fo"$objFile" /Fd"$pdbFile" "$srcFile"
if errorlevel 1 exit /b 1
link.exe $linkFlags /OUT:"$exePath" "$objFile"
if errorlevel 1 exit /b 1
"@ | Out-File -FilePath $buildBat -Encoding ASCII

Write-Host "[STEP 1] Building $exePath ..."
& cmd.exe /c "`"$buildBat`""
if ($LASTEXITCODE -ne 0) {
    Write-Error "[FAIL] Isolated MSVC build failed with exit code $LASTEXITCODE"
    exit 1
}
Write-Host "[PASS] EP03 Build succeeded: $exePath"

# 3. Execute Gate 1 (EP08 — R9700 sequential single-block parity)
Write-Host "`n[STEP 2] Running Gate 1 (EP08 — Sequential max-blocks 1)..."
& $exePath --package $pkgPath --ordinal 0 --max-blocks 1
$gate1Exit = $LASTEXITCODE
Write-Host "[GATE 1] EXIT=$gate1Exit"
if ($gate1Exit -ne 0) { exit $gate1Exit }

# 4. Execute Gate 2 (EP09 — R9700 batched single-block parity)
Write-Host "`n[STEP 3] Running Gate 2 (EP09 — Batched max-blocks 1)..."
& $exePath --package $pkgPath --ordinal 0 --max-blocks 1 --batched
$gate2Exit = $LASTEXITCODE
Write-Host "[GATE 2] EXIT=$gate2Exit"
if ($gate2Exit -ne 0) { exit $gate2Exit }

Write-Host "`n[ALL GATES PASSED] EP03, EP08 (Gate 1), and EP09 (Gate 2) = EXIT 0"
exit 0
