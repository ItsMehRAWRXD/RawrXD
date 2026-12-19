# assemble_and_link.ps1
# Canonical Genesis build: assemble exactly nine MASM modules, then link
# into a zero-CRT genesis.exe. No wildcard discovery, no stale D:\rawrxd paths.

param(
    [string]$OutDir = "F:\rawrxd\bin\genesis",
    [string]$ObjDir = "F:\rawrxd\bin\genesis\objs",
    [ValidateSet("Debug","Release")][string]$Config = "Debug",
    [ValidateSet(0,1)][int]$ReleaseNoProbes = 0,
    [string]$MapFile = "",
    [switch]$LinkOnly,
    [switch]$AssembleOnly
)

$ErrorActionPreference = "Continue"
$RepoRoot = "F:\rawrxd"
$ml64 = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe"
$link = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\link.exe"

if (!(Test-Path $ml64)) { throw "ml64.exe not found at $ml64" }
if (!(Test-Path $link)) { throw "link.exe not found at $link" }
if (!(Test-Path $OutDir)) { New-Item -ItemType Directory -Path $OutDir -Force | Out-Null }
if (!(Test-Path $ObjDir)) { New-Item -ItemType Directory -Path $ObjDir -Force | Out-Null }

$root = "F:\rawrxd\src\asm\genesis"
$rootCreative = "F:\rawrxd"

# Canonical Genesis source manifest (exact, no wildcard discovery).
# Keep the generation producer in the graph; it supplies
# Genesis_AdvanceGeneration used by genesis_learn.asm.
$genesisModules = @(
    "genesis_main.asm",
    "genesis_persist.asm",
    "genesis_query_certify.asm",
    "genesis_runtime.asm",
    "genesis_core.asm",
    "genesis_learn.asm",
    "genesis_exec_graph.asm",
    "genesis_curriculum.asm",
    "genesis_csr_ramf.asm",
    "genesis_generation.asm"
    ,"genesis_creative.asm"
    ,"genesis_creative_property.asm"
    ,"genesis_ramf_v4.asm"
)

# Root-level creative engine modules required by genesis_creative.asm
# (SceneAddObject, GeometryBuild*, SpatialSolve, SvgSerialize, HtmlAssemble,
#  AnimationEmit, VerifyAnatomy, CreativeMemStoreObject).
$creativeModules = @(
    "genesis_scene.asm",
    "genesis_geometry.asm",
    "genesis_spatial.asm",
    "genesis_svg.asm",
    "genesis_html.asm",
    "genesis_animation.asm",
    "genesis_visual_verify.asm",
    "genesis_creative_memory.asm"
)

Write-Host "============================================" -Fore Cyan
Write-Host " GENESIS: Canonical Assemble + Link" -Fore Cyan
Write-Host "============================================" -Fore Cyan
Write-Host " Root:       $root" -Fore White
Write-Host " Obj dir:    $ObjDir" -Fore White
Write-Host " Out dir:    $OutDir" -Fore White
Write-Host " Modules:    $totalModules ($($genesisModules.Count) core + $($creativeModules.Count) creative)" -Fore White
Write-Host " Flags:      /c /nologo /W3 /WX" -Fore White
Write-Host " Config:     $Config (GENESIS_RELEASE_NO_PROBES=$ReleaseNoProbes)" -Fore White
Write-Host ""

# ---------------------------------------------------------------
# Phase 1: Assemble exactly the nine canonical modules
# ---------------------------------------------------------------
if (!$LinkOnly) {
    Write-Host "[PHASE 1] Assembling nine canonical MASM modules..." -Fore Yellow

    $ok = 0; $fail = 0; $failList = @()

    foreach ($mod in $genesisModules) {
        $srcPath = Join-Path $root $mod
        $objName = [System.IO.Path]::GetFileNameWithoutExtension($mod) + ".obj"
        $objPath = Join-Path $ObjDir $objName

        if (!(Test-Path $srcPath)) {
            $fail++
            $failList += "$mod : SOURCE NOT FOUND at $srcPath"
            Write-Host "  FAIL: $mod (source missing)" -Fore Red
            continue
        }

        $errLog = Join-Path $ObjDir "$([System.IO.Path]::GetFileNameWithoutExtension($mod)).err"
        $define = "/DGENESIS_RELEASE_NO_PROBES=$ReleaseNoProbes"
        $proc = Start-Process -FilePath $ml64 -ArgumentList "/c /nologo /W3 /WX -I`"$RepoRoot`" $define /Fo`"$objPath`" `"$srcPath`"" `
            -Wait -PassThru -NoNewWindow -RedirectStandardError $errLog -RedirectStandardOutput "$ObjDir\$([System.IO.Path]::GetFileNameWithoutExtension($mod)).log"

        if ($proc.ExitCode -eq 0) {
            $ok++
            Remove-Item $errLog, "$ObjDir\$([System.IO.Path]::GetFileNameWithoutExtension($mod)).log" -Force -ErrorAction SilentlyContinue
            Write-Host "  OK:   $mod" -Fore Green
        } else {
            $fail++
            $errText = Get-Content $errLog -Raw -ErrorAction SilentlyContinue
            $failList += "$mod : $errText"
            Write-Host "  FAIL: $mod" -Fore Red
            if ($errText) { $firstLine = ($errText -split "`n")[0]; Write-Host "    $firstLine" -Fore Red }
        }
    }

    Write-Host "  Assembled: $ok  Failed: $fail  Total: $($genesisModules.Count)" -Fore $(if ($fail -gt 0) { "Red" } else { "Green" })
    if ($fail -gt 0) {
        Write-Host "`n  Failed assemblies:" -Fore Red
        foreach ($f in $failList) { $firstLine = ($f -split "`n")[0]; Write-Host "    $firstLine" -Fore Red }
        exit 1
    }
}

# ---------------------------------------------------------------
# Phase 1b: Assemble root-level creative engine modules
# ---------------------------------------------------------------
if (!$LinkOnly) {
    Write-Host "`n[PHASE 1b] Assembling creative engine MASM modules..." -Fore Yellow

    $ok = 0; $fail = 0; $failList = @()

    foreach ($mod in $creativeModules) {
        $srcPath = Join-Path $rootCreative $mod
        $objName = [System.IO.Path]::GetFileNameWithoutExtension($mod) + ".obj"
        $objPath = Join-Path $ObjDir $objName

        if (!(Test-Path $srcPath)) {
            $fail++
            $failList += "$mod : SOURCE NOT FOUND at $srcPath"
            Write-Host "  FAIL: $mod (source missing)" -Fore Red
            continue
        }

        $errLog = Join-Path $ObjDir "$([System.IO.Path]::GetFileNameWithoutExtension($mod)).err"
        $define = "/DGENESIS_RELEASE_NO_PROBES=$ReleaseNoProbes"
        $proc = Start-Process -FilePath $ml64 -ArgumentList "/c /nologo /W3 /WX -I`"$RepoRoot`" $define /Fo`"$objPath`" `"$srcPath`"" `
            -Wait -PassThru -NoNewWindow -RedirectStandardError $errLog -RedirectStandardOutput "$ObjDir\$([System.IO.Path]::GetFileNameWithoutExtension($mod)).log"

        if ($proc.ExitCode -eq 0) {
            $ok++
            Remove-Item $errLog, "$ObjDir\$([System.IO.Path]::GetFileNameWithoutExtension($mod)).log" -Force -ErrorAction SilentlyContinue
            Write-Host "  OK:   $mod" -Fore Green
        } else {
            $fail++
            $errText = Get-Content $errLog -Raw -ErrorAction SilentlyContinue
            $failList += "$mod : $errText"
            Write-Host "  FAIL: $mod" -Fore Red
            if ($errText) { $firstLine = ($errText -split "`n")[0]; Write-Host "    $firstLine" -Fore Red }
        }
    }

    Write-Host "  Assembled: $ok  Failed: $fail  Total: $($creativeModules.Count)" -Fore $(if ($fail -gt 0) { "Red" } else { "Green" })
    if ($fail -gt 0) {
        Write-Host "`n  Failed assemblies:" -Fore Red
        foreach ($f in $failList) { $firstLine = ($f -split "`n")[0]; Write-Host "    $firstLine" -Fore Red }
        exit 1
    }
}

if ($AssembleOnly) {
    Write-Host "`n[DONE] Assemble-only mode. Objects in: $ObjDir" -Fore Cyan
    exit 0
}

# ---------------------------------------------------------------
# Phase 2: Link freshly assembled objects
# ---------------------------------------------------------------
Write-Host "`n[PHASE 2] Linking zero-CRT genesis.exe..." -Fore Yellow

$objPaths = @()
foreach ($mod in $genesisModules) {
    $objName = [System.IO.Path]::GetFileNameWithoutExtension($mod) + ".obj"
    $objPath = Join-Path $ObjDir $objName
    if (!(Test-Path $objPath)) { throw "Object not found: $objPath" }
    $objPaths += "`"$objPath`""
}

# Add creative engine objects
foreach ($mod in $creativeModules) {
    $objName = [System.IO.Path]::GetFileNameWithoutExtension($mod) + ".obj"
    $objPath = Join-Path $ObjDir $objName
    if (!(Test-Path $objPath)) { throw "Object not found: $objPath" }
    $objPaths += "`"$objPath`""
}

$totalModules = $genesisModules.Count + $creativeModules.Count
Write-Host "  Linking $totalModules objects into genesis.exe..." -Fore White

$objlist = $objPaths -join ' '

$finalExe = Join-Path $OutDir "genesis.exe"
$rspFile = Join-Path $OutDir "link.rsp"
$linkOut = Join-Path $OutDir "link_output.log"
$linkErr = Join-Path $OutDir "link_errors.log"

# Linker response file: all freshly assembled objects, nothing more
$objPaths | Out-File -FilePath $rspFile -Encoding ASCII

# KERNEL32 + SHELL32 only (zero-CRT import audit)
$kern = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.lib"
$shell = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\shell32.lib"

$linkArgs = @(
    "/NOLOGO",
    "/OUT:$finalExe",
    "/ENTRY:mainCRTStartup",
    "/SUBSYSTEM:CONSOLE",
    "/MACHINE:X64",
    "/FIXED:NO",
    "/INCREMENTAL:NO",
    "/NODEFAULTLIB",
    "/LIBPATH:$([System.IO.Path]::GetDirectoryName($kern))",
    "/LIBPATH:$([System.IO.Path]::GetDirectoryName($shell))",
    $kern,
    $shell,
    "@$rspFile"
)

if ($MapFile) {
    $mapDir = Split-Path -Parent $MapFile
    if ($mapDir -and !(Test-Path $mapDir)) { New-Item -ItemType Directory -Path $mapDir -Force | Out-Null }
    $linkArgs += "/MAP:$MapFile"
    $linkArgs += "/MAPINFO:EXPORTS"
}

Write-Host "  Linking exactly 9 objects into: $finalExe" -Fore White

$linkText = & $link @linkArgs 2>&1
$linkExit = $LASTEXITCODE
$linkText | Out-File -FilePath $linkOut -Encoding ASCII
$proc = [pscustomobject]@{ ExitCode = $linkExit }

$errors = Get-Content $linkOut -Raw -ErrorAction SilentlyContinue
$fatals = ($errors -split "`n") | Where-Object { $_ -match "fatal error" }

if ($proc.ExitCode -eq 0 -and (Test-Path $finalExe)) {
    $size = (Get-Item $finalExe).Length
    Write-Host "`n============================================" -Fore Green
    Write-Host " GENESIS BUILD COMPLETE" -Fore Green
    Write-Host " Output:   $finalExe" -Fore White
    Write-Host " Size:     $size bytes" -Fore White
    Write-Host " Objects:  $($genesisModules.Count)" -Fore White
    Write-Host " Warnings: $($fatals.Count)" -Fore Green
    Write-Host "============================================" -Fore Green
} else {
    Write-Host "`n[FAILED] Exit code: $($proc.ExitCode)" -Fore Red
    if ($fatals) {
        Write-Host "Fatal errors:" -Fore Red
        $fatals | ForEach-Object { Write-Host "  $_" -Fore Red }
    }
    Write-Host "Full log: $linkOut" -Fore Gray
    Write-Host "Link errors: $linkErr" -Fore Gray
    exit 1
}
