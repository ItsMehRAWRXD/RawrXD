# Builds the GGUF inspector.
#
# The paths are derived from this script's own location, and the compiler is
# found rather than named. A script that carries an absolute path to one
# machine's workspace runs on that machine and nowhere else, and a compiler
# path with a version in it stops working the day the toolchain is updated.
param(
    [string]$Out = ""
)

$here = $PSScriptRoot
$src = Join-Path $here "inspect_gguf.cpp"
if (-not $Out) {
    $Out = Join-Path $here "inspect_gguf.exe"
}

# The compiler and its environment.
#
# The one already on the path is used if there is one, which is the case
# inside a developer command prompt. Otherwise the installed toolchain is
# searched for, newest first.
$cl = (Get-Command cl.exe -ErrorAction SilentlyContinue).Source
$vcvars = $null
if (-not $cl) {
    $vswhere = Join-Path ${env:ProgramFiles(x86)} "Microsoft Visual Studio\Installer\vswhere.exe"
    $install = if (Test-Path -LiteralPath $vswhere) {
        (& $vswhere -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 `
            -property installationPath) | Select-Object -First 1
    }
    if ($install) {
        $candidate = Join-Path $install "VC\Auxiliary\Build\vcvars64.bat"
        if (Test-Path -LiteralPath $candidate) { $vcvars = $candidate }
        $cl = Get-ChildItem (Join-Path $install "VC\Tools\MSVC") -Filter "cl.exe" -Recurse -ErrorAction SilentlyContinue |
            Where-Object { $_.FullName -match "Hostx64\\x64" } |
            Sort-Object FullName -Descending |
            Select-Object -First 1 -ExpandProperty FullName
    }
}
if (-not $cl) {
    throw "No C++ compiler was found. Open a developer command prompt, or pass -Cl <path to cl.exe>."
}

Write-Host "[compile_inspect] $cl"

if ($vcvars) {
    # The compiler needs the include and library paths its environment
    # defines, so the build runs inside the environment script rather than
    # beside it.
    # The build script goes to the temporary directory: it is a build
    # artifact, and the tree is not where it belongs.
    $bat = Join-Path ([System.IO.Path]::GetTempPath()) "compile_inspect_build.bat"
    @"
@echo off
call "$vcvars" >nul 2>&1
cd /d "$here"
cl /nologo /O2 /EHsc "$src" /Fe"$Out"
echo BUILD_EXITCODE=%ERRORLEVEL%
"@ | Out-File -FilePath $bat -Encoding ascii
    $buildOutput = & cmd /c $bat 2>&1 | Out-String
    Write-Host $buildOutput
    if ($buildOutput -notmatch "BUILD_EXITCODE=0") {
        throw "The inspector did not build. See the output above."
    }
} else {
    & $cl /nologo /O2 /EHsc $src /Fe$Out 2>&1
    if ($LASTEXITCODE -ne 0) {
        throw "The inspector did not build (exit $LASTEXITCODE)."
    }
}
Write-Host "[compile_inspect] built $Out"
