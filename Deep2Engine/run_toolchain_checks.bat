@echo off
echo === VSWHERE ===
if exist "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe" (
    "C:\Program Files (x86)\Microsoft Visual Studio\Installer\vswhere.exe" -latest -products * -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
) else (
    echo vswhere.exe NOT FOUND
)
echo === CMAKE ===
cmake --version
echo === NINJA ===
ninja --version
echo === GIT ===
git --version
echo === DONE ===
