#requires -Version 5.1
# Native NTFS junction regression; cmd.exe is a process fixture, not RawrXD GUI.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'NTFS junction test requires Windows' }
$repo = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-startup-junction-' + [Guid]::NewGuid().ToString('N'))
$startup = Join-Path $tmp 'STARTUP.ps1'
$build = Join-Path $tmp 'build_native'
$bin = Join-Path $build 'bin'
$linkDir = Join-Path $bin 'Release'
$outside = Join-Path $tmp 'outside'
$otherBuild = Join-Path $tmp 'other'
$buildLink = Join-Path $tmp 'linked_build'
$hostExe = Join-Path $PSHOME 'powershell.exe'
$nativeName = 'RawrXD-Win32IDE-Native.exe'
$checks = 0

function ExpectResolve([string]$label,[string]$chosenBuild,[int]$expected) {
    $output = @(& $hostExe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $startup -BuildDir $chosenBuild -Mode ide -ResolveOnly 2>&1)
    if ($LASTEXITCODE -ne $expected) {
        throw "$label: expected $expected, got $LASTEXITCODE ($($output -join ' '))"
    }
    $script:checks++
    Write-Host "PASS $label"
}
function DropJunction([string]$path) {
    if (-not (Test-Path -LiteralPath $path)) { return }
    & $env:ComSpec /d /c ('rmdir "' + $path + '"') | Out-Null
    if ($LASTEXITCODE -ne 0 -or (Test-Path -LiteralPath $path)) {
        throw "Failed to unlink junction safely: $path"
    }
}
try {
    New-Item -ItemType Directory -Path $bin,$outside,$otherBuild -Force | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo 'STARTUP.ps1') -Destination $startup
    Copy-Item -LiteralPath $env:ComSpec -Destination (Join-Path $outside $nativeName)
    $junction = New-Item -ItemType Junction -Path $linkDir -Target $outside -ErrorAction Stop
    if (($junction.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        throw 'NTFS parent junction fixture creation failed'
    }
    ExpectResolve 'reject linked Release parent' $build 3
    DropJunction $linkDir

    New-Item -ItemType Directory -Path $linkDir -Force | Out-Null
    Copy-Item -LiteralPath $env:ComSpec -Destination (Join-Path $linkDir $nativeName)
    ExpectResolve 'accept local Release regular path' $build 0
    # Real Windows native process exit code propagation remains supported.
    $null = & $startup -BuildDir $build -Mode ide -Arguments @('/d','/c','exit 17') 2>&1
    if ($LASTEXITCODE -ne 17) { throw "Native exit code lost: $LASTEXITCODE" }
    $checks++

    $otherBin = Join-Path $otherBuild 'bin/Release'
    New-Item -ItemType Directory -Path $otherBin -Force | Out-Null
    Copy-Item -LiteralPath $env:ComSpec -Destination (Join-Path $otherBin $nativeName)
    $junction = New-Item -ItemType Junction -Path $buildLink -Target $otherBuild -ErrorAction Stop
    if (($junction.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0) {
        throw 'NTFS build-root junction fixture creation failed'
    }
    ExpectResolve 'reject linked explicit build root' $buildLink 3
    DropJunction $buildLink
    ExpectResolve 'accept legitimate regular alternate build root' $otherBuild 0

    if ($checks -ne 5) { throw "Expected 5 controls, got $checks" }
    Write-Host "RAWRXD_NATIVE_STARTUP_JUNCTION=PASS CHECKS=$checks CERTIFIED=0"
} finally {
    # Never recursively delete through a remaining junction.
    foreach ($candidate in @($linkDir,$buildLink)) {
        if (Test-Path -LiteralPath $candidate) {
            $item = Get-Item -LiteralPath $candidate -Force
            if (($item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
                DropJunction $candidate
            }
        }
    }
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
