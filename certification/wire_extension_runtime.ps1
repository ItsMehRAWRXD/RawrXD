param([string]$Root = "F:\rawrxd")
# Wires the shared VS Code extension runtime into the RawrXD build.
#
# The runtime lives in extensions/rawrxd_extension_runtime and is added as
# a subdirectory, so the IDE and the command line compile exactly the same
# implementation of the registry, the installer, the VS Code API shim and
# the JavaScript host.

$ErrorActionPreference = 'Stop'
$path = Join-Path $Root "CMakeLists.txt"
$text = (Get-Content -LiteralPath $path -Raw) -replace "`r`n", "`n"
$lines = $text -split "`n"

if ($text -match 'rawrxd_extension_runtime') {
    Write-Host "the extension runtime is already wired"
    exit 0
}

$out = New-Object System.Collections.Generic.List[string]
$addedSources = 0
$addedRuntime = $false
$linkedRuntime = $false

for ($i = 0; $i -lt $lines.Count; $i++) {
    $out.Add($lines[$i])

    # 1. The UI implementation and the bridge adapter are needed by the
    #    targets that compile the IDE.
    if ($lines[$i] -match 'src/win32app/Win32IDE_VSCodeUI\.cpp\s*$') {
        $out.Add('                src/ui/tool_action_status.cpp')
        $out.Add('                src/win32app/Win32ExtensionHostBridge.cpp')
        $addedSources += 2
    }

    # 2. The runtime is added once, after the native IDE target is declared.
    if (-not $addedRuntime -and $lines[$i] -match 'add_executable\(RawrXD-Win32IDE-Native\b') {
        # Find the end of this call.
        for ($j = $i; $j -lt $lines.Count; $j++) {
            if ($lines[$j] -match '^\s*\)\s*$') { $callEnd = $j; break }
        }
        for ($k = $i + 1; $k -le $callEnd; $k++) { $out.Add($lines[$k]) }
        $out.Add('')
        $out.Add('    # The VS Code extension runtime is shared with the command line, so')
        $out.Add('    # the IDE and the CLI compile exactly the same implementation.')
        $out.Add('    if(EXISTS "${CMAKE_SOURCE_DIR}/extensions/rawrxd_extension_runtime/CMakeLists.txt")')
        $out.Add('        add_subdirectory(${CMAKE_SOURCE_DIR}/extensions/rawrxd_extension_runtime')
        $out.Add('                         ${CMAKE_BINARY_DIR}/rawrxd_extension_runtime)')
        $out.Add('    endif()')
        $addedRuntime = $true
        $i = $callEnd
        continue
    }

    # 3. Link the runtime into the native IDE.
    if (-not $linkedRuntime -and $lines[$i] -match 'target_link_libraries\(RawrXD-Win32IDE-Native PRIVATE\s*$') {
        $out.Add('            rawrxd_extension_runtime')
        $linkedRuntime = $true
    }
}

Set-Content -LiteralPath $path -Value (($out -join "`n") -replace "`n", "`r`n") -NoNewline
Write-Host "added $addedSources source entries, the runtime subdirectory: $addedRuntime, the link: $linkedRuntime"
