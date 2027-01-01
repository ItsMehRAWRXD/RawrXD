#requires -Version 5.1
# Test historical launcher compatibility without starting a production IDE.
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd_launch_' + [guid]::NewGuid().ToString('N'))
$upstream = Join-Path $PSScriptRoot '..'
$fail = 0
New-Item -ItemType Directory -Path $root -Force | Out-Null
try {
    Copy-Item -LiteralPath (Join-Path $upstream 'STARTUP.ps1') -Destination $root
    Copy-Item -LiteralPath (Join-Path $upstream 'Launch_RawrXD_IDE.bat') -Destination $root
    Copy-Item -LiteralPath (Join-Path $upstream 'Launch-RawrXD-Canonical.cmd') -Destination $root
    Copy-Item -LiteralPath (Join-Path $upstream 'Launch-RawrXD.ps1') -Destination $root
    Copy-Item -LiteralPath (Join-Path $upstream 'Launch-RawrXD-Validated.ps1') -Destination $root
    # Deliberately no build_native: the restored default must discover an
    # existing build_ide installation instead of dying on its first search root.
    $ideDir = Join-Path $root 'build_ide/bin/Release'
    $cliDir = Join-Path $root 'build/bin/Release'
    New-Item -ItemType Directory -Path $ideDir,$cliDir -Force | Out-Null
    $ide = Join-Path $ideDir 'RawrXD-Win32IDE-Native.exe'
    $cli = Join-Path $cliDir 'rawr.exe'
    Set-Content -LiteralPath $ide -Value 'resolve-only executable placeholder'
    Set-Content -LiteralPath $cli -Value 'resolve-only executable placeholder'
    $startup = Join-Path $root 'STARTUP.ps1'

    function Assert-Resolution($label, [string[]]$ArgList, $expected) {
        $result = & powershell.exe -NoProfile -NonInteractive -File $startup @ArgList 2>&1
        $valid = if ($null -eq $expected) {
            $LASTEXITCODE -ne 0
        } else {
            $LASTEXITCODE -eq 0 -and @($result).Count -eq 1 -and
            [string](@($result)[0]) -eq $expected
        }
        if (-not $valid) {
            Write-Host "FAIL $label ($LASTEXITCODE): $result"
            $script:fail++
        } else { Write-Host "PASS $label" }
    }
    Assert-Resolution 'default IDE fallback without build_native' @('-ResolveOnly') $ide
    Assert-Resolution 'CLI selection is separate from GUI' @('-Mode','cli','-ResolveOnly') $cli
    Assert-Resolution 'explicit build tree does not leak into other roots' @(
        '-Mode','cli','-BuildDir',(Join-Path $root 'build_ide'),'-ResolveOnly'
    ) $null

    $batch = Join-Path $root 'Launch_RawrXD_IDE.bat'
    $batchOutput = & cmd.exe /d /c "`"$batch`" -ResolveOnly"
    if ($LASTEXITCODE -ne 0 -or
        @($batchOutput).Count -ne 1 -or
        [string](@($batchOutput)[0]) -ne $ide) {
        Write-Host "FAIL original batch GUI entrypoint: $batchOutput"
        $fail++
    } else { Write-Host 'PASS original batch GUI entrypoint' }

    $canonical = Join-Path $root 'Launch-RawrXD-Canonical.cmd'
    $canonicalOut = & cmd.exe /d /c "`"$canonical`" -ResolveOnly"
    if ($LASTEXITCODE -ne 0 -or @($canonicalOut).Count -ne 1 -or
        [string](@($canonicalOut)[0]) -ne $ide) {
        Write-Host "FAIL canonical CMD GUI entrypoint: $canonicalOut"
        $fail++
    } else { Write-Host 'PASS canonical CMD GUI entrypoint' }

    # Build-root selection and watchdog probe must not be swallowed by
    # the validated wrapper, and ResolveOnly must never spawn the watchdog.
    $validated = Join-Path $root 'Launch-RawrXD-Validated.ps1'
    $explicit = & powershell.exe -NoProfile -NonInteractive -File $validated `
        -BuildDir (Join-Path $root 'build_ide') -Configuration Release -ResolveOnly 2>&1
    if ($LASTEXITCODE -ne 0 -or @($explicit).Count -ne 1 -or
        [string](@($explicit)[0]) -ne $ide) {
        $fail++; Write-Host "FAIL validated explicit Release root: $explicit"
    } else { Write-Host 'PASS validated explicit Release root' }
    $probe = & powershell.exe -NoProfile -NonInteractive -File $validated `
        -ResolveOnly -EnableWatchdog 2>&1
    if ($LASTEXITCODE -ne 0 -or @($probe).Count -ne 1 -or
        [string](@($probe)[0]) -ne $ide) {
        $fail++; Write-Host "FAIL validated resolve-only watchdog no-op: $probe"
    } else { Write-Host 'PASS validated resolve-only watchdog no-op' }
    $badConfig = & powershell.exe -NoProfile -NonInteractive -File $validated `
        -BuildDir (Join-Path $root 'build_ide') -Configuration Debug -ResolveOnly 2>&1
    if ($LASTEXITCODE -eq 0) {
        $fail++; Write-Host "FAIL validated Debug configuration cannot select Release: $badConfig"
    } else { Write-Host 'PASS validated configuration does not select stale Release' }
    $missingWatchdog = & powershell.exe -NoProfile -NonInteractive -File $validated `
        -EnableWatchdog 2>&1
    if ($LASTEXITCODE -ne 2) {
        $fail++; Write-Host "FAIL missing local watchdog not rejected: $missingWatchdog"
    } else { Write-Host 'PASS requested missing watchdog rejected before launch' }
    foreach ($wrapperName in @('Launch-RawrXD.ps1','Launch-RawrXD-Validated.ps1')) {
        $wrapper = Join-Path $root $wrapperName
        $found = & powershell.exe -NoProfile -NonInteractive -File $wrapper -ResolveOnly 2>&1
        if ($LASTEXITCODE -ne 0 -or @($found).Count -ne 1 -or
            [string](@($found)[0]) -ne $ide) {
            Write-Host "FAIL $wrapperName default restored GUI resolution: $found"
            $fail++
        } else { Write-Host "PASS $wrapperName default restored GUI resolution" }
    }

    $missing = & powershell.exe -NoProfile -NonInteractive -File $startup `
        -BuildDir (Join-Path $root 'absent-tree') -ResolveOnly 2>&1
    if ($LASTEXITCODE -eq 0) { $fail++; Write-Host "FAIL explicit missing build tree" }
    else { Write-Host 'PASS explicit missing build tree fails closed' }
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
if ($fail -ne 0) { exit 1 }
Write-Host 'ORIGINAL_LAUNCHER_COMPAT=PASS'
exit 0
