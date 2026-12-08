# Windows-only end-to-end native launcher wrapper acceptance, using cmd.exe as fixture.
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$tmp = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-launch-compat-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $tmp -Force | Out-Null
try {
    foreach ($entry in @('STARTUP.ps1','Launch-RawrXD.ps1','STARTUP.bat','Launch-RawrXD-Canonical.cmd')) {
        Copy-Item -LiteralPath (Join-Path $root $entry) -Destination (Join-Path $tmp $entry)
    }
    $wrapper = Join-Path $tmp 'Launch-RawrXD.ps1'
    $binary = Join-Path $tmp 'build_native/bin/Release/RawrXD-Win32IDE-Native.exe'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $binary) | Out-Null
    $cmd = Join-Path $env:SystemRoot 'System32/cmd.exe'
    if (-not (Test-Path -LiteralPath $cmd -PathType Leaf)) { throw 'Windows cmd.exe fixture missing' }
    Copy-Item -LiteralPath $cmd -Destination $binary
    $selected = & $wrapper -ResolveOnly
    if ($LASTEXITCODE -ne 0 -or [IO.Path]::GetFullPath(($selected -join '').Trim()) -ne [IO.Path]::GetFullPath($binary)) {
        throw 'compatibility wrapper did not resolve the native IDE'
    }
    & $wrapper -BuildDir (Join-Path $tmp 'build_native') -Passthrough @('/c','exit','17')
    if ($LASTEXITCODE -ne 17) { throw "PowerShell wrapper did not propagate exit 17: $LASTEXITCODE" }
    $canonical = Join-Path $tmp 'Launch-RawrXD-Canonical.cmd'
    & $canonical /c exit 19
    if ($LASTEXITCODE -ne 19) { throw "canonical CMD did not propagate exit 19: $LASTEXITCODE" }
    $batch = Join-Path $tmp 'STARTUP.bat'
    & $batch -Mode ide /c exit 23
    if ($LASTEXITCODE -ne 23) { throw "STARTUP.bat did not propagate exit 23: $LASTEXITCODE" }
    Remove-Item -LiteralPath $binary
    $selected = & $wrapper -ResolveOnly
    if ($LASTEXITCODE -ne 2) { throw "wrapper did not fail on missing native IDE: $LASTEXITCODE" }

    # Kicker B08: 15 historical .bat alias delegation and precedence checks.
    $alias = Join-Path $tmp 'Launch_RawrXD_IDE.bat'
    Copy-Item -LiteralPath (Join-Path $root 'Launch_RawrXD_IDE.bat') -Destination $alias
    $aliasChecks = 0
    function Assert-Alias([bool]$condition,[string]$description) {
        if (-not $condition) { throw "Historical launcher alias: $description" }
        $script:aliasChecks++
    }
    Assert-Alias (Test-Path -LiteralPath $alias -PathType Leaf) 'batch alias exists'
    Assert-Alias (Test-Path -LiteralPath $canonical -PathType Leaf) 'canonical delegate exists'
    Assert-Alias (Test-Path -LiteralPath (Join-Path $tmp 'STARTUP.ps1') -PathType Leaf) 'startup exists'
    Copy-Item -LiteralPath $cmd -Destination $binary -Force
    $selected = & $alias -ResolveOnly
    Assert-Alias ($LASTEXITCODE -eq 0) 'native resolution return code'
    Assert-Alias (([IO.Path]::GetFullPath(($selected -join '').Trim())) -eq ([IO.Path]::GetFullPath($binary))) 'native resolution path'
    & $alias /c exit 31
    Assert-Alias ($LASTEXITCODE -eq 31) 'native process exit 31'
    & $alias /c exit 33
    Assert-Alias ($LASTEXITCODE -eq 33) 'native process exit 33'
    $legacy = Join-Path $tmp 'build/bin/Release/RawrXD-Win32IDE-Native.exe'
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $legacy) | Out-Null
    [IO.File]::WriteAllText($legacy,'resolution-only historical fixture')
    $selected = & $alias -ResolveOnly
    Assert-Alias ($LASTEXITCODE -eq 0) 'native priority return code'
    Assert-Alias (([IO.Path]::GetFullPath(($selected -join '').Trim())) -eq ([IO.Path]::GetFullPath($binary))) 'native before legacy'
    Remove-Item -LiteralPath $binary
    $selected = & $alias -ResolveOnly
    Assert-Alias ($LASTEXITCODE -eq 0) 'historical fallback return code'
    Assert-Alias (([IO.Path]::GetFullPath(($selected -join '').Trim())) -eq ([IO.Path]::GetFullPath($legacy))) 'historical fallback path'
    Remove-Item -LiteralPath $legacy
    $null = & $alias -ResolveOnly
    Assert-Alias ($LASTEXITCODE -eq 2) 'missing binary fails'
    Remove-Item -LiteralPath $canonical
    $null = & $alias -ResolveOnly
    Assert-Alias ($LASTEXITCODE -eq 2) 'missing canonical delegate fails'
    Copy-Item -LiteralPath (Join-Path $root 'Launch-RawrXD-Canonical.cmd') -Destination $canonical
    Copy-Item -LiteralPath $cmd -Destination $binary
    $selected = & $alias -ResolveOnly
    Assert-Alias ($LASTEXITCODE -eq 0) 'restored canonical delegation'
    Assert-Alias (([IO.Path]::GetFullPath(($selected -join '').Trim())) -eq ([IO.Path]::GetFullPath($binary))) 'restored native selection'
    if ($aliasChecks -ne 15) { throw "Alias regression count mismatch: $aliasChecks" }
    Write-Host "HISTORICAL_ALIAS_ASSERTIONS=$aliasChecks"
    Write-Host 'RAWRXD_COMPAT_LAUNCHERS=PASS'
    exit 0
} finally {
    Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue
}
