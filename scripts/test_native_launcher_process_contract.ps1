# Windows-only native process contract: execute a real PE image, not a path fixture.
# This isolates STARTUP.ps1's argument forwarding, working directory and exit code
# without requiring a built RawrXD model or GPU.
$ErrorActionPreference = 'Stop'
if ($env:OS -ne 'Windows_NT') { throw 'This regression requires Windows' }
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).ProviderPath
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd process-contract ' + [guid]::NewGuid().ToString('N'))
$binDir = Join-Path $root 'build_native/bin/Release'
$startup = Join-Path $root 'STARTUP.ps1'
try {
    New-Item -ItemType Directory -Force -Path $binDir | Out-Null
    Copy-Item -LiteralPath (Join-Path $repo 'STARTUP.ps1') -Destination $startup
    # cmd.exe is a real Windows PE process. Rename it only inside this temp fixture.
    Copy-Item -LiteralPath $env:ComSpec -Destination (Join-Path $binDir 'RawrXD-Win32IDE-Native.exe')
    $ps = Join-Path $PSHOME 'powershell.exe'
    if (-not (Test-Path -LiteralPath $ps -PathType Leaf)) { throw 'Windows PowerShell 5.1 not found' }
    # Run STARTUP in a child Windows PowerShell. Child stderr is captured as data:
    # under PS 5.1, 'Stop' + 2>&1 would turn any stderr line into a terminating
    # NativeCommandError before the exit code could be asserted.
    function Invoke-Startup([string[]]$StartupArgs) {
        $prev = $ErrorActionPreference
        $ErrorActionPreference = 'Continue'
        try {
            $out = @(& $ps -NoLogo -NoProfile -ExecutionPolicy Bypass -File $startup @StartupArgs 2>&1)
            $script:childExit = $LASTEXITCODE
        } finally {
            $ErrorActionPreference = $prev
        }
        return ,$out
    }

    # STARTUP must propagate the native child's nonzero status, not PowerShell's success.
    # Forwarded arguments follow the launcher's named parameters (remaining args).
    $output = Invoke-Startup @('-Mode', 'ide', '/d', '/c', 'exit 17')
    if ($script:childExit -ne 17) { throw "Child exit code was not propagated (actual=$script:childExit, expected=17): $($output -join ' | ')" }

    # A child must run from checkout root, regardless of caller's current directory.
    $output = Invoke-Startup @('-Mode', 'ide', '/d', '/c', 'cd')
    if ($script:childExit -ne 0) { throw "Child cwd command failed: $script:childExit : $($output -join ' | ')" }
    $actualCwd = ($output | Where-Object { $_ -is [string] -and $_ -notmatch '^RAWRXD_LAUNCH_' } | Select-Object -Last 1)
    if ([IO.Path]::GetFullPath([string]$actualCwd).TrimEnd('\\') -ine [IO.Path]::GetFullPath($root).TrimEnd('\\')) {
        throw "Child working directory mismatch: '$actualCwd' != '$root'"
    }

    # Explicit build selection must not silently execute a historical fallback.
    $emptyBuild = Join-Path $root 'empty_build'
    New-Item -ItemType Directory -Path $emptyBuild | Out-Null
    $output = Invoke-Startup @('-Mode', 'ide', '-BuildDir', $emptyBuild, '-ResolveOnly')
    if ($script:childExit -ne 2) { throw "Explicit empty build did not fail closed: $script:childExit : $($output -join ' | ')" }

    Write-Output 'NATIVE_LAUNCH_PROCESS_EXIT=PASS'
    Write-Output 'NATIVE_LAUNCH_PROCESS_CWD=PASS'
    Write-Output 'NATIVE_LAUNCH_EXPLICIT_BUILD_ISOLATION=PASS'
    exit 0  # do not leak an intentional nonzero child $LASTEXITCODE as the step result
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
