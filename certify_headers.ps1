# ============================================================================
#  KartGib header certification
#
#  Compiles every public header on its own, as the first and only include,
#  under both /std:c++20 and /std:c++latest.
#
#  This is the property that makes a precompiled header optional: a header
#  that only compiles when something else was included first is not
#  self-contained, and no PCH configuration fixes that.
#
#  The environment is set up ONCE per language mode. Setting it up per
#  header costs more than the compilations do.
#
#  Usage: pwsh -File certify_headers.ps1
# ============================================================================
param(
    [string]$ProjectRoot = $PSScriptRoot,
    [string]$VulkanInclude = "C:\VulkanSDK\1.4.357.0\Include"
)

$ErrorActionPreference = 'Stop'

$src     = Join-Path $ProjectRoot 'src'
$work    = Join-Path $ProjectRoot 'build\header_cert'
$vcvars  = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat"

if (-not (Test-Path $vcvars)) { throw "vcvars64.bat not found at $vcvars" }
if (Test-Path $work) { Remove-Item -Recurse -Force $work }
New-Item -ItemType Directory -Path $work | Out-Null

# Every public header under src/, discovered rather than listed. A header
# that is not certified is a header that might not be self-contained, and a
# list that has to be maintained by hand is a list that will drift.
$headers = Get-ChildItem -Path $src -Recurse -Include *.h, *.hpp |
    Where-Object { $_.FullName -notmatch '\\(build|extern)\\' } |
    ForEach-Object { $_.FullName.Substring($src.Length + 1) } |
    Sort-Object

# The two language modes we certify against.
#
# NOTE: MSVC 19.44 (VS 2022 17.14) does NOT support /std:c++23 -- it silently
# degrades to a pre-C++17 mode, which makes every header appear to fail on
# missing std::clamp and inline variables. /std:c++latest is the toolset's
# forward-looking mode and is used here in its place.
$stds = @('c++20', 'c++latest')

$passed = 0
$failed = 0
$failures = @()

foreach ($std in $stds) {
    # Build one batch script: set up the environment once, then compile every
    # header. Each header writes a sentinel on success so the results can be
    # attributed afterwards.
    $batch = Join-Path $work "cert_$std.cmd"
    $resultFile = Join-Path $work "cert_$std.result"
    if (Test-Path $resultFile) { Remove-Item -Force $resultFile }

    $lines = @(
        '@echo off',
        "call `"$vcvars`" >nul 2>&1",
        "if errorlevel 1 exit /b 99"
    )

    $index = 0
    foreach ($h in $headers) {
        $tuName = "$index`_" + [System.IO.Path]::GetFileNameWithoutExtension($h) + ".cpp"
        $tuPath = Join-Path $work $tuName
        $rel    = $h -replace '\\', '/'

        Set-Content -Path $tuPath -Value "#include `"$rel`"`nint main() { return 0; }" -NoNewline

        $obj = Join-Path $work "$index.obj"
        $lines += "cl /nologo /std:$std /EHsc /W3 /I`"$src`" /I`"$VulkanInclude`" /c `"$tuPath`" /Fo`"$obj`" > `"$tuPath.log`" 2>&1"
        # The redirect target must be fully quoted. `echo PASS>> "x".result`
        # redirects echo's own stdout and then treats ".result" as an argument.
        $lines += "if errorlevel 1 (echo FAIL>>`"$resultFile`") else (echo PASS>>`"$resultFile`")"
        $index++
    }
    $lines += "exit /b 0"

    Set-Content -Path $batch -Value ($lines -join "`r`n") -NoNewline

    cmd /c $batch | Out-Null

    $results = @()
    if (Test-Path $resultFile) { $results = Get-Content $resultFile }

    for ($i = 0; $i -lt $headers.Count; $i++) {
        $state = if ($i -lt $results.Count) { $results[$i] } else { 'FAIL' }
        if ($state -eq 'PASS') {
            Write-Host ("  PASS  {0,-42} [/std:{1}]" -f $headers[$i], $std) -ForegroundColor Green
            $passed++
        } else {
            Write-Host ("  FAIL  {0,-42} [/std:{1}]" -f $headers[$i], $std) -ForegroundColor Red
            $tuName = "$i`_" + [System.IO.Path]::GetFileNameWithoutExtension($headers[$i]) + ".cpp"
            $log = Join-Path $work "$tuName.log"
            if (Test-Path $log) {
                Get-Content $log | Select-String -Pattern 'error' | Select-Object -First 3 |
                    ForEach-Object { Write-Host "          $_" -ForegroundColor DarkYellow }
            }
            $failed++
            $failures += "$headers[$i] [$std]"
        }
    }
}

Write-Host ''
Write-Host '=========================================='
Write-Host (" Header certification: {0} passed, {1} failed" -f $passed, $failed) -ForegroundColor Cyan
Write-Host '=========================================='

if ($failed -gt 0) {
    Write-Host ''
    Write-Host 'Failures:' -ForegroundColor Red
    $failures | ForEach-Object { Write-Host "  $_" }
    exit 1
}
exit 0
