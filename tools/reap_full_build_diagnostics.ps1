param([string]$BuildDir = 'E:\reap_build_full_native', [string]$OutputDir = (Join-Path $env:TEMP 'rawr-reap-diagnostics'))
$ErrorActionPreference = 'Stop'
if (!(Test-Path (Join-Path $BuildDir 'CMakeCache.txt'))) { throw 'Configured build directory required' }
New-Item -ItemType Directory -Force -Path $OutputDir | Out-Null
$buildLog = Join-Path $OutputDir 'build.log'
$ErrorActionPreference = 'Continue'
& cmake --build $BuildDir --config Release --parallel 1 --verbose 2>&1 | Tee-Object -FilePath $buildLog
$buildExit = $LASTEXITCODE
if ($buildExit -ne 0) {
    Select-String -Path $buildLog -Pattern 'FAILED:|fatal error|error C[0-9]+|LNK[0-9]+|undefined reference|ninja: error' -Context 2,4 | Out-File (Join-Path $OutputDir 'errors.log')
    Write-Output "BUILD_FAILED=$buildExit; CTEST_SKIPPED=1; LOG=$buildLog"
    exit $buildExit
}
& ctest --test-dir $BuildDir -C Release --output-on-failure --parallel 4 --no-tests=error 2>&1 | Tee-Object -FilePath (Join-Path $OutputDir 'ctest.log')
$testExit = $LASTEXITCODE
Write-Output "BUILD_EXIT=$buildExit; CTEST_EXIT=$testExit"
exit $testExit
