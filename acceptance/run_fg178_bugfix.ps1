# Runs the FG178 bounded-repair tests several times and writes a receipt.
# A missing model is a failure here, never a skip.
param(
    [string]$OutDir,
    [int]$Runs = 3
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$build = Join-Path $root 'build'
if (-not $OutDir) { $OutDir = Join-Path $build 'fg178_evidence' }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$sources = 'src/agentic/AgentOrchestrator.cpp', 'src/agentic/AgentOrchestrator.h',
    'tests/agentic/test_agentic_bugfix.cpp', 'CMakeLists.txt', 'acceptance/run_fg178_bugfix.ps1'
function Sha([string]$p) { (Get-FileHash $p -Algorithm SHA256).Hash }

cmake --build $build --config Release --target test_agentic_bugfix -- /m:8 /v:m *> (Join-Path $OutDir 'build.log')
if ($LASTEXITCODE) { throw "build failed; see $OutDir\build.log" }
$exe = (Get-ChildItem "$build\bin-*\Release\test_agentic_bugfix.exe" | Select-Object -First 1).FullName

$commit = (git -C $root rev-parse HEAD).Trim()
$dirty = @(git -C $root status --porcelain --untracked-files=all -- $sources)
$lines = @(
    '[FG178_BUGFIX]'
    "GENERATED_UTC=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    "SOURCE_ROOT=$root"
    "SOURCE_COMMIT=$commit"
    "UNCOMMITTED_FG178_CHANGES=$($dirty.Count)"
    "EXECUTABLE_SHA256=$(Sha $exe)"
)
foreach ($s in $sources) { $lines += "SOURCE_SHA256[$s]=$(Sha (Join-Path $root $s))" }

$env:RAWRXD_REQUIRE_FG178 = '1'
$passed = 0
$stable = $null
$consistent = $true
for ($i = 1; $i -le $Runs; $i++) {
    $xml = Join-Path $OutDir "fg178_run$i.xml"
    $log = Join-Path $OutDir "fg178_run$i.log"
    Remove-Item $xml -ErrorAction SilentlyContinue
    ctest --test-dir $build -C Release -R '^agentic_bugfix_(controller|live)$' -V --test-output-size-passed 0 --test-output-size-failed 0 --output-junit $xml *> $log
    $code = $LASTEXITCODE
    $cases = @(([xml](Get-Content $xml -Raw)).SelectNodes('//testcase'))
    $ok = $code -eq 0 -and $cases.Count -eq 2 -and -not ($cases | Where-Object { $_.status -ne 'run' -or $_.SelectSingleNode('failure|skipped|error') })
    $found = @()
    $keys = @()
    foreach ($c in $cases) {
        $tag = $c.name.Replace('agentic_bugfix_', '').ToUpper()
        foreach ($l in ($c.'system-out' -split "`r?`n")) {
            if ($l -match '^FG178_([A-Z_0-9]+)=(.*)$') {
                $found += "RUN${i}_${tag}_$($Matches[1])=$($Matches[2].Trim())"
                if ($Matches[1] -match 'OUTCOME|CHECKS|FAILURES|ROLLBACK_SOURCE') { $keys += "$tag $l" }
            }
        }
    }
    # Two check counts, two failure counts, three outcomes and the restored hash.
    if ($keys.Count -ne 8) { $ok = $false }
    if ($ok) { $passed++ }
    $lines += "RUN${i}=$(if ($ok) { 'PASS' } else { "FAIL(exit=$code)" })"
    $lines += "RUN${i}_JUNIT_SHA256=$(Sha $xml)"
    $lines += "RUN${i}_LOG_SHA256=$(Sha $log)"
    $lines += $found
    $sig = $keys -join ';'
    if ($null -eq $stable) { $stable = $sig } elseif ($sig -ne $stable) { $consistent = $false }
}

$model = (Select-String -Path (Join-Path $build 'CMakeCache.txt') -Pattern '^RAWRXD_FG178_MODEL:STRING=(.*)$').Matches[0].Groups[1].Value
$endpoint = (Select-String -Path (Join-Path $build 'CMakeCache.txt') -Pattern '^RAWRXD_FG178_ENDPOINT:STRING=(.*)$').Matches[0].Groups[1].Value
$digest = try { ((Invoke-RestMethod "$endpoint/api/tags" -TimeoutSec 30).models | Where-Object name -eq $model).digest } catch { 'unavailable' }
$all = $Runs -ge 2 -and $passed -eq $Runs -and $consistent
$lines += "MODEL=$model", "MODEL_DIGEST=$digest", "RUNS_PASSED=$passed/$Runs",
    "OUTCOMES_CONSISTENT=$([int]$consistent)", "FG178_ACCEPTANCE=$(if ($all) { 'PASS' } else { 'FAIL' })",
    'PROMOTE=0', 'CERTIFIED=0', 'RELEASE=HELD'
$lines | Set-Content (Join-Path $OutDir 'fg178_bugfix_receipt.ini') -Encoding ascii
$lines | Where-Object { $_ -match '^(RUNS_PASSED|OUTCOMES_CONSISTENT|FG178_ACCEPTANCE)=' }
if (-not $all) { exit 1 }
