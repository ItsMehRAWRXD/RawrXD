# Runs the FG111 planning and FG116 repair-loop tests several times, keeps the
# plan JSON and attempt logs, and writes a receipt.
# A missing model is a failure here, never a skip.
param(
    [string]$OutDir,
    [int]$Runs = 3
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$build = Join-Path $root 'build'
if (-not $OutDir) { $OutDir = Join-Path $build 'agent_gates_evidence' }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path

$sources = 'src/agentic/TaskPlanner.cpp', 'src/agentic/TaskPlanner.h',
    'src/agentic/AgentOrchestrator.cpp', 'src/agentic/AgentOrchestrator.h',
    'tests/agentic/test_agent_planner.cpp', 'tests/agentic/test_agent_repair_loop.cpp',
    'cmake/fg111_planner.cmake', 'cmake/fg116_repair_loop.cmake', 'CMakeLists.txt',
    'acceptance/run_agent_gates.ps1'
function Sha([string]$p) { (Get-FileHash $p -Algorithm SHA256).Hash }

cmake --build $build --config Release --target test_agent_planner test_agent_repair_loop -- /m:8 /v:m *> (Join-Path $OutDir 'build.log')
if ($LASTEXITCODE) { throw "build failed; see $OutDir\build.log" }

$commit = (git -C $root rev-parse HEAD).Trim()
$dirty = @(git -C $root status --porcelain --untracked-files=all -- $sources)
$lines = @(
    '[AGENT_GATES]'
    "GENERATED_UTC=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    "SOURCE_ROOT=$root"
    "SOURCE_COMMIT=$commit"
    "UNCOMMITTED_CHANGES=$($dirty.Count)"
)
foreach ($t in 'test_agent_planner', 'test_agent_repair_loop') {
    $exe = (Get-ChildItem "$build\bin-*\Release\$t.exe" | Select-Object -First 1).FullName
    $lines += "EXECUTABLE_SHA256[$t]=$(Sha $exe)"
}
foreach ($s in $sources) { $lines += "SOURCE_SHA256[$s]=$(Sha (Join-Path $root $s))" }

# Evidence file in the build tree -> name kept for each run.
$evidence = [ordered]@{
    'fg111\live_fix_bug.json'          = 'fg111_live_fix_bug'
    'fg111\live_ambiguous.json'        = 'fg111_live_ambiguous'
    'fg116\live\fixable.json'          = 'fg116_live_fixable'
    'fg116\live\unfixable.json'        = 'fg116_live_unfixable'
    'fg116\controller\unfixable.json'  = 'fg116_controller_unfixable'
}
# Values every run must report. Attempt counts for the fixable case may vary.
$required = [ordered]@{
    'LIVE_FG111_FIX_STATUS'         = '^planned$'
    'LIVE_FG111_AMBIGUOUS_STATUS'   = '^(planned|needs_clarification)$'
    'LIVE_FG116_FIXABLE_OUTCOME'    = '^repaired$'
    'LIVE_FG116_FIXABLE_ATTEMPTS'   = '^[1-3]$'
    'LIVE_FG116_UNFIXABLE_OUTCOME'  = '^rolled_back$'
    'LIVE_FG116_UNFIXABLE_ATTEMPTS' = '^3$'
    'CONTROLLER_FG111_FAILURES'     = '^0$'
    'LIVE_FG111_FAILURES'           = '^0$'
    'CONTROLLER_FG116_FAILURES'     = '^0$'
    'LIVE_FG116_FAILURES'           = '^0$'
}

$passed = 0
for ($i = 1; $i -le $Runs; $i++) {
    $xml = Join-Path $OutDir "agent_gates_run$i.xml"
    $log = Join-Path $OutDir "agent_gates_run$i.log"
    Remove-Item $xml -ErrorAction SilentlyContinue
    foreach ($e in $evidence.Keys) { Remove-Item (Join-Path $build $e) -ErrorAction SilentlyContinue }
    ctest --test-dir $build -C Release -R '^agent_(planner|repair_loop)_(controller|live)$' -V --test-output-size-passed 0 --test-output-size-failed 0 --output-junit $xml *> $log
    $code = $LASTEXITCODE
    $cases = @(([xml](Get-Content $xml -Raw)).SelectNodes('//testcase'))
    $ok = $code -eq 0 -and $cases.Count -eq 4 -and -not ($cases | Where-Object { $_.status -ne 'run' -or $_.SelectSingleNode('failure|skipped|error') })
    $found = [ordered]@{}
    foreach ($c in $cases) {
        $tag = ($c.name -split '_')[-1].ToUpper()
        foreach ($l in ($c.'system-out' -split "`r?`n")) {
            if ($l -match '^(FG11[16]_[A-Z_0-9]+)=(.*)$') { $found["${tag}_$($Matches[1])"] = $Matches[2].Trim() }
        }
    }
    foreach ($k in $required.Keys) {
        if ("$($found[$k])" -notmatch $required[$k]) { $ok = $false; Write-Host "run ${i}: unexpected $k=$($found[$k])" }
    }
    $kept = @()
    foreach ($e in $evidence.Keys) {
        $from = Join-Path $build $e
        if (-not (Test-Path $from)) { $ok = $false; Write-Host "run ${i}: missing $e"; continue }
        $name = "run${i}_$($evidence[$e]).json"
        Copy-Item $from (Join-Path $OutDir $name) -Force
        $kept += "RUN${i}_EVIDENCE_SHA256[$name]=$(Sha (Join-Path $OutDir $name))"
    }
    if ($ok) { $passed++ }
    $lines += "RUN${i}=$(if ($ok) { 'PASS' } else { "FAIL(exit=$code)" })"
    $lines += "RUN${i}_JUNIT_SHA256=$(Sha $xml)"
    $lines += "RUN${i}_LOG_SHA256=$(Sha $log)"
    foreach ($k in $found.Keys) { $lines += "RUN${i}_$k=$($found[$k])" }
    $lines += $kept
}

$model = (Select-String -Path (Join-Path $build 'CMakeCache.txt') -Pattern '^RAWRXD_FG178_MODEL:STRING=(.*)$').Matches[0].Groups[1].Value
$endpoint = (Select-String -Path (Join-Path $build 'CMakeCache.txt') -Pattern '^RAWRXD_FG178_ENDPOINT:STRING=(.*)$').Matches[0].Groups[1].Value
$digest = try { ((Invoke-RestMethod "$endpoint/api/tags" -TimeoutSec 30).models | Where-Object name -eq $model).digest } catch { 'unavailable' }
$all = $Runs -ge 2 -and $passed -eq $Runs
$lines += "MODEL=$model", "MODEL_DIGEST=$digest", "RUNS_PASSED=$passed/$Runs",
    "AGENT_GATES_ACCEPTANCE=$(if ($all) { 'PASS' } else { 'FAIL' })",
    'PROMOTE=0', 'CERTIFIED=0', 'RELEASE=HELD'
$lines | Set-Content (Join-Path $OutDir 'agent_gates_receipt.ini') -Encoding ascii
$lines | Where-Object { $_ -match '^(RUNS_PASSED|AGENT_GATES_ACCEPTANCE)=' }
if (-not $all) { exit 1 }
