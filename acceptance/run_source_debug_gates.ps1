# Runs the FG094-FG100 source-level debugger tests several times and writes a
# receipt. Each gate needs both its backend test and its checks in the IDE test.
# The diagnostics of every IDE run, passed or failed, are copied beside the
# receipt and hashed. Evidence already in OutDir is moved aside, never replaced.
param(
    [string]$OutDir,
    [int]$Runs = 2
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$build = Join-Path $root 'build'
if (-not $OutDir) { $OutDir = Join-Path $build 'source_debug_evidence' }
New-Item -ItemType Directory -Force $OutDir | Out-Null
$OutDir = (Resolve-Path $OutDir).Path
$previous = @(Get-ChildItem -LiteralPath $OutDir | Where-Object { $_.Name -like 'source_debug_*' -or $_.Name -eq 'build.log' })
if ($previous) {
    $aside = Join-Path $OutDir "previous_$((Get-Date).ToString('yyyyMMdd-HHmmss-fff'))"
    New-Item -ItemType Directory $aside | Out-Null
    $previous | Move-Item -Destination $aside
}

$sources = 'src/win32app/Win32NativeDebugBackend.cpp', 'src/win32app/Win32NativeDebugBackend.h',
    'src/win32app/Win32IDE_SourceDebug.cpp', 'src/win32app/Win32IDE_SourceDebugCommands.h',
    'src/win32app/Win32IDE_lifecycle.cpp', 'src/win32app/Win32IDE_Commands.cpp',
    'tests/debugger/source_debuggee.cpp', 'tests/debugger/source_debug_test.cpp', 'tests/ide_source_debug.ps1', 'tests/ide_diag.ps1',
    'tests/ide_repair.ps1', 'acceptance/run_ide_repeat.ps1',
    'CMakeLists.txt', 'acceptance/run_source_debug_gates.ps1'
$gates = [ordered]@{
    FG094 = 'breakpoints'; FG095 = 'memory'; FG096 = 'stepping'; FG097 = 'stack'
    FG098 = 'watches'; FG099 = 'exceptions'; FG100 = 'terminate'
}
function Sha([string]$p) { (Get-FileHash $p -Algorithm SHA256).Hash }
function Save([string]$p, $text) { [IO.File]::WriteAllLines($p, [string[]]$text) }
$runsDir = Join-Path $build 'ide_tests\runs'
function RunDirs { @(Get-ChildItem -LiteralPath $runsDir -Directory -ErrorAction SilentlyContinue | Where-Object Name -like '*_source_debug_*' | ForEach-Object FullName) }
# Copies one run's diagnostics, leaving out the program copies that input.json hashes.
function Save-Diag([string]$from, [string]$name, [string]$tag) {
    $to = Join-Path $OutDir $name
    $out = @("${tag}_DIAG_SOURCE=$from", "${tag}_DIAG_DIR=$name")
    foreach ($f in Get-ChildItem -LiteralPath $from -Recurse -File -Force | Sort-Object FullName) {
        $rel = $f.FullName.Substring($from.Length + 1)
        if ($rel -like 'bin\*') { continue }
        $dst = Join-Path $to $rel
        New-Item -ItemType Directory -Force (Split-Path $dst) | Out-Null
        Copy-Item -LiteralPath $f.FullName -Destination $dst
        $out += "${tag}_DIAG_SHA256[$($rel -replace '\\', '/')]=$(Sha $dst)"
    }
    $out
}

cmd /c "cmake --build `"$build`" --config Release --target source_debug_test RawrXD-Win32IDE-Native -- /m:8 /v:m > `"$OutDir\build.log`" 2>&1"
if ($LASTEXITCODE) { throw "build failed; see $OutDir\build.log" }

$commit = (git -C $root rev-parse HEAD).Trim()
$dirty = @(git -C $root status --porcelain --untracked-files=all -- $sources)
$lines = @(
    '[SOURCE_DEBUG_GATES]'
    "GENERATED_UTC=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    "SOURCE_ROOT=$root"
    "BASE_COMMIT=$commit"
    "UNCOMMITTED_CHANGES=$($dirty.Count)"
)
foreach ($e in 'Release\source_debug_test.exe', 'Release\source_debuggee.exe', 'Release\source_debuggee.pdb', 'bin\Release\RawrXD-Win32IDE-Native.exe') {
    $lines += "BINARY_SHA256[$(Split-Path $e -Leaf)]=$(Sha (Join-Path $build $e))"
}
foreach ($s in $sources) { $lines += "SOURCE_SHA256[$s]=$(Sha (Join-Path $root $s))" }

$passed = 0
$gateRuns = @{}
foreach ($g in $gates.Keys) { $gateRuns[$g] = 0 }
for ($i = 1; $i -le $Runs; $i++) {
    $xml = Join-Path $OutDir "source_debug_run$i.xml"
    $log = Join-Path $OutDir "source_debug_run$i.log"
    $before = RunDirs
    cmd /c "ctest --test-dir `"$build`" -C Release -L source_debug -V --test-output-size-passed 0 --test-output-size-failed 0 --output-junit `"$xml`" > `"$log`" 2>&1"
    $code = $LASTEXITCODE
    $cases = @{}
    foreach ($c in ([xml](Get-Content $xml -Raw)).SelectNodes('//testcase')) { $cases[$c.name] = $c }
    $good = { param($n) $c = $cases[$n]; $c -and $c.status -eq 'run' -and -not $c.SelectSingleNode('failure|skipped|error') }
    $ideOk = & $good 'ide_source_debug'
    $ide = if ($cases['ide_source_debug']) { $cases['ide_source_debug'].'system-out' -split "`r?`n" } else { @() }
    $ok = $code -eq 0 -and $cases.Count -eq 8 -and $ideOk
    $diag = @()
    $fresh = @(RunDirs | Where-Object { $_ -notin $before -and $_ -notlike '*_legacy' })
    if ($fresh.Count -ne 1) {
        $ok = $false
        $diag += "RUN${i}_DIAG=MISSING(found=$($fresh.Count))"
    }
    $n = 0
    foreach ($d in $fresh) {
        $n++
        $name = "source_debug_run${i}_diag$(if ($n -gt 1) { "_$n" })"
        $diag += Save-Diag $d $name "RUN$i"
        $kept = Join-Path $OutDir $name
        $absent = @('input.json', 'trace.log', 'ide.out', 'ide.err', 'exit_status.txt', 'run_status.txt', 'result.txt', 'logs' |
            Where-Object { -not (Test-Path -LiteralPath (Join-Path $kept $_)) })
        $status = "$(Get-Content -LiteralPath (Join-Path $kept 'run_status.txt') -TotalCount 1 -ErrorAction SilentlyContinue)"
        $diag += "RUN${i}_DIAG_STATUS=$($status -replace '^RESULT=', '')"
        if ($absent) { $diag += "RUN${i}_DIAG_ABSENT=$($absent -join ',')" }
        if ($absent -or $status -ne 'RESULT=PASS') { $ok = $false }
    }
    foreach ($g in $gates.Keys) {
        $checks = @($ide | Where-Object { $_ -match "^${g}_\w+=" })
        $bad = @($checks | Where-Object { $_ -notmatch "^${g}_\w+=PASS" })
        $gateOk = (& $good "source_debug_$($gates[$g])") -and $ideOk -and $checks.Count -gt 0 -and $bad.Count -eq 0
        if ($gateOk) { $gateRuns[$g]++ } else { $ok = $false }
        $lines += "RUN${i}_${g}=$(if ($gateOk) { 'PASS' } else { 'FAIL' }) ide_checks=$($checks.Count)"
    }
    if ($ok) { $passed++ }
    $lines += "RUN${i}=$(if ($ok) { 'PASS' } else { "FAIL(exit=$code)" })"
    $lines += "RUN${i}_JUNIT_SHA256=$(Sha $xml)"
    $lines += "RUN${i}_LOG_SHA256=$(Sha $log)"
    $lines += $diag
}
$all = $Runs -ge 2 -and $passed -eq $Runs
foreach ($g in $gates.Keys) { $lines += "${g}_RUNS_PASSED=$($gateRuns[$g])/$Runs" }
$lines += "RUNS_PASSED=$passed/$Runs", "SOURCE_DEBUG_ACCEPTANCE=$(if ($all) { 'PASS' } else { 'FAIL' })",
    'PROMOTE=0', 'CERTIFIED=0', 'RELEASE=HELD'
Save (Join-Path $OutDir 'source_debug_receipt.ini') $lines
$lines | Where-Object { $_ -match '^(RUNS_PASSED|SOURCE_DEBUG_ACCEPTANCE)=' }
if (-not $all) { exit 1 }
