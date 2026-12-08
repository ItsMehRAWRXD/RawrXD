#requires -Version 5.1
# Negative control for scripts/thermal-ci.ps1 (P87).
#
# Thermal certification is an INTENTIONAL fail-closed gate: it must refuse to certify while
# tests/thermal is missing. This test passes only when that refusal works, and it checks the
# one real recovery path the script has: once tests/thermal with a CMakeLists.txt exists, the
# gate moves past the refusal into configure / build / ctest and is then decided by the real
# ctest result. It never touches the repository's own build-thermal-ci evidence and does not
# certify anything: the real "Sovereign Thermal CI" job stays red until real thermal tests land.
#
# The recovery legs use a throw-away fixture project inside a temp directory. Its two-line
# test only exercises the gate's control flow; it is NOT thermal evidence, and its script
# output is captured, never echoed, so it cannot be mistaken for a certification log.
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path -LiteralPath (Join-Path $PSScriptRoot '..')).ProviderPath
$gateSrc = Join-Path $repo 'scripts/thermal-ci.ps1'
$telemetrySrc = Join-Path $repo 'src/thermal/agent_clients/metrics.json'
$hostExe = (Get-Process -Id $PID).Path
$root = Join-Path ([IO.Path]::GetTempPath()) ('rawrxd-thermal-gate-' + [guid]::NewGuid().ToString('N'))
$count = 0

function Assert-True([bool]$Condition, [string]$Name) {
    if (-not $Condition) { throw "THERMAL_GATE_CONTROL FAIL: $Name" }
    $script:count++
}

# Run the gate copy inside the fixture exactly the way CI does (a child shell, -File).
function Invoke-Gate([string]$FixtureRoot) {
    $gate = Join-Path $FixtureRoot 'scripts/thermal-ci.ps1'
    $out = @(& $hostExe -NoLogo -NoProfile -File $gate 2>&1 | ForEach-Object { "$_" })
    $exit = $LASTEXITCODE
    $global:LASTEXITCODE = 0   # the child's exit is captured in $exit; do not leak it as ours
    return [pscustomobject]@{ Exit = $exit; Text = ($out -join "`n") }
}

try {
    Assert-True (Test-Path -LiteralPath $gateSrc -PathType Leaf) 'scripts/thermal-ci.ps1 exists'
    Assert-True (Test-Path -LiteralPath $telemetrySrc -PathType Leaf) 'real telemetry source exists'
    Assert-True ($null -ne (Get-Command cmake -ErrorAction SilentlyContinue)) 'cmake available'

    # Protection is still armed in the real script: the refusal text is present.
    $gateText = [IO.File]::ReadAllText($gateSrc)
    Assert-True ($gateText -match 'THERMAL_NOT_CERTIFIED: tests/thermal is missing') 'gate source still contains the missing-tests refusal'
    Assert-True ($gateText -match 'THERMAL_NOT_CERTIFIED: tests/thermal/CMakeLists.txt is missing') 'gate source still contains the missing-CMakeLists refusal'

    # Fixture checkout layout: the byte-identical gate script + the real telemetry file, no tests/thermal.
    New-Item -ItemType Directory -Force -Path (Join-Path $root 'scripts'), (Join-Path $root 'src/thermal/agent_clients') | Out-Null
    $gate = Join-Path $root 'scripts/thermal-ci.ps1'
    Copy-Item -LiteralPath $gateSrc -Destination $gate
    Copy-Item -LiteralPath $telemetrySrc -Destination (Join-Path $root 'src/thermal/agent_clients/metrics.json')
    Assert-True ((Get-FileHash -LiteralPath $gate -Algorithm SHA256).Hash -eq (Get-FileHash -LiteralPath $gateSrc -Algorithm SHA256).Hash) 'fixture gate is byte-identical to the real script'
    $evidence = Join-Path $root 'build-thermal-ci/thermal-ci-evidence.json'
    $spec = Join-Path $root 'tests/thermal'

    # 1. No thermal tests: the gate must refuse, exit 1, name the reason, and write no evidence.
    $r = Invoke-Gate $root
    Assert-True ($r.Exit -eq 1) "missing tests/thermal: expected exit 1, got $($r.Exit)"
    Assert-True ($r.Text -match 'THERMAL_NOT_CERTIFIED: tests/thermal is missing') 'missing tests/thermal: refusal message'
    Assert-True ($r.Text -notmatch 'CMakeLists.txt is missing') 'missing tests/thermal: refused at the first gate, not by the later CMakeLists check'
    Assert-True (-not (Test-Path -LiteralPath $evidence)) 'missing tests/thermal: no evidence written'

    # 2. tests/thermal present but without a CMake target: still refused.
    New-Item -ItemType Directory -Path $spec | Out-Null
    $r = Invoke-Gate $root
    Assert-True ($r.Exit -eq 1) "no CMakeLists.txt: expected exit 1, got $($r.Exit)"
    Assert-True ($r.Text -match 'THERMAL_NOT_CERTIFIED: tests/thermal/CMakeLists.txt is missing') 'no CMakeLists.txt: refusal message'
    Assert-True (-not (Test-Path -LiteralPath $evidence)) 'no CMakeLists.txt: no evidence written'

    # 3. Recovery path A: thermal tests are present but FAIL -> the gate is past the refusal
    #    and is now decided by ctest, so it must still fail closed (exit 1, no evidence).
    [IO.File]::WriteAllText((Join-Path $spec 'CMakeLists.txt'), @'
cmake_minimum_required(VERSION 3.15)
project(thermal_gate_control CXX)
enable_testing()
add_executable(gate_control gate_control.cpp)
add_test(NAME gate_control COMMAND gate_control)
'@)
    [IO.File]::WriteAllText((Join-Path $spec 'gate_control.cpp'), "int main() { return 3; }`n")
    $r = Invoke-Gate $root
    Assert-True ($r.Exit -eq 1) "failing thermal test: expected exit 1, got $($r.Exit)"
    Assert-True ($r.Text -notmatch 'THERMAL_NOT_CERTIFIED') 'failing thermal test: past the refusal'
    Assert-True ($r.Text -match 'Thermal tests failed') 'failing thermal test: stopped at the ctest failure'
    Assert-True (-not (Test-Path -LiteralPath $evidence)) 'failing thermal test: no evidence written'

    # 4. Recovery path B: the thermal test passes -> the gate proceeds, exits 0 and writes its
    #    evidence report (in the fixture only).
    [IO.File]::WriteAllText((Join-Path $spec 'gate_control.cpp'), "int main() { return 0; }`n")
    $r = Invoke-Gate $root
    Assert-True ($r.Exit -eq 0) "recovered gate: expected exit 0, got $($r.Exit): $($r.Text)"
    Assert-True ($r.Text -notmatch 'THERMAL_NOT_CERTIFIED') 'recovered gate: no refusal'
    Assert-True (Test-Path -LiteralPath $evidence -PathType Leaf) 'recovered gate: evidence written'
    $ev = Get-Content -LiteralPath $evidence -Raw | ConvertFrom-Json
    Assert-True ($ev.schema -eq 1 -and $ev.test_target -eq 'tests/thermal' -and $ev.configure -eq 'PASS' -and $ev.build -eq 'PASS' -and $ev.ctest -eq 'PASS') 'recovered gate: evidence fields'
    Assert-True ($ev.source_sha256 -eq (Get-FileHash -LiteralPath $telemetrySrc -Algorithm SHA256).Hash) 'recovered gate: evidence is bound to the telemetry source hash'

    # 5. Re-arm: take the thermal tests away again and the refusal returns (recovery is not sticky).
    Remove-Item -LiteralPath $spec -Recurse -Force
    $r = Invoke-Gate $root
    Assert-True ($r.Exit -eq 1) "re-armed gate: expected exit 1, got $($r.Exit)"
    Assert-True ($r.Text -match 'THERMAL_NOT_CERTIFIED: tests/thermal is missing') 're-armed gate: refusal message'

    Write-Host "THERMAL_GATE_REFUSAL_ASSERTIONS=$count"
    if ($count -ne 24) { throw "THERMAL_GATE_CONTROL FAIL: wrong assertion count $count" }
    Write-Host 'THERMAL_GATE_REFUSAL_CONTROL=PASS (refusal works; the real thermal certification is NOT claimed)'
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
