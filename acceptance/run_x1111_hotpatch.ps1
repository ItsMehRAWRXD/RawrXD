# Runs the X1111 acceptance binaries and writes a receipt from their output.
param(
    [string]$BinDir = (Join-Path $PSScriptRoot '..\build\bin\Release'),
    [string]$Scratch = (Join-Path $env:TEMP 'x1111_scratch'),
    [string]$Receipt = (Join-Path $PSScriptRoot 'x1111_hotpatch_receipt.ini')
)
$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$BinDir = (Resolve-Path $BinDir).Path
New-Item -ItemType Directory -Force $Scratch | Out-Null
$model = Join-Path $root 'models\tinyllama.gguf'

function Invoke-Binary([string]$name, [string[]]$arguments, [string]$tag = $name) {
    $exe = Join-Path $BinDir "$name.exe"
    $log = Join-Path $Scratch "$tag.log"
    $p = Start-Process -FilePath $exe -ArgumentList ($arguments + @()) -NoNewWindow -Wait -PassThru `
        -RedirectStandardOutput $log -RedirectStandardError "$log.err" -WorkingDirectory $Scratch
    $values = [ordered]@{}
    foreach ($line in Get-Content $log) {
        if ($line -match '^(X1111_[A-Z0-9_]+)=(.*)$') { $values[$Matches[1]] = $Matches[2].Trim() }
    }
    [pscustomobject]@{ Exit = $p.ExitCode; Hash = (Get-FileHash $exe -Algorithm SHA256).Hash; Values = $values }
}
function Verdict($run) { if ($run.Exit -eq 0) { 'PASS' } else { "FAIL(exit=$($run.Exit))" } }

$kernel = Invoke-Binary 'x1111_kernel_test' @('--run')
$real = Invoke-Binary 'x1111_hotpatch_test' @("`"$model`"", '201')
$bridge = Invoke-Binary 'x1111_bridge_test' @("`"$model`"", "`"$Scratch`"")
$cpu = Invoke-Binary 'x1111_bridge_test' @("`"$model`"", "`"$Scratch`"", '--cpu') 'x1111_bridge_cpu_test'

$commit = (git -C $root rev-parse HEAD).Trim()
$sources = 'src/asm/x1111', 'src/core/x1111_hotpatch.cpp', 'src/core/x1111_hotpatch.hpp',
    'src/win32app/Win32IDE_Deep2Bridge.cpp', 'src/win32app/Win32IDE_Deep2Bridge.h', 'src/win32app/Win32IDE_Hotpatch.cpp'
$dirty = if (git -C $root status --porcelain -- $sources) { 1 } else { 0 }
$all = ($kernel.Exit -eq 0) -and ($real.Exit -eq 0) -and ($bridge.Exit -eq 0) -and ($cpu.Exit -eq 0)

$lines = @(
    '[X1111_HOTPATCH]'
    "GENERATED_UTC=$((Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ'))"
    "SOURCE_COMMIT=$commit"
    "UNCOMMITTED_X1111_CHANGES=$dirty"
    'MODEL=models/tinyllama.gguf'
    "MODEL_SHA256=$((Get-FileHash $model -Algorithm SHA256).Hash)"
    "KERNEL_TEST=$(Verdict $kernel)"
    "KERNEL_TEST_SHA256=$($kernel.Hash)"
    "REGISTRY_AND_REAL_MODEL_TEST=$(Verdict $real)"
    "REGISTRY_TEST_SHA256=$($real.Hash)"
    "BRIDGE_TEST=$(Verdict $bridge)"
    "BRIDGE_TEST_SHA256=$($bridge.Hash)"
    "BRIDGE_CPU_TEST=$(Verdict $cpu)"
)
foreach ($run in $kernel, $real, $bridge, $cpu) {
    $prefix = if ($run -eq $cpu) { 'CPU_' } else { '' }
    foreach ($k in $run.Values.Keys) {
        $v = $run.Values[$k]
        if ($k -like 'X1111_CHECK_*') { $v = ($v -split ' ')[0] }
        $lines += "$prefix$k=$v"
    }
}
$lines += "X1111_ACCEPTANCE=$(if ($all) { 'PASS' } else { 'FAIL' })", 'PROMOTE=0', 'CERTIFIED=0', 'RELEASE=HELD'
Set-Content -Path $Receipt -Value $lines -Encoding ascii
$lines
if (-not $all) { exit 1 }
