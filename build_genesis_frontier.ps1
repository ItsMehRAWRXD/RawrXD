$ErrorActionPreference = "Stop"

$root = "F:\rawrxd"

$toolchain = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64"

$ml64 = Join-Path $toolchain "ml64.exe"
$link = Join-Path $toolchain "link.exe"
$dumpbin = Join-Path $toolchain "dumpbin.exe"

$kernel32 = "C:\Program Files (x86)\Windows Kits\10\Lib\10.0.26100.0\um\x64\kernel32.Lib"

$campaign = "genesis_" + [Guid]::NewGuid().ToString("N")

$out = Join-Path $root "genesis_build\$campaign"

New-Item -ItemType Directory -Path $out -Force |
    Out-Null

Set-Location $root

foreach ($required in @(
    $ml64,
    $link,
    $dumpbin,
    $kernel32
)) {
    if (!(Test-Path -LiteralPath $required)) {
        throw "Missing toolchain component: $required"
    }
}

function Invoke-GenesisAssembly {
    param(
        [string]$Name
    )

    $src = Join-Path $root "$Name.asm"
    $obj = Join-Path $out "$Name.obj"
    $log = Join-Path $out "$Name.assemble.log"

    if (!(Test-Path -LiteralPath $src)) {
        throw "Missing source: $src"
    }

    Write-Host "[ASSEMBLE] $Name"

    $arguments = @(
        "/nologo"
        "/c"
        "/Zi"
        "/Fo$obj"
        $src
    )

    & $ml64 @arguments > $log 2>&1

    $rc = $LASTEXITCODE

    Get-Content -LiteralPath $log |
        Out-Host

    if ($rc -ne 0) {
        throw "Assembly failed: $Name EXIT=$rc"
    }

    if (!(Test-Path -LiteralPath $obj)) {
        throw "Assembler returned success but OBJ is missing: $obj"
    }

    $item = Get-Item -LiteralPath $obj

    if ($item.Length -le 0) {
        throw "Empty object file: $obj"
    }

    Write-Host "[OBJ] $obj"
    Write-Host "[BYTES] $($item.Length)"

    return $obj
}

function Invoke-GenesisLink {
    param(
        [string]$Name,
        [string[]]$Objects
    )

    $exe = Join-Path $out "$Name.exe"
    $pdb = Join-Path $out "$Name.pdb"
    $map = Join-Path $out "$Name.map"
    $log = Join-Path $out "$Name.link.log"

    foreach ($obj in $Objects) {
        if (!(Test-Path -LiteralPath $obj)) {
            throw "Link input missing: $obj"
        }
    }

    Write-Host "[LINK] $Name"

    $arguments = @(
        "/NOLOGO"
        "/MACHINE:X64"
        "/SUBSYSTEM:CONSOLE"
        "/ENTRY:main"
        "/NODEFAULTLIB"
        "/INCREMENTAL:NO"
        "/DEBUG"
        "/OUT:$exe"
        "/PDB:$pdb"
        "/MAP:$map"
    )

    $arguments += $Objects
    $arguments += $kernel32

    & $link @arguments > $log 2>&1

    $rc = $LASTEXITCODE

    Get-Content -LiteralPath $log |
        Out-Host

    if ($rc -ne 0) {
        throw "Link failed: $Name EXIT=$rc"
    }

    if (!(Test-Path -LiteralPath $exe)) {
        throw "Linker returned success but EXE is missing"
    }

    Write-Host "[EXE] $exe"

    return $exe
}

# ============================================================
# Record source provenance.
# ============================================================

git rev-parse HEAD |
    Set-Content (Join-Path $out "source_head.txt")

git status --short |
    Set-Content (Join-Path $out "source_status.txt")

# ============================================================
# Assemble all six cognitive modules.
# ============================================================

$modules = @(
    "genesis_cognition"
    "genesis_frontier"
    "genesis_frontier_b01"
    "genesis_frontier_b02"
    "genesis_frontier_b03"
    "genesis_frontier_b04"
)

$objects = @{}

foreach ($module in $modules) {
    $objects[$module] =
        Invoke-GenesisAssembly -Name $module
}

# ============================================================
# Assemble and link all four frontier test executables.
# ============================================================

$tests = @()

foreach ($number in 1..4) {

    $batch = "genesis_frontier_b{0:D2}" -f $number

    $testName = "${batch}_test"

    $testObject = Invoke-GenesisAssembly `
        -Name $testName

    $testExe = Invoke-GenesisLink `
        -Name $testName `
        -Objects @(
            $objects[$batch],
            $testObject
        )

    $tests += [PSCustomObject]@{
        Batch = $number
        Name  = $testName
        Path  = $testExe
    }
}

# ============================================================
# Link standalone conversational engine.
# ============================================================

$cognitionExe = Invoke-GenesisLink `
    -Name "genesis_cognition" `
    -Objects @(
        $objects["genesis_cognition"]
    )

# ============================================================
# Inspect native object and executable metadata.
# ============================================================

foreach ($module in $modules) {

    $metadata = Join-Path $out "$module.symbols.txt"

    & $dumpbin /NOLOGO /SYMBOLS $objects[$module] `
        > $metadata 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw "Object inspection failed: $module"
    }
}

$executables = @($cognitionExe)

$executables += @(
    $tests | ForEach-Object { $_.Path }
)

foreach ($exe in $executables) {

    $name = [IO.Path]::GetFileNameWithoutExtension($exe)

    & $dumpbin /NOLOGO /IMPORTS $exe `
        > (Join-Path $out "$name.imports.txt") 2>&1

    if ($LASTEXITCODE -ne 0) {
        throw "Import inspection failed: $name"
    }
}

# ============================================================
# Execute authoritative behavioral test stages.
# ============================================================

$results = @()

foreach ($test in $tests) {

    Write-Host "[EXECUTE] $($test.Name)"

    $stdout = Join-Path $out "$($test.Name).stdout.txt"
    $stderr = Join-Path $out "$($test.Name).stderr.txt"

    $process = Start-Process `
        -FilePath $test.Path `
        -WorkingDirectory $out `
        -RedirectStandardOutput $stdout `
        -RedirectStandardError $stderr `
        -PassThru

    $finished = $process.WaitForExit(60000)

    if (!$finished) {

        $process.Kill()
        $process.WaitForExit()

        $results += [PSCustomObject]@{
            Batch  = $test.Batch
            Name   = $test.Name
            Exit   = $null
            Result = "TIMEOUT"
        }

        continue
    }

    $process.WaitForExit()

    $rc = $process.ExitCode

    $result = if ($rc -eq 0) {
        "PASS"
    } else {
        "FAIL"
    }

    $results += [PSCustomObject]@{
        Batch  = $test.Batch
        Name   = $test.Name
        Exit   = $rc
        Result = $result
    }

    Write-Host "BATCH=$($test.Batch) EXIT=$rc RESULT=$result"
}

# ============================================================
# Persist actual test evidence.
# ============================================================

$results |
    Export-Csv `
        -NoTypeInformation `
        -Path (Join-Path $out "frontier_results.csv")

$results |
    Format-Table -AutoSize |
    Out-Host

# Record executable and object hashes.

Get-ChildItem -LiteralPath $out -File |
    Where-Object {
        $_.Extension -in @(".exe", ".obj")
    } |
    Get-FileHash -Algorithm SHA256 |
    Export-Csv `
        -NoTypeInformation `
        -Path (Join-Path $out "artifact_sha256.csv")

# Record exact current source hashes.

$sourceHashes = foreach ($module in $modules) {
    Get-FileHash `
        -LiteralPath (Join-Path $root "$module.asm") `
        -Algorithm SHA256
}

$sourceHashes |
    Export-Csv `
        -NoTypeInformation `
        -Path (Join-Path $out "core_source_sha256.csv")

$passed = @(
    $results | Where-Object {
        $_.Result -eq "PASS"
    }
).Count

$failed = @(
    $results | Where-Object {
        $_.Result -ne "PASS"
    }
).Count

Write-Host ""
Write-Host "GENESIS_NATIVE_BUILD_SUMMARY"
Write-Host "CORE_MODULES_ASSEMBLED=6/6"
Write-Host "FRONTIER_TESTS_LINKED=4/4"
Write-Host "FRONTIER_TESTS_PASSED=$passed/4"
Write-Host "FRONTIER_TESTS_FAILED=$failed"
Write-Host "COGNITION_EXECUTABLE=$cognitionExe"
Write-Host "EVIDENCE_DIRECTORY=$out"

if ($failed -ne 0) {
    throw "Genesis frontier runtime acceptance failed"
}

Write-Host "FRONTIER_SELF_TEST_GATE=PASS"
Write-Host "INTEGRATED_CERTIFICATION=HELD"

exit 0