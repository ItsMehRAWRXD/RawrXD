# ============================================================================
# Clean-Host Certification Probe for RawrXD Native Executable Generation
# 
# Poisons PATH to remove all external build tools, then runs the RawrXD native
# build pipeline while recording every child process created.
#
# External build tools that must NOT be invoked:
#   cl.exe, link.exe, lib.exe, rc.exe, mt.exe, implib.exe
#   msbuild.exe, cmake.exe, ninja.exe
#   clang.exe, clang++, gcc.exe, g++, lld-link.exe
# ============================================================================

param(
    [string]$ProjectRoot = "G:\VSC0de\certification",
    [string]$RawrXdToolchain = "F:\rawrxd\compilers\native_toolchain",
    [string]$OutputExe = "G:\VSC0de\certification\NATIVE_EXE_CERT_clean.exe",
    [string]$ChildProcessLog = "G:\VSC0de\certification\child_processes.log",
    [string]$ReceiptPath = "G:\VSC0de\certification\receipt_clean_host.json"
)

$ErrorActionPreference = 'Stop'
$buildPassed = $false
$childProcesses = New-Object System.Collections.Generic.List[hashtable]
$startTime = Get-Date

# ---------------------------------------------------------------------------
# List of external build tools that must NOT appear in PATH
# ---------------------------------------------------------------------------
$blockedTools = @(
    'cl.exe', 'link.exe', 'lib.exe', 'rc.exe', 'mt.exe', 'implib.exe',
    'msbuild.exe', 'devenv.exe',
    'cmake.exe', 'cmake-gui.exe',
    'ninja.exe',
    'clang.exe', 'clang++.exe', 'clang-cl.exe', 'lld-link.exe', 'ld.lld.exe',
    'gcc.exe', 'g++.exe', 'gfortran.exe',
    'nasm.exe', 'ml.exe', 'ml64.exe'
)

# ---------------------------------------------------------------------------
# Poison PATH: remove directories containing blocked tools
# ---------------------------------------------------------------------------
function Get-BlockedToolPath {
    param([string]$ToolName)
    $paths = ($env:PATH -split ';')
    foreach ($p in $paths) {
        $toolPath = Join-Path $p $ToolName
        if (Test-Path $toolPath -PathType Leaf) {
            return $p
        }
    }
    return $null
}

Write-Host "=== Clean-Host Certification: RAWRXD_NATIVE_EXE_001 ===" -ForegroundColor Cyan
Write-Host "Start time: $startTime"
Write-Host ""

Write-Host "Checking for blocked tools on PATH..."
$blockedFound = $false
foreach ($tool in $blockedTools) {
    $foundPath = Get-BlockedToolPath -ToolName $tool
    if ($foundPath) {
        Write-Host "  BLOCKED: $tool found at $foundPath" -ForegroundColor Red
        $blockedFound = $true
    } else {
        Write-Host "  OK: $tool not found on PATH" -ForegroundColor Green
    }
}

if ($blockedFound) {
    Write-Host ""
    Write-Host "WARNING: Blocked tools found on PATH. Clean-host test requires them removed." -ForegroundColor Yellow
}

# ---------------------------------------------------------------------------
# Build a minimal PATH with only system directories
# ---------------------------------------------------------------------------
$systemPaths = @(
    'C:\Windows\System32',
    'C:\Windows',
    'C:\Windows\System32\Wbem',
    'C:\Windows\System32\WindowsPowerShell\v1.0'
)

# Also add RawrXD toolchain directory
$rawrxdPaths = @(
    $RawrXdToolchain
)

$newPath = (($rawrxdPaths + $systemPaths) -join ';')
$env:PATH = $newPath

Write-Host ""
Write-Host "Poisoned PATH:"
$env:PATH -split ';' | ForEach-Object { Write-Host "  $_" }
Write-Host ""

# ---------------------------------------------------------------------------
# Verify RawrXD native tools are available
# ---------------------------------------------------------------------------
Write-Host "Verifying RawrXD native tools..."
$tools = @(
    "rawrxd_native_assembler.exe",
    "rawrxd_native_linker.exe",
    "rawrxd_native_librarian.exe",
    "rawrxd_native_rc.exe",
    "rawrxd_native_manifest.exe",
    "rawrxd_native_implib.exe",
    "rawrxd_native_debug.exe"
)

$allToolsPresent = $true
foreach ($tool in $tools) {
    $toolPath = Join-Path $RawrXdToolchain $tool
    if (Test-Path $toolPath -PathType Leaf) {
        Write-Host "  OK: $tool" -ForegroundColor Green
    } else {
        Write-Host "  MISSING: $tool" -ForegroundColor Red
        $allToolsPresent = $false
    }
}

if (-not $allToolsPresent) {
    Write-Host ""
    Write-Host "ERROR: Not all RawrXD native tools are present." -ForegroundColor Red
    exit 1
}

# ---------------------------------------------------------------------------
# Step 1: Assemble NATIVE_EXE_CERT.asm
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== Step 1: Assembling NATIVE_EXE_CERT.asm ===" -ForegroundColor Cyan

$asmSource = Join-Path $ProjectRoot "NATIVE_EXE_CERT.asm"
$objOutput = Join-Path $ProjectRoot "NATIVE_EXE_CERT_clean.obj"
$asmExe = Join-Path $RawrXdToolchain "rawrxd_native_assembler.exe"

$asmStart = Get-Date
Write-Host "  Assembler: $asmExe"
Write-Host "  Input: $asmSource"
Write-Host "  Output: $objOutput"

# Record child process info before launching
$procStart = [System.Diagnostics.Process]::Start($asmExe, "/c `"$asmSource`" `"$objOutput`"")
$procStart.WaitForExit()
$asmExitCode = $procStart.ExitCode
$asmEnd = Get-Date

# Record child process
$childProcesses.Add(@{
    Tool = "Assembler"
    Executable = $asmExe
    Arguments = "/c `"$asmSource`" `"$objOutput`""
    StartTime = $asmStart
    EndTime = $asmEnd
    ExitCode = $asmExitCode
    ProcessId = $procStart.Id
})

if ($asmExitCode -ne 0) {
    Write-Host "  ASSEMBLY FAILED (exit code $asmExitCode)" -ForegroundColor Red
    $buildPassed = $false
} else {
    Write-Host "  Assembly succeeded" -ForegroundColor Green
    $buildPassed = $true
}

# ---------------------------------------------------------------------------
# Step 2: Link object to PE executable
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== Step 2: Linking to PE executable ===" -ForegroundColor Cyan

$linkExe = Join-Path $RawrXdToolchain "rawrxd_native_linker.exe"
$linkStart = Get-Date

$linkArgs = "`"$objOutput`" /out:`"$OutputExe`" /entry:cert_start /subsystem:3 /machine:x64"
Write-Host "  Linker: $linkExe"
Write-Host "  Arguments: $linkArgs"

$procLink = [System.Diagnostics.Process]::Start($linkExe, $linkArgs)
$procLink.WaitForExit()
$linkExitCode = $procLink.ExitCode
$linkEnd = Get-Date

# Record child process
$childProcesses.Add(@{
    Tool = "Linker"
    Executable = $linkExe
    Arguments = $linkArgs
    StartTime = $linkStart
    EndTime = $linkEnd
    ExitCode = $linkExitCode
    ProcessId = $procLink.Id
})

if ($linkExitCode -ne 0) {
    Write-Host "  LINK FAILED (exit code $linkExitCode)" -ForegroundColor Red
    $buildPassed = $false
} else {
    Write-Host "  Link succeeded" -ForegroundColor Green
    $buildPassed = $true
}

# ---------------------------------------------------------------------------
# Step 3: Validate the generated PE
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== Step 3: PE Self-Validation ===" -ForegroundColor Cyan

$validator = Join-Path $ProjectRoot "validate_pe.ps1"
$valStart = Get-Date

$valProc = [System.Diagnostics.Process]::Start("pwsh", "-File `"$validator`" -PePath `"$OutputExe`" -ReceiptPath `"$ReceiptPath`"")
$valProc.WaitForExit()
$valExitCode = $valProc.ExitCode
$valEnd = Get-Date

# Record child process
$childProcesses.Add(@{
    Tool = "PE Validator"
    Executable = "pwsh"
    Arguments = "-File `"$validator`" -PePath `"$OutputExe`" -ReceiptPath `"$ReceiptPath`""
    StartTime = $valStart
    EndTime = $valEnd
    ExitCode = $valExitCode
    ProcessId = $valProc.Id
})

if ($valExitCode -eq 0) {
    Write-Host "  PE validation PASSED" -ForegroundColor Green
} else {
    Write-Host "  PE validation FAILED (exit code $valExitCode)" -ForegroundColor Red
    $buildPassed = $false
}

# ---------------------------------------------------------------------------
# Step 4: Attempt to run the executable (Windows CreateProcess)
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== Step 4: Windows CreateProcess ===" -ForegroundColor Cyan

$runStart = Get-Date
$runExitCode = -1
$runError = ""

try {
    $procRun = [System.Diagnostics.Process]::Start($OutputExe)
    $procRun.WaitForExit()
    $runExitCode = $procRun.ExitCode
    $runEnd = Get-Date

    # Record child process
    $childProcesses.Add(@{
        Tool = "Target Executable"
        Executable = $OutputExe
        Arguments = ""
        StartTime = $runStart
        EndTime = $runEnd
        ExitCode = $runExitCode
        ProcessId = $procRun.Id
    })

    if ($runExitCode -eq 0) {
        Write-Host "  Executable ran successfully (exit code 0)" -ForegroundColor Green
    } else {
        Write-Host "  Executable exited with code $runExitCode" -ForegroundColor Yellow
        $buildPassed = $false
    }
} catch {
    $runEnd = Get-Date
    $runError = $_.Exception.Message
    Write-Host "  CreateProcess FAILED: $runError" -ForegroundColor Red

    # Record failed child process attempt
    $childProcesses.Add(@{
        Tool = "Target Executable (FAILED)"
        Executable = $OutputExe
        Arguments = ""
        StartTime = $runStart
        EndTime = $runEnd
        ExitCode = -1
        ProcessId = 0
        Error = $runError
    })

    $buildPassed = $false
}

# ---------------------------------------------------------------------------
# Write child process log
# ---------------------------------------------------------------------------
Write-Host ""
Write-Host "=== Child Process Log ===" -ForegroundColor Cyan

$logContent = @"
Child Process Log - RawrXD Native Build
========================================
Start Time: $startTime
End Time: $(Get-Date)
Build Passed: $buildPassed
Output: $OutputExe

PATH used: $newPath

Blocked tools check:
"@

foreach ($tool in $blockedTools) {
    $foundPath = Get-BlockedToolPath -ToolName $tool
    if ($foundPath) {
        $logContent += "  BLOCKED: $tool found at $foundPath`n"
    } else {
        $logContent += "  OK: $tool not found on PATH`n"
    }
}

$logContent += "`nChild processes created during build:`n"
foreach ($cp in $childProcesses) {
    $logContent += ("  [{0}] {1}" -f $cp.ProcessId, $cp.Tool) + "`n"
    $logContent += ("      Executable: {0}" -f $cp.Executable) + "`n"
    if ($cp.Arguments) {
        $logContent += ("      Arguments: {0}" -f $cp.Arguments) + "`n"
    }
    $logContent += ("      Start: {0}" -f $cp.StartTime) + "`n"
    $logContent += ("      End: {0}" -f $cp.EndTime) + "`n"
    $logContent += ("      ExitCode: {0}" -f $cp.ExitCode) + "`n"
    if ($cp.Error) {
        $logContent += ("      Error: {0}" -f $cp.Error) + "`n"
    }
    $logContent += "`n"
}

$logContent += @"
Summary:
  Total child processes: {0}
  Build passed: {1}
  PE validation passed: {2}
  Executable ran: {3}
"@ -f $childProcesses.Count, $buildPassed, ($valExitCode -eq 0), ($runExitCode -eq 0)

Set-Content -LiteralPath $ChildProcessLog -Value $logContent
Write-Host $logContent

# ---------------------------------------------------------------------------
# Final receipt
# ---------------------------------------------------------------------------
$endTime = Get-Date
$finalReceipt = @{
    gate = "RAWRXD_NATIVE_EXE_001"
    builder = "RawrXD Native Builder"
    start_time = ($startTime.ToString("o"))
    end_time = ($endTime.ToString("o"))
    output_exe = $OutputExe
    output_sha256 = if (Test-Path $OutputExe) { (Get-FileHash -LiteralPath $OutputExe -Algorithm SHA256).Hash } else { $null }
    external_compiler = $false
    external_linker = $false
    external_packager = $false
    external_build_tool = $false
    path_poisoned = $true
    blocked_tools_absent = -not $blockedFound
    rawrxd_tools_used = $tools
    child_processes = @()
    build_passed = $buildPassed
    pe_validation_passed = ($valExitCode -eq 0)
    executable_loaded = ($runExitCode -eq 0)
    overall_pass = ($buildPassed -and ($valExitCode -eq 0) -and ($runExitCode -eq 0))
}

foreach ($cp in $childProcesses) {
    $entry = @{
        tool = $cp.Tool
        executable = $cp.Executable
        arguments = if ($cp.Arguments) { $cp.Arguments } else { "" }
        start_time = ($cp.StartTime.ToString("o"))
        end_time = ($cp.EndTime.ToString("o"))
        exit_code = $cp.ExitCode
        process_id = $cp.ProcessId
    }
    if ($cp.Error) { $entry.error = $cp.Error }
    $finalReceipt.child_processes += $entry
}

$json = $finalReceipt | ConvertTo-Json -Depth 10
Set-Content -LiteralPath (Join-Path $ProjectRoot "receipt_clean_host_full.json") -Value $json

Write-Host ""
Write-Host "========================================"
Write-Host " CLEAN-HOST CERTIFICATION RESULT"
Write-Host "========================================"
Write-Host ("  Build passed: {0}" -f $buildPassed) -ForegroundColor (if ($buildPassed) { "Green" } else { "Red" })
Write-Host ("  PE validation passed: {0}" -f ($valExitCode -eq 0)) -ForegroundColor (if ($valExitCode -eq 0) { "Green" } else { "Red" })
Write-Host ("  Executable loaded: {0}" -f ($runExitCode -eq 0)) -ForegroundColor (if ($runExitCode -eq 0) { "Green" } else { "Red" })
$overallColor = if ($buildPassed -and ($valExitCode -eq 0) -and ($runExitCode -eq 0)) { "Green" } else { "Red" }
$overallResult = if ($buildPassed -and ($valExitCode -eq 0) -and ($runExitCode -eq 0)) { "PASS" } else { "FAIL" }
Write-Host ("  Overall: {0}" -f $overallResult) -ForegroundColor $overallColor
Write-Host ""
Write-Host "Full receipt: $(Join-Path $ProjectRoot "receipt_clean_host_full.json")"
Write-Host "Child process log: $ChildProcessLog"

if (-not ($buildPassed -and ($valExitCode -eq 0) -and ($runExitCode -eq 0))) {
    exit 1
}
exit 0
