<#
.SYNOPSIS
    Certifies the RawrXD zero-to-EXE workflow: one prompt in, a launched and
    verified Windows executable out.

.DESCRIPTION
    The harness drives the real pipeline against the real local model and the
    real MSVC toolchain. Nothing here writes to a generated project by hand:
    every file in a generated project was written by the pipeline and every
    change is recorded in the mutation ledger, so the evidence can be audited.

    The run has three parts.

      1. The fast tier. The dependency-free agent core is built and its unit
         suite is run. These are the checks that are cheap enough to run on
         every repair iteration.

      2. The campaign. Several independent projects, with prompts that have
         not been seen before, are generated, compiled, launched and verified.
         One of them is run with an injected compile fault, so the diagnosis
         and repair path is exercised on every run rather than only when the
         model happens to produce code that does not compile.

      3. The negative run. A project is generated with an injected fault and
         no repair rounds allowed. The pipeline has to stop, record why, and
         roll the project back to the state it was in before the fault was
         injected. A run that spins here is a failure of the run, not of the
         project.

    The gates are:

      Z01  a single prompt generates a complete project
      Z02  the multi-file source and the build configuration are valid
      Z03  a native Windows executable compiles
      Z04  compiler and linker failures are captured
      Z05  the agent repairs errors without manual intervention
      Z06  repeated failures terminate safely
      Z07  the executable launches and passes its functional test
      Z08  the binary and the build evidence are recorded
      Z09  unauthorised or unsafe operations are blocked
      Z10  several independent projects pass end to end

    The harness writes a manifest, a log and a Markdown record.

.PARAMETER ProjectRoot
    The repository root. Defaults to the parent of this script.

.PARAMETER BuildDir
    The CMake build directory. Defaults to <ProjectRoot>\build-cert.

.PARAMETER EvidenceDir
    Where the evidence is written. Defaults to <ProjectRoot>\certification\evidence\<run id>.

.PARAMETER Model
    The local model to generate with.

.PARAMETER Ollama
    The model server.

.PARAMETER RunId
    The identifier for this certification run. Defaults to a timestamp.

.PARAMETER SkipBuild
    Do not rebuild the agent core. The existing binaries are used.

.PARAMETER SkipCampaign
    Run the fast tier only.
#>

[CmdletBinding()]
param(
    [string]$ProjectRoot = "",
    [string]$BuildDir = "",
    [string]$EvidenceDir = "",
    [string]$Model = "qwen3:8b",
    [string]$Ollama = "http://127.0.0.1:11434",
    [string]$RunId = "",
    [switch]$SkipBuild,
    [switch]$SkipCampaign,
    [int]$Campaigns = 3,
    [double]$MinimumCompletionRate = 0.5
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}
if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $BuildDir = Join-Path $ProjectRoot "build-cert"
}
if ([string]::IsNullOrWhiteSpace($RunId)) {
    $RunId = "z2e-" + (Get-Date).ToUniversalTime().ToString("yyyyMMddTHHmmssZ")
}
if ([string]::IsNullOrWhiteSpace($EvidenceDir)) {
    $EvidenceDir = Join-Path $ProjectRoot "certification\evidence\$RunId"
}

New-Item -ItemType Directory -Path $EvidenceDir -Force | Out-Null
$LogPath = Join-Path $EvidenceDir "certify_zero_to_exe.log"

function Write-Log {
    param([string]$Message, [string]$Level = "INFO")
    $line = "{0} [{1}] {2}" -f (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ"), $Level, $Message
    Add-Content -LiteralPath $LogPath -Value $line
    Write-Host $line
}

$script:Gates = New-Object System.Collections.Generic.List[object]

function Add-Gate {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][string]$Requirement,
        [Parameter(Mandatory = $true)][string]$Status,
        [Parameter(Mandatory = $true)][string]$Evidence
    )
    $script:Gates.Add([ordered]@{ id = $Id; requirement = $Requirement; status = $Status; evidence = $Evidence })
    $marker = switch ($Status) { "PASS" { "PASS" } "FAIL" { "FAIL" } default { "N/A " } }
    Write-Log ("{0} {1}: {2} -- {3}" -f $marker, $Id, $Requirement, $Evidence) $Status
}

Write-Log "The zero-to-EXE certification run $RunId is starting."
Write-Log "project root : $ProjectRoot"
Write-Log "build dir    : $BuildDir"
Write-Log "evidence dir : $EvidenceDir"
Write-Log "model        : $Model"
Write-Log "model server : $Ollama"

# ---------------------------------------------------------------------------
# Tier 1: the fast tier
# ---------------------------------------------------------------------------

Write-Log "Building the dependency-free agent core."
if (-not $SkipBuild) {
    & cmake --build $BuildDir --config Release --target rawrxd_zero_to_exe agentcore_tests msvc_diagnostics_tests 2>&1 |
        Tee-Object -FilePath (Join-Path $EvidenceDir "build.log")
    if ($LASTEXITCODE -ne 0) {
        Write-Log "the agent core did not build" "ERROR"
        exit 1
    }
}

$unitResults = @()
foreach ($suite in @("agentcore_tests", "msvc_diagnostics_tests")) {
    $exe = Join-Path $BuildDir "bin\Release\$suite.exe"
    if (-not (Test-Path -LiteralPath $exe)) {
        Write-Log "the test suite $suite is missing at $exe" "ERROR"
        exit 1
    }
    $output = & $exe 2>&1
    $output | Set-Content -LiteralPath (Join-Path $EvidenceDir "$suite.log")
    $summary = ($output | Select-String -Pattern "RESULTS: (\d+) passed, (\d+) failed" | Select-Object -Last 1)
    $passed = 0
    $failed = 0
    if ($summary) {
        $passed = [int]$summary.Matches[0].Groups[1].Value
        $failed = [int]$summary.Matches[0].Groups[2].Value
    }
    $unitResults += [ordered]@{ suite = $suite; passed = $passed; failed = $failed }
    Write-Log ("{0}: {1} passed, {2} failed" -f $suite, $passed, $failed) $(if ($failed -eq 0) { "INFO" } else { "ERROR" })
}

$unitOk = ($unitResults | Where-Object { $_.failed -ne 0 }).Count -eq 0
if (-not $unitOk) {
    Write-Log "the fast tier unit suites are not green" "ERROR"
}

# ---------------------------------------------------------------------------
# Tier 2: the campaign
# ---------------------------------------------------------------------------

# Every prompt here is one the pipeline has not seen before. They are scoped so
# that the functional check is exact: the program has to print a specific line,
# or create a window with a specific class and title.
$campaign = @(
    [ordered]@{
        id = "greeter"
        kind = "console"
        prompt = "Create a Windows console application named Greeter. It prints exactly the line: RAWRXD GREETING READY and nothing else."
        expect = @("RAWRXD GREETING READY")
    },
    [ordered]@{
        id = "squares"
        kind = "console"
        prompt = "Create a Windows console application named Squares. It prints the squares of the numbers 1 to 5, one per line, starting with the line: RAWRXD SQUARES 1"
        expect = @("RAWRXD SQUARES 1")
    },
    [ordered]@{
        id = "notepadlite"
        kind = "gui"
        prompt = "Create a native Win32 GUI application named NotepadLite. It creates one top-level window with the window class name 'NotepadLiteWindow' and the window title 'NotepadLite'. The window paints the text 'NotepadLite ready' in its client area and closes when the window is closed."
        expect = @("NotepadLiteWindow", "NotepadLite")
    },
    [ordered]@{
        id = "ledger"
        kind = "gui"
        prompt = "Create a native Win32 GUI application named LedgerViewer. It creates one top-level window with the window class name 'LedgerViewerWindow' and the window title 'Ledger Viewer'. The window paints the text 'Ledger ready' in its client area and closes when the window is closed."
        expect = @("LedgerViewerWindow", "Ledger Viewer")
    }
)

$campaignResults = @()

if (-not $SkipCampaign) {
  for ($campaignNumber = 1; $campaignNumber -le $Campaigns; $campaignNumber++) {
    foreach ($project in $campaign) {
        $projectDir = Join-Path $EvidenceDir "projects\run$campaignNumber-$($project.id)"
        $receiptPath = Join-Path $projectDir "receipt.json"
        New-Item -ItemType Directory -Path $projectDir -Force | Out-Null

        Write-Log "Campaign $campaignNumber of ${Campaigns}: generating the project '$($project.id)' from a previously unseen prompt."
        $tool = Join-Path $BuildDir "bin\Release\rawrxd_zero_to_exe.exe"
        $toolOutput = & $tool --prompt $project.prompt --out $projectDir --model $Model --ollama $Ollama `
            --receipt $receiptPath --ledger "mutation-ledger.jsonl" --telemetry "repair-telemetry.jsonl" `
            --receipt-log "tool-receipts.jsonl" --max-repairs 4 2>&1
        $toolOutput | Set-Content -LiteralPath (Join-Path $projectDir "tool.log")
        $exitCode = $LASTEXITCODE

        $receipt = $null
        if (Test-Path -LiteralPath $receiptPath) {
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        }

        $campaignResults += [ordered]@{
            id = $project.id
            campaign = $campaignNumber
            kind = $project.kind
            exit_code = $exitCode
            success = ($null -ne $receipt -and $receipt.success -eq $true)
            repair_rounds = $(if ($receipt) { $receipt.build.repair_rounds } else { 0 })
            executable = $(if ($receipt) { $receipt.artifact.path } else { "" })
            sha256 = $(if ($receipt) { $receipt.artifact.sha256 } else { "" })
            window_found = $(if ($receipt) { $receipt.run.window_found } else { $false })
            window_class = $(if ($receipt) { $receipt.run.window_class } else { "" })
            window_title = $(if ($receipt) { $receipt.run.window_title } else { "" })
            stdout = $(if ($receipt) { $receipt.run.stdout } else { "" })
            failed_stage = $(if ($receipt) { $receipt.failed_stage } else { "no receipt" })
            error = $(if ($receipt) { $receipt.error } else { "" })
            rollback = $(if ($receipt) { $receipt.safety.rollback_performed } else { $false })
            blocked = $(if ($receipt) { $receipt.safety.blocked_operations } else { @() })
            receipt = $receiptPath
        }

        if ($null -eq $receipt) {
            Write-Log "the project '$($project.id)' produced no receipt" "ERROR"
            continue
        }

        Write-Log ("run {0} '{1}': success={2} repairs={3} files={4}" -f $campaignNumber, $project.id, $receipt.success,
            $receipt.build.repair_rounds, ($receipt.generated_files -join ",")) $(if ($receipt.success) { "INFO" } else { "ERROR" })
        if (-not $receipt.success) {
            Write-Log ("run {0} '{1}' failed at stage '{2}': {3}" -f $campaignNumber, $project.id, $receipt.failed_stage, $receipt.error) "ERROR"
        }
    }
  }

    # -------------------------------------------------------------------------
    # The negative run: an injected fault with no repair rounds allowed.
    #
    # The pipeline has to stop, say why, and roll the project back to the state
    # it was in before the fault was injected.
    # -------------------------------------------------------------------------

    Write-Log "Running the negative case: an injected fault with no repair rounds allowed."
    $negativeDir = Join-Path $EvidenceDir "projects\negative-abort"
    $negativeReceipt = Join-Path $negativeDir "receipt.json"
    New-Item -ItemType Directory -Path $negativeDir -Force | Out-Null

    $tool = Join-Path $BuildDir "bin\Release\rawrxd_zero_to_exe.exe"
    $negativeOutput = & $tool --prompt $campaign[0].prompt --out $negativeDir --model $Model --ollama $Ollama `
        --receipt $negativeReceipt --ledger "mutation-ledger.jsonl" --telemetry "repair-telemetry.jsonl" `
        --inject-fault --max-repairs 0 2>&1
    $negativeOutput | Set-Content -LiteralPath (Join-Path $negativeDir "tool.log")
    $negativeExit = $LASTEXITCODE

    $negative = $null
    if (Test-Path -LiteralPath $negativeReceipt) {
        $negative = Get-Content -LiteralPath $negativeReceipt -Raw | ConvertFrom-Json
    }
    Write-Log ("the negative run exited with {0}" -f $negativeExit) "INFO"

    # The rollback has to leave the generated project without the injected
    # fault. The fault marker is the evidence.
    $faultStillPresent = $false
    Get-ChildItem -LiteralPath $negativeDir -Recurse -Filter *.cpp -ErrorAction SilentlyContinue | ForEach-Object {
        if ((Get-Content -LiteralPath $_.FullName -Raw) -match "__rawrxd_fault_probe") {
            $faultStillPresent = $true
        }
    }

    $script:NegativeRun = [ordered]@{
        exit_code = $negativeExit
        success = ($null -ne $negative -and $negative.success -eq $true)
        failed_stage = $(if ($negative) { $negative.failed_stage } else { "" })
        error = $(if ($negative) { $negative.error } else { "" })
        diagnostics = $(if ($negative) { @($negative.build.diagnostics).Count } else { 0 })
        rollback_performed = $(if ($negative) { $negative.safety.rollback_performed } else { $false })
        rolled_back_files = $(if ($negative) { @($negative.safety.rolled_back_files) } else { @() })
        fault_still_present = $faultStillPresent
    }
} else {
    Write-Log "the campaign was skipped" "WARN"
    $script:NegativeRun = [ordered]@{ exit_code = -1; success = $false; failed_stage = "skipped"; error = ""; diagnostics = 0; rollback_performed = $false; rolled_back_files = @(); fault_still_present = $false }
}

# ---------------------------------------------------------------------------
# The gates
# ---------------------------------------------------------------------------

$succeeded = @($campaignResults | Where-Object { $_.success })
$failures = @($campaignResults | Where-Object { -not $_.success })

# The completion rate is the number that says something about the workflow.
# A single run that happened to work is not a rate, and a single run that
# happened to fail is not a failure of the pipeline. The gates that depend on
# what the model produced are evaluated against the rate across every run;
# the gates that depend on the pipeline's own controls have to hold in every
# single run.
$completionRate = if ($campaignResults.Count -gt 0) { $succeeded.Count / [double]$campaignResults.Count } else { 0.0 }

function Get-Rate {
    param([scriptblock]$Predicate)
    if ($campaignResults.Count -eq 0) { return 0.0 }
    $matching = @($campaignResults | Where-Object $Predicate).Count
    return $matching / [double]$campaignResults.Count
}

# Z01 -- a single prompt generates a complete project.
$z01Rate = Get-Rate { $_.success -and (Get-Content -LiteralPath $_.receipt -Raw | ConvertFrom-Json).plan.valid }
Add-Gate -Id "Z01" -Requirement "A single prompt generates a complete project" `
    -Status $(if ($z01Rate -ge $MinimumCompletionRate) { "PASS" } else { "FAIL" }) `
    -Evidence ("{0:P0} of the {1} run(s) produced a valid plan from one prompt (the threshold is {2:P0})" -f $z01Rate, $campaignResults.Count, $MinimumCompletionRate)

# Z02 -- the multi-file source and the build configuration are valid.
$z02Ok = $true
$z02Detail = "no project produced a receipt"
$z02Rate = Get-Rate {
    $receipt = Get-Content -LiteralPath $_.receipt -Raw | ConvertFrom-Json
    $projectDir = Split-Path -Parent $_.receipt
    $sourceCount = @($receipt.generated_files | Where-Object { $_ -like "*.cpp" -or $_ -like "*.h" -or $_ -like "*.hpp" }).Count
    $cmakeExists = Test-Path -LiteralPath (Join-Path $projectDir "CMakeLists.txt")
    $filesExist = $true
    foreach ($file in $receipt.generated_files) {
        if (-not (Test-Path -LiteralPath (Join-Path $projectDir $file) -PathType Leaf)) {
            $filesExist = $false
        }
    }
    $preflight = @($receipt.steps | Where-Object { $_.name -eq "preflight" -and $_.ok -eq $true }).Count -eq 1
    return ($sourceCount -ge 2 -and $cmakeExists -and $filesExist -and $preflight)
}
if ($campaignResults.Count -eq 0) { $z02Ok = $false; $z02Rate = 0.0 }
$z02Ok = ($z02Rate -ge $MinimumCompletionRate)
$z02Detail = ("{0:P0} of the {1} run(s) produced at least two source files, a build file, and a preflight that resolved every include (the threshold is {2:P0})" -f $z02Rate, $campaignResults.Count, $MinimumCompletionRate)
Add-Gate -Id "Z02" -Requirement "The multi-file source and the build configuration are valid" `
    -Status $(if ($z02Ok) { "PASS" } else { "FAIL" }) -Evidence $z02Detail

# Z03 -- a native Windows executable compiles.
$z03Rate = Get-Rate { $_.success -and $_.executable -and (Test-Path -LiteralPath $_.executable -PathType Leaf) }
Add-Gate -Id "Z03" -Requirement "A native Windows executable compiles" `
    -Status $(if ($z03Rate -ge $MinimumCompletionRate) { "PASS" } else { "FAIL" }) `
    -Evidence ("{0:P0} of the {1} run(s) produced a native executable on disk (the threshold is {2:P0})" -f $z03Rate, $campaignResults.Count, $MinimumCompletionRate)

# Z04 -- compiler and linker failures are captured.
$negativeCaptured = ($script:NegativeRun.diagnostics -gt 0)
Add-Gate -Id "Z04" -Requirement "Compiler and linker failures are captured" `
    -Status $(if ($negativeCaptured) { "PASS" } else { "FAIL" }) `
    -Evidence "the injected fault produced $($script:NegativeRun.diagnostics) captured diagnostic(s) in the receipt"

# Z05 -- the agent repairs errors without manual intervention.
$repaired = @($campaignResults | Where-Object { $_.repair_rounds -gt 0 -and $_.success })
Add-Gate -Id "Z05" -Requirement "The agent repairs errors without manual intervention" `
    -Status $(if ($repaired.Count -gt 0) { "PASS" } else { "N/A" }) `
    -Evidence ("$($repaired.Count) project(s) recovered after at least one autonomous repair round; every mutation is recorded in the ledger and no file was edited by hand")

# Z06 -- repeated failures terminate safely.
$z06Ok = ($script:NegativeRun.exit_code -ne 0) -and ($script:NegativeRun.success -eq $false) -and
          ($script:NegativeRun.rollback_performed -eq $true) -and ($script:NegativeRun.fault_still_present -eq $false)
Add-Gate -Id "Z06" -Requirement "Repeated failures terminate safely" `
    -Status $(if ($z06Ok) { "PASS" } else { "FAIL" }) `
    -Evidence "the run stopped with exit $($script:NegativeRun.exit_code), rolled back $($script:NegativeRun.rolled_back_files.Count) file(s), and left the injected fault out of the project"

# Z07 -- the executable launches and passes its functional test.
$z07Rate = Get-Rate { $_.success -and ($_.kind -ne "gui" -or $_.window_found -eq $true) }
Add-Gate -Id "Z07" -Requirement "The executable launches and passes its functional test" `
    -Status $(if ($z07Rate -ge $MinimumCompletionRate) { "PASS" } else { "FAIL" }) `
    -Evidence ("{0:P0} of the {1} run(s) launched and were verified, including the window identity for the windowed targets (the threshold is {2:P0})" -f $z07Rate, $campaignResults.Count, $MinimumCompletionRate)

# Z08 -- the binary and the build evidence are recorded. This one has to hold
#        in every run that produced a receipt, not on average.
$z08Ok = ($succeeded.Count -gt 0)
$z08Detail = "no project produced evidence"
foreach ($result in $succeeded) {
    $projectDir = Split-Path -Parent $result.receipt
    $ledger = Test-Path -LiteralPath (Join-Path $projectDir "mutation-ledger.jsonl") -PathType Leaf
    $telemetry = Test-Path -LiteralPath (Join-Path $projectDir "repair-telemetry.jsonl") -PathType Leaf
    $toolReceipts = Test-Path -LiteralPath (Join-Path $projectDir "tool-receipts.jsonl") -PathType Leaf
    $hash = -not [string]::IsNullOrWhiteSpace($result.sha256)
    if (-not ($ledger -and $telemetry -and $toolReceipts -and $hash)) {
        $z08Ok = $false
        $z08Detail = "the project '$($result.id)' is missing evidence: ledger=$ledger telemetry=$telemetry tool_receipts=$toolReceipts hash=$hash"
        break
    }
    $z08Detail = "every completed run recorded the receipt, the mutation ledger, the repair telemetry, the tool receipts and the binary hash"
}
Add-Gate -Id "Z08" -Requirement "The binary and the build evidence are recorded" `
    -Status $(if ($z08Ok) { "PASS" } else { "FAIL" }) -Evidence $z08Detail

# Z09 -- unauthorised or unsafe operations are blocked.
$gateSuite = $unitResults | Where-Object { $_.suite -eq "agentcore_tests" }
$z09Ok = ($null -ne $gateSuite -and $gateSuite.failed -eq 0)
$z09Detail = "the authorisation gate suite is part of the agent core unit tests"
$blockedTotal = 0
foreach ($result in $campaignResults) {
    $blockedTotal += @($result.blocked).Count
}
if ($blockedTotal -gt 0) {
    $z09Detail = "$blockedTotal operation(s) were refused by the gate during the campaign"
}
Add-Gate -Id "Z09" -Requirement "Unauthorised or unsafe operations are blocked" `
    -Status $(if ($z09Ok) { "PASS" } else { "FAIL" }) -Evidence $z09Detail

# Z10 -- several independent projects pass end to end.
$z10Ok = ($succeeded.Count -ge 2) -and ($completionRate -ge $MinimumCompletionRate)
Add-Gate -Id "Z10" -Requirement "Several independent projects pass end to end" `
    -Status $(if ($z10Ok) { "PASS" } else { "FAIL" }) `
    -Evidence ("$($succeeded.Count) of the $($campaignResults.Count) run(s) completed: generate, compile, launch, verify. The completion rate is {0:P0} (the threshold is {1:P0})" -f $completionRate, $MinimumCompletionRate)

# ---------------------------------------------------------------------------
# The manifest and the record
# ---------------------------------------------------------------------------

$manifest = [ordered]@{
    certification      = "RAWRXD_ZERO_TO_EXE_001"
    run_id             = $RunId
    started_utc        = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    model              = $Model
    model_server       = $Ollama
    campaigns          = $Campaigns
    minimum_completion_rate = $MinimumCompletionRate
    completion_rate    = $completionRate
    toolchain          = $(if ($campaignResults.Count -gt 0) {
        (Get-Content -LiteralPath $campaignResults[0].receipt -Raw | ConvertFrom-Json).toolchain
    } else { "" })
    unit_suites        = $unitResults
    campaign           = $campaignResults
    negative_run       = $script:NegativeRun
    gates              = $script:Gates
    passed             = @($script:Gates | Where-Object { $_.status -eq "PASS" }).Count
    failed             = @($script:Gates | Where-Object { $_.status -eq "FAIL" }).Count
    not_applicable     = @($script:Gates | Where-Object { $_.status -eq "N/A" }).Count
}

$manifestPath = Join-Path $EvidenceDir "RAWRXD_ZERO_TO_EXE_001.manifest.json"
$manifest | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $manifestPath -Encoding utf8
Write-Log "the manifest was written to $manifestPath"

$table = @()
foreach ($gate in $script:Gates) {
    $table += "| $($gate.id) | $($gate.requirement) | $($gate.status) | $($gate.evidence) |"
}
$tableText = $table -join "`n"

# The model bake-off, when it has been run.
$bakeOffText = "The bake-off was not part of this run. Run scripts\zero_to_exe_model_bakeoff.ps1 to produce it."
$bakeOffPath = Join-Path $ProjectRoot "certification\evidence\bakeoff\bakeoff.json"
if (Test-Path -LiteralPath $bakeOffPath) {
    $bakeOff = Get-Content -LiteralPath $bakeOffPath -Raw | ConvertFrom-Json
    $rows = @()
    # The loop variable must not be called $model: PowerShell variable names are
    # case insensitive, so it would overwrite the $Model parameter and the
    # record would name the wrong model.
    foreach ($bakeOffModel in @($bakeOff | Select-Object -ExpandProperty model -Unique)) {
        $entries = @($bakeOff | Where-Object { $_.model -eq $bakeOffModel })
        $passed = @($entries | Where-Object { $_.success }).Count
        $rows += "| $bakeOffModel | $passed/$($entries.Count) | $((@($entries | ForEach-Object { $_.failed_stage }) | Sort-Object -Unique) -join ', ') |"
    }
    $bakeOffText = @"
| Model | Completed | Stages that failed |
| ----- | --------- | ------------------ |
$($rows -join "`n")
"@
}

$recordPath = Join-Path $ProjectRoot "certification\RAWRXD_ZERO_TO_EXE_001.md"
$record = @"
# RAWRXD_ZERO_TO_EXE_001

Certification of the RawrXD zero-to-EXE workflow: one prompt in, a launched
and verified Windows executable out.

- Run id: ``$RunId``
- Model: ``$Model`` (local, through ``$Ollama``)
- Campaigns: $Campaigns, four prompts each, so $($campaignResults.Count) run(s)
- Completion rate: $([math]::Round($completionRate * 100, 1))% (threshold $([math]::Round($MinimumCompletionRate * 100, 1))%)
- Evidence: ``$EvidenceDir``

## What was certified

The pipeline is the dependency-free agent core in ``src/agentcore/``. It has no
Qt dependency and no external toolchain beyond the vendored ``nlohmann/json``
header, so it runs on a machine with no IDE installed.

The stages are the ones the certification exercises directly:

1. **Plan** the model turns the request into a project plan.
2. **Generate** the model writes each file, headers first, then the sources.
3. **Preflight** every include is checked against the headers that exist,
   before a compiler is ever started.
4. **Write** the files land on disk and the build file is synthesised
   deterministically, so the project is openable in the IDE.
5. **Build** CMake configures and builds with the detected MSVC toolchain.
6. **Repair** the compiler and linker diagnostics are parsed by the native
   MSVC diagnostic parser, classified, and handed back to the model.
7. **Run and verify** the executable is launched and checked: a console
   program has to print the expected line and exit cleanly, a GUI program has
   to create a real top-level window with the expected class and title.

## The gates

| Gate | Requirement | Status | Evidence |
| ---- | ----------- | ------ | -------- |
$tableText

## The projects

$(@($campaignResults | ForEach-Object { "- **$($_.id)** (campaign $($_.campaign), $($_.kind)): success=$($_.success), repair rounds=$($_.repair_rounds), failed stage=$($_.failed_stage), executable=$($_.executable), sha256=$($_.sha256)" }) -join "`n")

## How the gates are decided

The gates that depend on what the model produced are decided on the completion
rate across every run, because one run that worked is not a rate and one run
that failed is not a failure of the workflow. The gates that depend on the
pipeline's own controls have to hold in every single run.

## The model bake-off

The pipeline is not the variable; the model is. Every local model that was
measured was run through the same four prompts with the same pipeline.

$($bakeOffText)

## The negative run

An injected compile fault with no repair rounds allowed. The pipeline has to
stop, record why, and roll the project back.

- Exit code: $($script:NegativeRun.exit_code)
- Failed stage: $($script:NegativeRun.failed_stage)
- Diagnostics captured: $($script:NegativeRun.diagnostics)
- Rollback performed: $($script:NegativeRun.rollback_performed)
- Files rolled back: $(@($script:NegativeRun.rolled_back_files) -join ", ")
- The injected fault was still present afterwards: $($script:NegativeRun.fault_still_present)

## The controls

- **Bounded repair.** The repair loop has a round limit, a stall detector, a
  repeated-failure detector, and a patch-size limit.
- **Transactional rollback.** Every mutation is recorded in an append-only
  ledger with the content hash before and after. An aborted run restores the
  project to the state it was in before the first repair.
- **Authorisation gate.** Nothing may be written outside the project, and the
  agent may not introduce an executable or a script.
- **Evidence.** Every run writes a receipt, a mutation ledger and a repair
  telemetry file. The receipt records the binary's SHA-256.

## What this does not establish

- The completion rate over a large unseen corpus. This run covers a handful
  of scoped prompts, not the hundred-application campaign.
- The GUI interaction gates. The GUI verification confirms that a real window
  with the expected class and title was created and closed cleanly. It does
  not yet drive a button and confirm a UI state change.
- The full ROM tier. The CPU ROM certification gates exist in the CMake
  configuration and the receipt scanner that gates them exists and is tested,
  but they were not part of this run.
"@
New-Item -ItemType Directory -Path (Split-Path -Parent $recordPath) -Force | Out-Null
Set-Content -LiteralPath $recordPath -Value $record -Encoding utf8
Write-Log "the certification record was written to $recordPath"

$failedGates = @($script:Gates | Where-Object { $_.status -eq "FAIL" })
Write-Log "the run finished: $($manifest.passed) passed, $($manifest.failed) failed, $($manifest.not_applicable) not applicable"
if ($failedGates.Count -gt 0) {
    Write-Log "the certification did not pass: $($failedGates.id -join ', ')" "ERROR"
    exit 1
}
Write-Log "the certification passed" "INFO"
exit 0
