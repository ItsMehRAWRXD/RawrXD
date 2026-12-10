<#
.SYNOPSIS
    Measures how many applications each local model delivers, end to end,
    through the real zero-to-EXE pipeline.

.DESCRIPTION
    The pipeline is not the variable; the model is. A model that cannot hold
    a Win32 program in its head produces code that does not compile, and no
    amount of prompt engineering turns that into a working executable.

    This runs the real pipeline against the real local model server and the
    real MSVC toolchain, once per model and prompt, and records the outcome.
    The output is a completion matrix, which is the only kind of number that
    says anything about the autonomous completion rate.

    Nothing here writes to a generated project by hand. Every file in a
    generated project was written by the pipeline.

.PARAMETER Models
    The models to measure. The default is the set of instruct models that are
    present on the machine.

.PARAMETER PromptSet
    "console" for the console prompts, "gui" for the windowed ones, or
    "all" for both.

.PARAMETER OutputDirectory
    Where the evidence goes.

.EXAMPLE
    .\scripts\zero_to_exe_model_bakeoff.ps1 -Models llama3.1:8b,qwen3:8b
#>

[CmdletBinding()]
param(
    [string[]]$Models = @("llama3.1:8b", "qwen3:8b", "gemma3:4b", "granite3.3:8b"),
    [string]$PromptSet = "all",
    [string]$ProjectRoot = "",
    [string]$BuildDir = "",
    [string]$Ollama = "http://127.0.0.1:11434",
    [string]$OutputDirectory = ""
)

$ErrorActionPreference = "Stop"

if ([string]::IsNullOrWhiteSpace($ProjectRoot)) {
    $ProjectRoot = Split-Path -Parent $PSScriptRoot
}

# A comma separated list is accepted as well as a real array, because that is
# how the parameter arrives when the script is run with -File.
$Models = @($Models | ForEach-Object { $_ -split ',' } | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_.Trim() })
if ($Models.Count -eq 0) {
    $Models = @("llama3.1:8b", "qwen3:8b", "gemma3:4b", "granite3.3:8b")
}
if ([string]::IsNullOrWhiteSpace($BuildDir)) {
    $BuildDir = Join-Path $ProjectRoot "build-cert"
}
if ([string]::IsNullOrWhiteSpace($OutputDirectory)) {
    $OutputDirectory = Join-Path $ProjectRoot "certification\evidence\bakeoff"
}
New-Item -ItemType Directory -Path $OutputDirectory -Force | Out-Null

$consolePrompts = @(
    [ordered]@{ id = "greeter"; prompt = "Create a Windows console application named Greeter. It prints exactly the line: RAWRXD GREETING READY and nothing else." },
    [ordered]@{ id = "squares"; prompt = "Create a Windows console application named Squares. It prints the squares of the numbers 1 to 5, one per line, starting with the line: RAWRXD SQUARES 1" }
)
$guiPrompts = @(
    [ordered]@{ id = "notepadlite"; prompt = "Create a native Win32 GUI application named NotepadLite. It creates one top-level window with the window class name 'NotepadLiteWindow' and the window title 'NotepadLite'. The window paints the text 'NotepadLite ready' in its client area and closes when the window is closed." },
    [ordered]@{ id = "ledger"; prompt = "Create a native Win32 GUI application named LedgerViewer. It creates one top-level window with the window class name 'LedgerViewerWindow' and the window title 'Ledger Viewer'. The window paints the text 'Ledger ready' in its client area and closes when the window is closed." }
)

$prompts = @()
if ($PromptSet -eq "console" -or $PromptSet -eq "all") { $prompts += $consolePrompts }
if ($PromptSet -eq "gui" -or $PromptSet -eq "all") { $prompts += $guiPrompts }

$tool = Join-Path $BuildDir "bin\Release\rawrxd_zero_to_exe.exe"
if (-not (Test-Path -LiteralPath $tool)) {
    Write-Host "the zero-to-EXE tool is not built at $tool" -ForegroundColor Red
    exit 1
}

$results = @()

foreach ($model in $Models) {
    $safeModel = ($model -replace '[^A-Za-z0-9_.-]', '_')
    foreach ($project in $prompts) {
        $runDir = Join-Path $OutputDirectory "$safeModel-$($project.id)"
        $receiptPath = Join-Path $runDir "receipt.json"
        New-Item -ItemType Directory -Path $runDir -Force | Out-Null

        Write-Host ("running {0} / {1}" -f $model, $project.id) -ForegroundColor Cyan
        $started = Get-Date
        $output = & $tool --prompt $project.prompt --out $runDir --model $model --ollama $Ollama `
            --receipt $receiptPath --ledger "mutation-ledger.jsonl" --telemetry "repair-telemetry.jsonl" `
            --max-repairs 4 2>&1
        $elapsed = [int]((Get-Date) - $started).TotalSeconds
        $output | Set-Content -LiteralPath (Join-Path $runDir "tool.log")
        $exitCode = $LASTEXITCODE

        $receipt = $null
        if (Test-Path -LiteralPath $receiptPath) {
            $receipt = Get-Content -LiteralPath $receiptPath -Raw | ConvertFrom-Json
        }

        $results += [ordered]@{
            model = $model
            project = $project.id
            kind = $(if ($project.id -in @("notepadlite", "ledger")) { "gui" } else { "console" })
            success = ($null -ne $receipt -and $receipt.success -eq $true)
            failed_stage = $(if ($receipt) { $receipt.failed_stage } else { "no receipt" })
            error = $(if ($receipt) { $receipt.error } else { "" })
            repair_rounds = $(if ($receipt) { $receipt.build.repair_rounds } else { 0 })
            model_calls = $(if ($receipt) { $receipt.model_calls } else { 0 })
            seconds = $elapsed
            exit_code = $exitCode
            receipt = $receiptPath
        }
    }
}

$matrix = @()
foreach ($model in $Models) {
    $row = [ordered]@{ model = $model }
    $succeeded = 0
    foreach ($project in $prompts) {
        $entry = $results | Where-Object { $_.model -eq $model -and $_.project -eq $project.id } | Select-Object -First 1
        $row[$project.id] = $(if ($entry.success) { "PASS" } else { "FAIL" })
        if ($entry.success) { $succeeded++ }
    }
    $row["completed"] = "$succeeded/$($prompts.Count)"
    $matrix += $row
}

Write-Host ""
Write-Host "=== completion matrix ===" -ForegroundColor Cyan
$header = @("model") + @($prompts | ForEach-Object { $_.id }) + @("completed")
Write-Host (($header | ForEach-Object { "{0,-22}" -f $_ }) -join "")
foreach ($row in $matrix) {
    $cells = @($row.model)
    foreach ($project in $prompts) { $cells += $row[$project.id] }
    $cells += $row.completed
    Write-Host (($cells | ForEach-Object { "{0,-22}" -f $_ }) -join "")
}

$results | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath (Join-Path $OutputDirectory "bakeoff.json") -Encoding utf8
Write-Host ""
Write-Host "the detailed results were written to $(Join-Path $OutputDirectory 'bakeoff.json')"
exit 0
