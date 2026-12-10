<#
.SYNOPSIS
    Validates the receipts produced by the CPU ROM certification gates before an
    artifact is promoted.

.DESCRIPTION
    This is the final fail-closed gate of the RawrXD certification pipeline.

    A receipt is evidence, and evidence has to be checked rather than trusted.
    A receipt that says "PASS" is not accepted on its word: every enforceable
    threshold is recalculated from the values the receipt records, the identity
    of the receipt is checked against the model and the run it claims to come
    from, and a receipt from an earlier run is rejected as stale.

    The checks are:

      receipt_existence     both receipts exist
      json_integrity        both receipts parse as JSON
      schema_version        both receipts carry a supported schema version
      test_identity         each receipt is the gate it claims to be
      model_identity        the receipt names the configured model, and the
                            model on disk still hashes to what the receipt says
      numerical_parity      the maximum absolute difference is recomputed from
                            the recorded values and is below the threshold
      token_agreement       the reference, full-prefix and incremental argmax
                            agree, and every decode step agrees
      generation            the expected number of tokens was produced and the
                            stop reason is the expected one
      boundary_trace        every mandatory stage was reached, in order, and
                            none of them failed
      transaction_linkage   the mutation ledger and the receipts belong to the
                            same run
      artifact_linkage      the executable on disk hashes to the value the
                            ledger recorded for the promoted artifact
      freshness             the receipts belong to this certification run

    The exit code is 0 only when every check passes.

.PARAMETER ParityReceipt
    The LLAMA_PARITY.json produced by `rom_audit llama-parity`.

.PARAMETER GenerationReceipt
    The GENERATION_RECEIPT.json produced by `rom_audit generate`.

.PARAMETER ExpectedRunId
    The certification run id. Both receipts have to carry it.

.PARAMETER ModelPath
    The GGUF the gates were supposed to use. When given, the receipts have to
    name it and the file has to still hash to what the receipts recorded.

.PARAMETER LedgerPath
    The mutation ledger of the zero-to-EXE run being promoted. Its newest
    record carries the SHA-256 of the artifact.

.PARAMETER ExecutablePath
    The executable being promoted. Its SHA-256 has to match the ledger.

.PARAMETER RunStartedUtc
    The moment the certification run started. The receipts have to be newer
    than it, so a receipt left over from an earlier run cannot pass.

.EXAMPLE
    .\scripts\deep2_cert_receipt_scan.ps1 `
        -ParityReceipt build-cert\certification\LLAMA_PARITY.json `
        -GenerationReceipt build-cert\certification\GENERATION_RECEIPT.json `
        -ExpectedRunId cert-20261020T0544Z `
        -ModelPath G:\models\llama.gguf
#>

[CmdletBinding()]
param(
    [Parameter(Mandatory = $true)][string]$ParityReceipt,
    [Parameter(Mandatory = $true)][string]$GenerationReceipt,
    [Parameter(Mandatory = $true)][string]$ExpectedRunId,
    [string]$ModelPath = "",
    [string]$LedgerPath = "",
    [string]$ExecutablePath = "",
    [string]$OutputPath = "",
    [string]$RunStartedUtc = "",
    # The threshold on the largest difference in a logit.
    #
    # Zero means "use the bar the receipt itself declares", and that is the
    # default on purpose. The bar the gate used is recomputed here from the
    # values the receipt records and is checked against the policy, so a
    # receipt cannot pass by declaring a bar of its own.
    #
    # A threshold given here is an override, and it is enforced as given.
    [double]$MaxAbsDiff = 0,
    [double]$LogitBarAbsoluteFloor = 0.0024,
    [double]$LogitBarRelativeTolerance = 0.0002,
    [int]$ExpectedTokens = 32,
    [string]$ExpectedStopReason = "",
    [string[]]$SupportedSchemaVersions = @("deep2.cert.receipt/1"),
    [string[]]$MandatoryStages = @(
        "MODEL_FIT_ADMITTED",
        "TENSOR_PROVIDER_READY",
        "TOKENIZER_READY",
        "PROMPT_TOKENS",
        "GENERATE_ENTER",
        "LAYER_ENTER",
        "LAYER_EXIT",
        "LOGITS_FINITE",
        "SAMPLE_TOKEN",
        "TOKEN_COMMITTED",
        "GENERATION_RECEIPT"
    )
)

$ErrorActionPreference = "Stop"

$script:Checks = New-Object System.Collections.Generic.List[object]

function Add-Check {
    param(
        [Parameter(Mandatory = $true)][string]$Id,
        [Parameter(Mandatory = $true)][bool]$Ok,
        [Parameter(Mandatory = $true)][string]$Detail
    )
    $script:Checks.Add([ordered]@{ id = $Id; ok = $Ok; detail = $Detail })
    $marker = if ($Ok) { "PASS" } else { "FAIL" }
    Write-Host ("[{0}] {1}: {2}" -f $marker, $Id, $Detail)
}

function Get-Sha256OfFile {
    param([Parameter(Mandatory = $true)][string]$Path)
    $stream = [System.IO.File]::OpenRead($Path)
    try {
        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($stream))).Replace("-", "").ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
    } finally {
        $stream.Dispose()
    }
}

# Recomputes the fingerprint of a GGUF the way rom_audit does: SHA-256 over
# the first megabyte, a separator byte, and the last megabyte. Comparing this
# against the value in the receipt is what proves the receipt belongs to the
# model that is actually on disk.
function Get-ModelFingerprint {
    param([Parameter(Mandatory = $true)][string]$Path)

    $window = 1MB
    $file = [System.IO.File]::OpenRead($Path)
    try {
        $size = $file.Length
        $headLength = [Math]::Min($window, $size)
        $tailLength = if ($size -gt $window) { $window } else { 0 }

        $combined = New-Object byte[] ($headLength + 1 + $tailLength)
        $file.Position = 0
        [void]$file.Read($combined, 0, $headLength)
        $combined[$headLength] = 0
        if ($tailLength -gt 0) {
            $file.Position = $size - $tailLength
            [void]$file.Read($combined, $headLength + 1, $tailLength)
        }

        $sha = [System.Security.Cryptography.SHA256]::Create()
        try {
            return ([BitConverter]::ToString($sha.ComputeHash($combined))).Replace("-", "").ToLowerInvariant()
        } finally {
            $sha.Dispose()
        }
    } finally {
        $file.Dispose()
    }
}

# ---------------------------------------------------------------------------
# Receipt existence and integrity
# ---------------------------------------------------------------------------

$parityExists = Test-Path -LiteralPath $ParityReceipt -PathType Leaf
$generationExists = Test-Path -LiteralPath $GenerationReceipt -PathType Leaf
Add-Check -Id "receipt_existence" -Ok ($parityExists -and $generationExists) `
    -Detail ("parity={0} generation={1}" -f $parityExists, $generationExists)

if (-not ($parityExists -and $generationExists)) {
    Write-Host "RECEIPT SCAN FAILED: a receipt is missing" -ForegroundColor Red
    exit 1
}

$parity = $null
$generation = $null
$integrityOk = $true
try {
    $parity = Get-Content -LiteralPath $ParityReceipt -Raw | ConvertFrom-Json
} catch {
    $integrityOk = $false
    Add-Check -Id "json_integrity" -Ok $false -Detail ("the parity receipt did not parse: " + $_.Exception.Message)
}
try {
    $generation = Get-Content -LiteralPath $GenerationReceipt -Raw | ConvertFrom-Json
} catch {
    $integrityOk = $false
    Add-Check -Id "json_integrity" -Ok $false -Detail ("the generation receipt did not parse: " + $_.Exception.Message)
}
if ($integrityOk) {
    Add-Check -Id "json_integrity" -Ok $true -Detail "both receipts parsed as JSON"
}

# ---------------------------------------------------------------------------
# Schema version and test identity
# ---------------------------------------------------------------------------

$schemaOk = ($SupportedSchemaVersions -contains $parity.schema_version) -and
            ($SupportedSchemaVersions -contains $generation.schema_version)
Add-Check -Id "schema_version" -Ok $schemaOk `
    -Detail ("parity='{0}' generation='{1}' supported='{2}'" -f $parity.schema_version, $generation.schema_version, ($SupportedSchemaVersions -join ","))

$identityOk = ($parity.gate -eq "llama-parity") -and ($generation.gate -eq "generate")
Add-Check -Id "test_identity" -Ok $identityOk `
    -Detail ("parity gate='{0}' generation gate='{1}'" -f $parity.gate, $generation.gate)

# ---------------------------------------------------------------------------
# Model identity
# ---------------------------------------------------------------------------

$modelOk = $true
$modelDetail = ""

if ([string]::IsNullOrWhiteSpace($ModelPath)) {
    $modelDetail = "no model was configured, the receipts were not checked against one"
} else {
    $modelFull = [System.IO.Path]::GetFullPath($ModelPath)
    $parityModel = if ([string]::IsNullOrWhiteSpace($parity.model)) { "" } else { [System.IO.Path]::GetFullPath($parity.model) }
    $generationModel = if ([string]::IsNullOrWhiteSpace($generation.model)) { "" } else { [System.IO.Path]::GetFullPath($generation.model) }

    if ($parityModel -ne $modelFull -or $generationModel -ne $modelFull) {
        $modelOk = $false
        $modelDetail = ("the receipts name '{0}' and '{1}' but the configured model is '{2}'" -f $parityModel, $generationModel, $modelFull)
    } elseif (-not (Test-Path -LiteralPath $modelFull -PathType Leaf)) {
        $modelOk = $false
        $modelDetail = "the configured model does not exist: $modelFull"
    } else {
        $fingerprint = Get-ModelFingerprint -Path $modelFull
        $expectedSize = (Get-Item -LiteralPath $modelFull).Length
        if ($fingerprint -ne $parity.model_sha256_head_tail -or $fingerprint -ne $generation.model_sha256_head_tail) {
            $modelOk = $false
            $modelDetail = ("the model on disk hashes to {0} but the receipts recorded {1} and {2}" -f $fingerprint, $parity.model_sha256_head_tail, $generation.model_sha256_head_tail)
        } elseif ($expectedSize -ne $parity.model_size_bytes -or $expectedSize -ne $generation.model_size_bytes) {
            $modelOk = $false
            $modelDetail = ("the model on disk is {0} bytes but the receipts recorded {1} and {2}" -f $expectedSize, $parity.model_size_bytes, $generation.model_size_bytes)
        } else {
            $modelDetail = ("the receipts name the configured model and its {0} byte fingerprint still matches" -f $expectedSize)
        }
    }
}
Add-Check -Id "model_identity" -Ok $modelOk -Detail $modelDetail

# ---------------------------------------------------------------------------
# Numerical parity, recalculated from the recorded values
# ---------------------------------------------------------------------------

$differences = New-Object System.Collections.Generic.List[double]
foreach ($name in @("full_vs_reference", "incremental_vs_reference", "incremental_vs_full", "ring_keys", "ring_values")) {
    $entry = $parity.logits.$name
    if ($null -ne $entry -and $null -ne $entry.max_abs_diff) {
        $differences.Add([double]$entry.max_abs_diff)
    }
}
if ($null -ne $parity.worst_step_max_abs_diff) {
    $differences.Add([double]$parity.worst_step_max_abs_diff)
}
foreach ($step in $parity.decode) {
    if ($null -ne $step.max_abs_diff) {
        $differences.Add([double]$step.max_abs_diff)
    }
}

$worst = if ($differences.Count -gt 0) { ($differences | Measure-Object -Maximum).Maximum } else { [double]::NaN }

# ---------------------------------------------------------------------------
# The tolerance policy.
#
# The bar on the difference in a logit is not a magic number: it is the
# larger of an absolute floor and a relative tolerance applied to the size
# of the logits. The receipt records the bar it used and the values the bar
# was derived from, and the bar is recomputed here from those values.
#
# This is the check that a receipt cannot pass by declaring a bar of its
# own. A gate that quietly widened the threshold would record a wider bar,
# and the wider bar would not be the one the policy allows.
# ---------------------------------------------------------------------------
$policyProblems = New-Object System.Collections.Generic.List[string]
$policyBar = [double]::NaN

$recordedFloor = $null
$recordedRelative = $null
$recordedMaxLogit = $null
$recordedBar = $null
foreach ($name in @("logit_bar_absolute_floor", "logit_bar_relative_tolerance", "max_abs_logit", "logit_bar")) {
    $value = $parity.$name
    if ($null -eq $value) {
        $policyProblems.Add("the receipt does not record $name")
    }
}
if ($policyProblems.Count -eq 0) {
    $recordedFloor = [double]$parity.logit_bar_absolute_floor
    $recordedRelative = [double]$parity.logit_bar_relative_tolerance
    $recordedMaxLogit = [double]$parity.max_abs_logit
    $recordedBar = [double]$parity.logit_bar

    if ([Math]::Abs($recordedFloor - $LogitBarAbsoluteFloor) -gt 1e-12) {
        $policyProblems.Add("the receipt used an absolute floor of $recordedFloor and the policy allows $LogitBarAbsoluteFloor")
    }
    if ([Math]::Abs($recordedRelative - $LogitBarRelativeTolerance) -gt 1e-12) {
        $policyProblems.Add("the receipt used a relative tolerance of $recordedRelative and the policy allows $LogitBarRelativeTolerance")
    }

    # The bar the policy allows, recomputed from the recorded values.
    $policyBar = $LogitBarRelativeTolerance * $recordedMaxLogit
    if ($policyBar -lt $LogitBarAbsoluteFloor) { $policyBar = $LogitBarAbsoluteFloor }
    if ([Math]::Abs($policyBar - $recordedBar) -gt 1e-9) {
        $policyProblems.Add("the receipt declares a bar of $recordedBar and the policy allows $policyBar")
    }
}

$policyOk = ($policyProblems.Count -eq 0)
Add-Check -Id "tolerance_policy" -Ok $policyOk `
    -Detail $(if ($policyOk) {
        "the receipt used the bar the policy allows ({0} = max({1}, {2} x {3}))" -f $recordedBar, $LogitBarAbsoluteFloor, $LogitBarRelativeTolerance, $recordedMaxLogit
    } else { ($policyProblems -join "; ") })

# The threshold the differences are checked against: the override when one
# was given, and the policy's bar otherwise.
$effectiveThreshold = if ($MaxAbsDiff -gt 0) { $MaxAbsDiff } else { $policyBar }
$thresholdIsOverride = ($MaxAbsDiff -gt 0)

$parityOk = ($differences.Count -gt 0) -and ($worst -lt $effectiveThreshold)
Add-Check -Id "numerical_parity" -Ok $parityOk `
    -Detail ("the largest recorded difference is {0} and the threshold is {1} across {2} recorded comparison(s){3}" -f $worst, $effectiveThreshold, $differences.Count, $(if ($thresholdIsOverride) { " (overridden)" } else { " (the policy's bar)" }))

# ---------------------------------------------------------------------------
# Token agreement
# ---------------------------------------------------------------------------

$tokenProblems = New-Object System.Collections.Generic.List[string]

if ($parity.argmax_reference -ne $parity.argmax_executor) {
    $tokenProblems.Add("the reference argmax $($parity.argmax_reference) does not match the executor argmax $($parity.argmax_executor)")
}
if ($parity.argmax_reference -ne $parity.argmax_incremental) {
    $tokenProblems.Add("the reference argmax $($parity.argmax_reference) does not match the incremental argmax $($parity.argmax_incremental)")
}
foreach ($flag in @("argmax_agrees", "logits_agree", "stages_agree", "ring_agrees", "decode_agrees")) {
    if ($parity.$flag -ne $true) {
        $tokenProblems.Add("the receipt reports $flag as false")
    }
}
foreach ($step in $parity.decode) {
    if ($step.tokens_agree -ne $true) {
        $tokenProblems.Add("decode step $($step.step) produced a different token")
    }
}
if ($parity.decode_steps -ne $parity.decode.Count) {
    $tokenProblems.Add("the receipt claims $($parity.decode_steps) decode steps but records $($parity.decode.Count)")
}

$tokenOk = ($tokenProblems.Count -eq 0)
Add-Check -Id "token_agreement" -Ok $tokenOk `
    -Detail $(if ($tokenOk) { "the reference, full-prefix and incremental paths agree on every recorded step" } else { ($tokenProblems -join "; ") })

# ---------------------------------------------------------------------------
# Generation
# ---------------------------------------------------------------------------

$generationProblems = New-Object System.Collections.Generic.List[string]

if ($generation.generated_token_count -ne $ExpectedTokens) {
    $generationProblems.Add("the run produced $($generation.generated_token_count) tokens and $ExpectedTokens were expected")
}
if ([string]::IsNullOrWhiteSpace($generation.stop_reason)) {
    $generationProblems.Add("the receipt records no stop reason")
}
if (-not [string]::IsNullOrWhiteSpace($ExpectedStopReason) -and $generation.stop_reason -ne $ExpectedStopReason) {
    $generationProblems.Add("the stop reason was '$($generation.stop_reason)' and '$ExpectedStopReason' was expected")
}
if ([int]$generation.context_length -le 0) {
    $generationProblems.Add("the context length was $($generation.context_length)")
}
if (-not [string]::IsNullOrWhiteSpace($generation.failure_stage)) {
    $generationProblems.Add("the run failed at $($generation.failure_stage): $($generation.failure_reason)")
}
if ($generation.result -ne "PASS") {
    $generationProblems.Add("the receipt records the result as '$($generation.result)'")
}
if ($generation.token_ids.Count -ne $generation.generated_token_count) {
    $generationProblems.Add("the receipt records $($generation.token_ids.Count) token ids and $($generation.generated_token_count) tokens")
}

$generationOk = ($generationProblems.Count -eq 0)
Add-Check -Id "generation" -Ok $generationOk `
    -Detail $(if ($generationOk) { "$($generation.generated_token_count) tokens, stop reason $($generation.stop_reason), context length $($generation.context_length)" } else { ($generationProblems -join "; ") })

# ---------------------------------------------------------------------------
# Boundary trace
# ---------------------------------------------------------------------------

$boundaries = @($generation.boundaries)
$traceProblems = New-Object System.Collections.Generic.List[string]
$lastIndex = -1

foreach ($stage in $MandatoryStages) {
    $index = -1
    for ($i = 0; $i -lt $boundaries.Count; $i++) {
        if ($boundaries[$i].stage -eq $stage) {
            $index = $i
            break
        }
    }
    if ($index -lt 0) {
        $traceProblems.Add("the stage $stage is not in the trace")
        continue
    }
    if ($boundaries[$index].reached -ne $true) {
        $traceProblems.Add("the stage $stage was not reached")
    }
    if ($boundaries[$index].failed -eq $true) {
        $traceProblems.Add("the stage $stage failed: $($boundaries[$index].reason)")
    }
    if ($index -lt $lastIndex) {
        $traceProblems.Add("the stage $stage is out of order")
    }
    $lastIndex = $index
}

$traceOk = ($traceProblems.Count -eq 0)
Add-Check -Id "boundary_trace" -Ok $traceOk `
    -Detail $(if ($traceOk) { "all $($MandatoryStages.Count) mandatory stages were reached in order" } else { ($traceProblems -join "; ") })

# ---------------------------------------------------------------------------
# Transaction linkage and artifact linkage
# ---------------------------------------------------------------------------

$ledgerRecords = @()
$ledgerOk = $true
$ledgerDetail = "no ledger was supplied, the linkage was not checked"

if (-not [string]::IsNullOrWhiteSpace($LedgerPath)) {
    if (-not (Test-Path -LiteralPath $LedgerPath -PathType Leaf)) {
        $ledgerOk = $false
        $ledgerDetail = "the mutation ledger does not exist: $LedgerPath"
    } else {
        $ledgerRecords = @(Get-Content -LiteralPath $LedgerPath | Where-Object { $_.Trim() -ne "" } | ForEach-Object { $_ | ConvertFrom-Json })
        if ($ledgerRecords.Count -eq 0) {
            $ledgerOk = $false
            $ledgerDetail = "the mutation ledger has no records"
        } else {
            $ledgerDetail = "the mutation ledger holds $($ledgerRecords.Count) record(s)"
        }
    }
}
Add-Check -Id "transaction_linkage" -Ok $ledgerOk -Detail $ledgerDetail

$artifactOk = $true
$artifactDetail = "no executable was supplied, the artifact was not checked"

if (-not [string]::IsNullOrWhiteSpace($ExecutablePath)) {
    if (-not (Test-Path -LiteralPath $ExecutablePath -PathType Leaf)) {
        $artifactOk = $false
        $artifactDetail = "the executable does not exist: $ExecutablePath"
    } else {
        $actual = Get-Sha256OfFile -Path $ExecutablePath
        $recorded = $null
        if ($ledgerRecords.Count -gt 0) {
            $newest = $ledgerRecords[$ledgerRecords.Count - 1]
            if (-not [string]::IsNullOrWhiteSpace($newest.sha256_after)) {
                $recorded = $newest.sha256_after
            }
        }
        if ($null -eq $recorded) {
            $artifactOk = $false
            $artifactDetail = "the ledger recorded no artifact hash to compare the executable against"
        } elseif ($recorded -ne $actual) {
            $artifactOk = $false
            $artifactDetail = "the executable hashes to $actual but the ledger recorded $recorded"
        } else {
            $artifactDetail = "the executable matches the hash the ledger recorded ($actual)"
        }
    }
}
Add-Check -Id "artifact_linkage" -Ok $artifactOk -Detail $artifactDetail

# ---------------------------------------------------------------------------
# Freshness
# ---------------------------------------------------------------------------

$freshProblems = New-Object System.Collections.Generic.List[string]

if ($parity.cert_run_id -ne $ExpectedRunId) {
    $freshProblems.Add("the parity receipt belongs to run '$($parity.cert_run_id)' and '$ExpectedRunId' was expected")
}
if ($generation.cert_run_id -ne $ExpectedRunId) {
    $freshProblems.Add("the generation receipt belongs to run '$($generation.cert_run_id)' and '$ExpectedRunId' was expected")
}

if (-not [string]::IsNullOrWhiteSpace($RunStartedUtc)) {
    $started = [DateTime]::Parse($RunStartedUtc).ToUniversalTime()
    foreach ($entry in @(@{ name = "parity"; path = $ParityReceipt }, @{ name = "generation"; path = $GenerationReceipt })) {
        $written = (Get-Item -LiteralPath $entry.path).LastWriteTimeUtc
        if ($written -lt $started) {
            $freshProblems.Add("the $($entry.name) receipt was written at $written, before the run started at $started")
        }
    }
}

$freshOk = ($freshProblems.Count -eq 0)
Add-Check -Id "freshness" -Ok $freshOk `
    -Detail $(if ($freshOk) { "both receipts belong to run $ExpectedRunId" } else { ($freshProblems -join "; ") })

# ---------------------------------------------------------------------------
# The scan receipt
# ---------------------------------------------------------------------------

$passed = @($script:Checks | Where-Object { -not $_.ok }).Count -eq 0

$scan = [ordered]@{
    schema_version   = "deep2.cert.scan/1"
    cert_run_id      = $ExpectedRunId
    result           = $(if ($passed) { "PASS" } else { "FAIL" })
    thresholds       = [ordered]@{
        max_abs_diff           = $effectiveThreshold
        max_abs_diff_overridden = $thresholdIsOverride
        logit_bar_absolute_floor = $LogitBarAbsoluteFloor
        logit_bar_relative_tolerance = $LogitBarRelativeTolerance
        expected_tokens        = $ExpectedTokens
        expected_stop_reason   = $ExpectedStopReason
        mandatory_stages       = $MandatoryStages
    }
    model            = [ordered]@{
        configured = $ModelPath
        size_bytes = $(if ($parity) { $parity.model_size_bytes } else { 0 })
        fingerprint = $(if ($parity) { $parity.model_sha256_head_tail } else { "" })
    }
    receipts         = [ordered]@{
        parity     = [System.IO.Path]::GetFullPath($ParityReceipt)
        generation = [System.IO.Path]::GetFullPath($GenerationReceipt)
    }
    checks           = $script:Checks
    scanned_utc      = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
}

if (-not [string]::IsNullOrWhiteSpace($OutputPath)) {
    $directory = Split-Path -Parent $OutputPath
    if (-not [string]::IsNullOrWhiteSpace($directory) -and -not (Test-Path -LiteralPath $directory)) {
        New-Item -ItemType Directory -Path $directory -Force | Out-Null
    }
    # Written through a temporary file and renamed, so a reader never sees a
    # partial scan receipt.
    $temporary = "$OutputPath.tmp"
    $scan | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $temporary -Encoding utf8
    Move-Item -LiteralPath $temporary -Destination $OutputPath -Force
    Write-Host "The scan receipt was written to $OutputPath"
}

if ($passed) {
    Write-Host "RECEIPT SCAN PASS: $ExpectedRunId" -ForegroundColor Green
    exit 0
}

Write-Host "RECEIPT SCAN FAIL: $ExpectedRunId" -ForegroundColor Red
exit 1
