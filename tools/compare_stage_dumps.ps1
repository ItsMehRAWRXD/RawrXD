param(
    [Parameter(Mandatory=$true)][string]$ReferenceDir,
    [Parameter(Mandatory=$true)][string]$CandidateDir,
    [Parameter(Mandatory=$true)][string]$ReceiptPath,
    [Parameter(Mandatory=$true)][string]$ReferenceExecutable,
    [Parameter(Mandatory=$true)][string]$CandidateExecutable,
    [Parameter(Mandatory=$true)][string]$ReferenceModel,
    [Parameter(Mandatory=$true)][string]$CandidateModel,
    [Parameter(Mandatory=$true)][string]$Prompt,
    [Parameter(Mandatory=$true)][string]$RunId,
    [double]$Tolerance = 1.0e-5
)

$ErrorActionPreference = 'Stop'

function Write-FailureReceipt([string]$message) {
    $failure = [ordered]@{
        receipt = 'REAPSELF_STAGE_DIVERGENCE'
        verdict = 'INPUT_REJECTED'
        fail_closed = $true
        error = $message
        run_id = $RunId
        prompt = $Prompt
        tolerance = $Tolerance
        reference_model = $ReferenceModel
        candidate_model = $CandidateModel
    }
    $parent = Split-Path -Parent $ReceiptPath
    if ($parent) { New-Item -ItemType Directory -Force -Path $parent | Out-Null }
    $failure | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ReceiptPath -Encoding UTF8
}

try {
if ($Tolerance -lt 0 -or [double]::IsNaN($Tolerance) -or [double]::IsInfinity($Tolerance)) {
    throw "Tolerance must be finite and non-negative: $Tolerance"
}
if ([string]::IsNullOrWhiteSpace($RunId) -or [string]::IsNullOrWhiteSpace($Prompt)) {
    throw 'RunId and Prompt must be non-empty'
}

function Get-StageFile([string]$dir, [string]$stage) {
    $files = @(Get-ChildItem -LiteralPath $dir -Filter "deep2_${stage}_*.bin" | Sort-Object Name)
    if ($files.Count -eq 0) { throw "Missing stage dump: $stage in $dir" }
    if ($files.Count -ne 1) { throw "Ambiguous stage dump: $stage in $dir ($($files.Count) matches)" }
    $manifest = [IO.Path]::ChangeExtension($files[0].FullName, '.manifest.txt')
    if (-not (Test-Path -LiteralPath $manifest)) { throw "Missing manifest for $($files[0].Name)" }
    $text = Get-Content -LiteralPath $manifest -Raw
    if (-not (@($text -split "`r?`n") -contains "stage=$stage")) { throw "Manifest stage mismatch: $manifest" }
    return $files[0]
}

function Compare-Stage([string]$stage) {
    $rf = Get-StageFile $ReferenceDir $stage
    $cf = Get-StageFile $CandidateDir $stage
    $rb = [IO.File]::ReadAllBytes($rf.FullName)
    $cb = [IO.File]::ReadAllBytes($cf.FullName)
    if (($rb.Length % 4) -ne 0 -or ($cb.Length % 4) -ne 0 -or $rb.Length -ne $cb.Length) {
        throw "Size mismatch at ${stage}: reference=$($rb.Length) candidate=$($cb.Length)"
    }
    $n = $rb.Length / 4
    if ($n -le 0) { throw "Empty stage dump: $stage" }
    $max = 0.0; $sum = 0.0; $first = -1; $nonfinite = 0
    for ($i = 0; $i -lt $n; $i++) {
        $rv = [BitConverter]::ToSingle($rb, $i * 4)
        $cv = [BitConverter]::ToSingle($cb, $i * 4)
        if ([float]::IsNaN($rv) -or [float]::IsInfinity($rv) -or [float]::IsNaN($cv) -or [float]::IsInfinity($cv)) { $nonfinite++ }
        $d = [Math]::Abs([double]$rv - [double]$cv)
        if ($d -gt $max) { $max = $d }
        if ($first -lt 0 -and $d -gt $Tolerance) { $first = $i }
        $sum += $d * $d
    }
    [pscustomobject]@{ stage=$stage; elements=$n; first_divergence=$first; max_abs=$max; rmse=[Math]::Sqrt($sum / $n); nonfinite_pairs=$nonfinite; pass=(($first -lt 0) -and ($nonfinite -eq 0) -and ($n -gt 0)) }
}

$stages = @('PROMPT_EMBED','ATTN_NORM_0','Q_PRE_ROPE_0','K_PRE_ROPE_0','V_0','Q_POST_ROPE_0','K_POST_ROPE_0','ATTN_PRE_O_0','FFN_INP_0','FFN_NORM_0')
$results = @($stages | ForEach-Object { Compare-Stage $_ })
$first = $results | Where-Object { -not $_.pass } | Select-Object -First 1
$receipt = [ordered]@{
    receipt = 'REAPSELF_STAGE_DIVERGENCE'
    reference_dir = (Resolve-Path $ReferenceDir).Path
    candidate_dir = (Resolve-Path $CandidateDir).Path
    reference_executable = (Resolve-Path $ReferenceExecutable).Path
    candidate_executable = (Resolve-Path $CandidateExecutable).Path
    reference_executable_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $ReferenceExecutable).Hash
    candidate_executable_sha256 = (Get-FileHash -Algorithm SHA256 -LiteralPath $CandidateExecutable).Hash
    tolerance = $Tolerance
    stages = $results
    first_divergent_stage = if ($first) { $first.stage } else { $null }
    verdict = if ($first) { 'DIVERGENCE_FOUND' } else { 'NO_DIVERGENCE_IN_SELECTED_STAGES' }
    fail_closed = $true
}
$receipt | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $ReceiptPath -Encoding UTF8
$results | Format-Table -AutoSize | Out-String | Write-Host
Write-Output "FIRST_DIVERGENT_STAGE=$($receipt.first_divergent_stage)"
Write-Output "RECEIPT=$ReceiptPath"
if ($first) { exit 1 } else { exit 0 }
}
catch {
    Write-FailureReceipt $_.Exception.Message
    Write-Error $_
    exit 2
}
