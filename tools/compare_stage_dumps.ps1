param(
    [Parameter(Mandatory=$true)][string]$ReferenceDir,
    [Parameter(Mandatory=$true)][string]$CandidateDir,
    [Parameter(Mandatory=$true)][string]$ReceiptPath,
    [double]$Tolerance = 1.0e-5
)

$ErrorActionPreference = 'Stop'

function Get-StageFile([string]$dir, [string]$stage) {
    $file = Get-ChildItem -LiteralPath $dir -Filter "deep2_${stage}_*.bin" |
        Sort-Object Name | Select-Object -First 1
    if (-not $file) { throw "Missing stage dump: $stage in $dir" }
    return $file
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
    [pscustomobject]@{ stage=$stage; elements=$n; first_divergence=$first; max_abs=$max; rmse=[Math]::Sqrt($sum / $n); nonfinite_pairs=$nonfinite; pass=($first -lt 0) }
}

$stages = @('PROMPT_EMBED','ATTN_NORM_0','Q_PRE_ROPE_0','K_PRE_ROPE_0','V_0','Q_POST_ROPE_0','K_POST_ROPE_0','ATTN_PRE_O_0','FFN_INP_0','FFN_NORM_0')
$results = @($stages | ForEach-Object { Compare-Stage $_ })
$first = $results | Where-Object { -not $_.pass } | Select-Object -First 1
$receipt = [ordered]@{
    receipt = 'REAPSELF_STAGE_DIVERGENCE'
    reference_dir = (Resolve-Path $ReferenceDir).Path
    candidate_dir = (Resolve-Path $CandidateDir).Path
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
