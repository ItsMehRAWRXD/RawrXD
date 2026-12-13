param(
    [Parameter(Mandatory=$true)][string]$Reference,
    [Parameter(Mandatory=$true)][string]$Candidate,
    [double]$AbsTol = 1e-5
)
$a = [IO.File]::ReadAllBytes($Reference)
$b = [IO.File]::ReadAllBytes($Candidate)
if (($a.Length -ne $b.Length) -or (($a.Length % 4) -ne 0)) { throw 'logit dump size mismatch' }
$n = $a.Length / 4
$max = 0.0; $maxIndex = -1; $first = -1; $firstA = 0.0; $firstB = 0.0
$maxA = 0.0; $maxB = 0.0; $sum = 0.0; $refArg = -1; $candArg = -1
$refBest = -[double]::Infinity; $candBest = -[double]::Infinity
for ($i = 0; $i -lt $n; ++$i) {
    $x = [BitConverter]::ToSingle($a, $i * 4)
    $y = [BitConverter]::ToSingle($b, $i * 4)
    if ($x -gt $refBest) { $refBest = $x; $refArg = $i }
    if ($y -gt $candBest) { $candBest = $y; $candArg = $i }
    $d = [Math]::Abs([double]$x - [double]$y)
    $sum += $d * $d
    if (($first -lt 0) -and ($d -gt $AbsTol)) { $first = $i; $firstA = $x; $firstB = $y }
    if ($d -gt $max) { $max = $d; $maxIndex = $i; $maxA = $x; $maxB = $y }
}
"LOGIT_COUNT=$n"
"REFERENCE_ARGMAX=$refArg CANDIDATE_ARGMAX=$candArg"
"FIRST_DIVERGENCE_INDEX=$first FIRST_REFERENCE=$firstA FIRST_CANDIDATE=$firstB ABS_TOL=$AbsTol"
"MAX_ABS=$max MAX_INDEX=$maxIndex MAX_REFERENCE=$maxA MAX_CANDIDATE=$maxB RMSE=$([Math]::Sqrt($sum / $n))"
if (($first -ge 0) -or ($refArg -ne $candArg)) { exit 1 }
exit 0
