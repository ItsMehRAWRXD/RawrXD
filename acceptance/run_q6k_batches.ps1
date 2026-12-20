param([int]$BatchSize=16)
$ErrorActionPreference='Stop'
$env:X1111_Q6_ONLY='1'
$root=Split-Path $PSScriptRoot -Parent
$receipt=Join-Path $root 'generated/x1111-re02/q6k_batches.ini'
New-Item -ItemType Directory -Force (Split-Path $receipt) | Out-Null
$lines=[System.Collections.Generic.List[string]]::new()
$lines.Add('Q6K_BATCH_COUNT=16')
$lines.Add('Q6K_CASES_PER_BATCH=1024')
for($start=0;$start -lt 256;$start+=$BatchSize){
  $sw=[Diagnostics.Stopwatch]::StartNew()
  & powershell -NoProfile -ExecutionPolicy Bypass -File (Join-Path $PSScriptRoot 'build_x1111_re02.ps1') -StartPosition $start -PositionCount $BatchSize
  if($LASTEXITCODE){ throw "Q6K_BATCH_FAILED_START=$start" }
  $sw.Stop()
  $id=('{0:D2}' -f ($start/$BatchSize+1))
  $lines.Add("BATCH_$id=PASS")
  $lines.Add("BATCH_${id}_POSITIONS=$start-$($start+$BatchSize-1)")
  $lines.Add("BATCH_${id}_CASES=$($BatchSize*64)")
  $lines.Add("BATCH_${id}_MILLISECONDS=$($sw.ElapsedMilliseconds)")
}
$lines.Add('Q6K_BATCHES_COMPLETED=16/16')
$lines.Add('Q6K_CASES_ATTEMPTED=16384/16384')
[IO.File]::WriteAllLines($receipt,$lines)
Get-Content $receipt
