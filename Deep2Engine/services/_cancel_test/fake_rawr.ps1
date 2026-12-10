param([Parameter(ValueFromRemainingArguments=$true)][string[]]$Args)
if ($Args -contains 'quick') { Start-Sleep -Milliseconds 150 } else { Start-Sleep -Seconds 30 }
Write-Output '[fake] diagnostic'
Write-Output 'OK'
