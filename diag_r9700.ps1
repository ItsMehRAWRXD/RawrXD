$since = (Get-Date).AddHours(-6)
$events = Get-WinEvent -FilterHashtable @{LogName='System'; StartTime=$since} -ErrorAction SilentlyContinue
$filtered = $events | Where-Object { 
    $_.ProviderName -match 'Display|AMD|amdkmdag|DxgKrnl|WHEA' -or $_.Id -eq 4101 
} | Select-Object -First 30 TimeCreated, Id, ProviderName, Message
$filtered | Format-List
if ($filtered.Count -eq 0) { Write-Host "No matching events found in last 6 hours" }

Write-Host "`n=== LiveKernelReports ==="
Get-ChildItem C:\Windows\LiveKernelReports -Recurse -Filter *.dmp -ErrorAction SilentlyContinue | Sort-Object LastWriteTime -Descending | Select-Object -First 10 FullName, Length, LastWriteTime
