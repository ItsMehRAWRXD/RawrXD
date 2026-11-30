$models = @("gpt-oss:20b","deepseek-coder-v2:16b","qwen3:8b","nemotron-3.5-lightning:30b")
$obj = "Build a REAL Win32 system monitor sysmon.cpp using GetSystemTimes GlobalMemoryStatusEx GetDiskFreeSpaceExW EnumDisplayDevicesW a GUI window and 1s timer use the build tool to produce sysmon.exe"
$idx = 0
$results = @()
foreach ($m in $models) {
  for ($r = 1; $r -le 3; $r++) {
    $idx++
    $ws = "F:\rawrxd\_camp$idx"
    if (Test-Path $ws) { Remove-Item -Recurse -Force $ws }
    $log = "F:\rawrxd\_bb_build\camp$idx.txt"
    & F:\rawrxd\_bb_build\rawr_iso.exe --workspace $ws --model $m --objective $obj --max-turns 14 *> $log
    $res = (Get-Content $log | Select-String "RESULT=" | Select-Object -Last 1).Line
    $row = "RUN $idx model=$m run=$r => $res"
    Write-Output $row
    $results += $row
  }
}
$results | Set-Content F:\rawrxd\_bb_build\campaign_results.txt
Write-Output "CAMPAIGN_DONE"
