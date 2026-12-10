@echo off
call "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Auxiliary\Build\vcvars64.bat" >nul 2>&1

echo ==========================================
[1/4] Scanning all drives for Kimi-K2 GGUF shards
==========================================

powershell -NoProfile -ExecutionPolicy Bypass -Command "& {
  \$drives = Get-PSDrive -PSProvider FileSystem | Where-Object { \$_.Used -ne \$null -or (Test-Path \$_.Root) }
  Write-Host 'Found drives: ' (\$drives.Name -join ', ')
  \$hits = @()
  foreach (\$d in \$drives) {
    Get-ChildItem -LiteralPath \$d.Root -Recurse -File -Filter '*.gguf' -ErrorAction SilentlyContinue |
      Where-Object { \$_.Name -match 'kimi|k2|0905' } |
      Select-Object FullName, Length | ForEach-Object { \$hits += \$_ }
  }
  if (\$hits.Count -eq 0) { Write-Host 'NO Kimi-K2 GGUF files found on any mounted drive.' -ForegroundColor Yellow }
  else { \$hits | Format-Table FullName, Length -AutoSize }
}"