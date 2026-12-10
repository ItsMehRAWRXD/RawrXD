$ErrorActionPreference = "Stop"

Write-Host "=== Kimi-K2 GGUF Scanner ===" -ForegroundColor Cyan

$drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null -or (Test-Path $_.Root) }
Write-Host "Found drives: $($drives.Name -join ', ')" -ForegroundColor Cyan

$hits = @()
foreach ($d in $drives) {
    Get-ChildItem -LiteralPath $d.Root -Recurse -File -Filter "*.gguf" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'kimi|k2|0905' } |
        Select-Object FullName, Length | ForEach-Object { $hits += $_ }
}

if ($hits.Count -eq 0) {
    Write-Host "NO Kimi-K2 GGUF files found on any mounted drive." -ForegroundColor Yellow
} else {
    Write-Host "Found $($hits.Count) Kimi-K2 GGUF file(s):" -ForegroundColor Green
    $hits | Sort-Object FullName | ForEach-Object {
        $gb = [math]::Round($_.Length / 1GB, 2)
        Write-Host "  $($_.FullName) - $($gb) GB" -ForegroundColor Green
    }
}