$ErrorActionPreference = "Stop"

# Quick scan of just F:\rawrxd and F:\OllamaModels for Kimi-K2 GGUF files
$searchRoots = @(
    "F:\rawrxd",
    "F:\OllamaModels",
    "F:\llama.cpp-ref"
)

foreach ($root in $searchRoots) {
    if (-not (Test-Path $root)) {
        Write-Host "NOT FOUND: $root" -ForegroundColor Yellow
        continue
    }
    Write-Host "Searching $root..." -ForegroundColor Cyan
    Get-ChildItem -Path $root -Recurse -File -Filter "*.gguf" -ErrorAction SilentlyContinue |
        Where-Object { $_.Name -match 'kimi|k2|0905' } |
        Select-Object FullName, Length | ForEach-Object {
            $gb = [math]::Round($_.Length / 1GB, 2)
            Write-Host "  $($_.FullName) - $($gb) GB" -ForegroundColor Green
        }
}

Write-Host "`nScan complete." -ForegroundColor Cyan