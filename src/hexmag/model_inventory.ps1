$ErrorActionPreference = "SilentlyContinue"

$ROOTS = @(
    "F:\rawrxd\models",
    "F:\ollamamodels",
    "G:\ColibriModels",
    "G:\RawrXD-Recovery-Backup",
    "F:\rawrxd\deep2-reconciliation\upstream\llama.cpp\models"
)

$EXTENSIONS = @(".gguf", ".safetensors", ".bin", ".pt", ".model")
$OUTPUT = "F:\rawrxd\acceptance\gd_inventory.json"

$inventory = New-Object System.Collections.Generic.List[PSObject]
$totalBytes = 0
$fileCount = 0

foreach ($root in $ROOTS) {
    if (-not (Test-Path $root)) {
        Write-Host "SKIP (missing): $root"
        continue
    }
    Write-Host "SCANNING: $root"
    $files = Get-ChildItem -Path $root -Recurse -File -ErrorAction SilentlyContinue |
        Where-Object { $EXTENSIONS -contains $_.Extension.ToLower() }

    foreach ($f in $files) {
        try {
            $size = $f.Length
        } catch {
            continue
        }

        $totalBytes += $size
        $fileCount++

        Write-Host ("{0:N0}`t{1}" -f $size, $f.FullName)

        $entry = @{
            Path = $f.FullName
            Root = $root
            Name = $f.Name
            Size = $size
            Suffix = $f.Extension.ToLower()
        }
        $inventory.Add($entry)
    }
}

$sorted = $inventory | Sort-Object -Property Size -Descending

$tb = [double]$totalBytes / 1TB
Write-Host ""
Write-Host "=== MODEL INVENTORY SUMMARY ==="
Write-Host "Roots scanned: $($ROOTS.Count)"
Write-Host "Total files: $fileCount"
Write-Host "Total bytes: $totalBytes  (~{0:F2} TB)" -f $tb

$report = @{
    Generated = "2026-12-18T13:00:00Z"
    Roots = $ROOTS
    TotalFiles = $fileCount
    TotalBytes = $totalBytes
    Inventory = $sorted
}

$report | ConvertTo-Json -Depth 5 | Out-File $OUTPUT -Encoding UTF8
Write-Host ""
Write-Host "Written: $OUTPUT"