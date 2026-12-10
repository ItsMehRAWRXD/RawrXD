$ErrorActionPreference = 'Stop'

Write-Host "=== Kimi-K2 GGUF sweep across all mounted FileSystem drives ===" -ForegroundColor Cyan

$drives = Get-PSDrive -PSProvider FileSystem | Where-Object { $_.Used -ne $null -or (Test-Path $_.Root) }
Write-Host ("Drives: {0}" -f ($drives.Name -join ', ')) -ForegroundColor Cyan

$hits = @()
foreach ($d in $drives) {
    try {
        $files = Get-ChildItem -LiteralPath $d.Root -Recurse -File -Filter '*.gguf' -ErrorAction SilentlyContinue
        foreach ($f in $files) {
            if ($f.Name -match 'kimi|k2|0905') {
                $hits += $f
            }
        }
    } catch {
        Write-Warning ("Scan error for {0}: {1}" -f $d.Root, $_.Exception.Message)
    }
}

if ($hits.Count -eq 0) {
    Write-Host "No Kimi-K2 GGUF files found on any mounted drive." -ForegroundColor Yellow
    exit 0
}

$groups = $hits | Group-Object DirectoryName | Sort-Object Name

Write-Host ("Found {0} GGUF file(s) across {1} directory group(s)." -f $hits.Count, $groups.Count) -ForegroundColor Cyan

foreach ($group in $groups) {
    $files = $group.Group | Sort-Object Name
    $totalGB = [math]::Round((($files | Measure-Object Length -Sum).Sum / 1GB), 2)
    $count = $files.Count

    $firstFile = $files[0].FullName
    $magic = '<unreadable>'
    try {
        $bytes = [System.IO.File]::ReadAllBytes($firstFile)[0..3]
        $magic = [System.Text.Encoding]::ASCII.GetString($bytes)
    } catch {
        $magic = '<read error>'
    }

    if ($count -eq 13 -and $totalGB -ge 600) {
        $classification = 'FULL_REFERENCE_13_SHARD (ELIGIBLE FOR G23)'
    } elseif ($count -ge 1 -and $totalGB -ge 15 -and $totalGB -le 18) {
        $classification = 'REDUCED_8_EXPERT_ARTIFACT (BLOCKED UNLESS G23 SPEC ALLOWS)'
    } else {
        $classification = 'PARTIAL_OR_VARIANT'
    }

    Write-Host ("=== {0} | GPUs={1} | TotalSizeGB={2:F2} | GGUF_Magic={3} | Classification={4} ===" -f $group.Name, $count, $totalGB, $magic, $classification) -ForegroundColor Yellow
    $files | ForEach-Object {
        $gb = [math]::Round($_.Length / 1GB, 3)
        Write-Host ("  {0} ({1} GB)" -f $_.FullName, $gb) -ForegroundColor Green
    }
}

Write-Host "`nScan complete." -ForegroundColor Cyan