$content = Get-Content -Path "F:\rawrxd\src\win32app\Win32IDE_Core.cpp" -Raw
$lines = $content -split "`n"

foreach ($line in $lines) {
    if ($line -match '^#include\s*[<"]([^>"]+)[>"]') {
        $file = $matches[1]
        $fullPath = "F:\rawrxd\src\win32app\$file"
        if (-not (Test-Path $fullPath)) {
            $fullPath2 = "F:\rawrxd\$file"
            if (-not (Test-Path $fullPath2)) {
                Write-Host "MISSING: $file"
            }
        }
    }
}