$ErrorActionPreference = 'Stop'
$ml64 = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe"
$dir  = "F:\rawrxd\src\asm\rgie"
Set-Location $dir

# 1. Inspect exact error lines on rgie_utf8.asm first
Write-Host "=== [1/3] Diagnosing rgie_utf8.asm ==="
& $ml64 /nologo /c /Fo "$dir\obj\rgie_utf8.obj" "$dir\rgie_utf8.asm" 2>&1

# 2. Wrap EXTERN <sym>:PROC lines in rgie.inc with IFNDEF __IMPL_<sym>
$incPath = Join-Path $dir "rgie.inc"
if (Test-Path $incPath) {
    Write-Host "=== [2/3] Guarding EXTERN symbols in rgie.inc ==="
    $incLines = Get-Content $incPath
    $patchedInc = New-Object System.Collections.Generic.List[string]
    foreach ($line in $incLines) {
        if ($line -match '^\s*EXTERN\s+([A-Za-z0-9_@?$]+)\s*:\s*PROC') {
            $sym = $Matches[1]
            $patchedInc.Add("IFNDEF __IMPL_$sym")
            $patchedInc.Add($line)
            $patchedInc.Add("ENDIF")
        } else {
            $patchedInc.Add($line)
        }
    }
    Set-Content -Path $incPath -Value $patchedInc -Encoding ASCII

    # Inject `__IMPL_<sym> EQU 1` at the top of each .asm file for its own PUBLIC/PROC symbols
    Get-ChildItem -Filter "*.asm" | ForEach-Object {
        $asmFile = $_.FullName
        $asmText = Get-Content $asmFile
        $localSyms = @()
        foreach ($l in $asmText) {
            if ($l -match '^\s*([A-Za-z0-9_@?$]+)\s+PROC\b') {
                $localSyms += $Matches[1]
            }
        }
        if ($localSyms.Count -gt 0) {
            $headerGuards = $localSyms | Select-Object -Unique | ForEach-Object { "__IMPL_$_ EQU 1" }
            $cleanedBody  = $asmText | Where-Object { $_ -notmatch '^__IMPL_.*EQU 1$' }
            Set-Content -Path $asmFile -Value ($headerGuards + $cleanedBody) -Encoding ASCII
        }
    }
}

# 3. Assemble all 35 modules and tally pass/fail
Write-Host "=== [3/3] Assembling all RGIE modules ==="
New-Item -ItemType Directory -Force -Path "$dir\obj" | Out-Null
$pass = 0; $fail = 0
Get-ChildItem -Filter "*.asm" | Sort-Object Name | ForEach-Object {
    $obj = Join-Path "$dir\obj" ($_.BaseName + ".obj")
    $out = & $ml64 /nologo /c /Fo $obj $_.FullName 2>&1
    if ($LASTEXITCODE -eq 0) {
        $pass++
        Write-Host "[PASS] $($_.Name)"
    } else {
        $fail++
        Write-Host "[FAIL] $($_.Name)"
        $out | ForEach-Object { Write-Host "       $_" }
    }
}
Write-Host "`nSummary: $pass passed, $fail failed"