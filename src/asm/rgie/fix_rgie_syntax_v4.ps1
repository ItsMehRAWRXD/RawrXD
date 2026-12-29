$ErrorActionPreference = 'Stop'
$ml64 = "C:\Program Files (x86)\Microsoft Visual Studio\2022\BuildTools\VC\Tools\MSVC\14.44.35207\bin\Hostx64\x64\ml64.exe"
$dir  = "F:\rawrxd\src\asm\rgie"
Set-Location $dir

# Helper function to safely add to list
function Add-ToList {
    param($list, $item)
    $list.Add($item)
}

# 1. Fix rgie.inc: wrap EXTERN with IFNDEF but KEEP constants (EQU) always visible
Write-Host "=== [1/6] Fixing rgie.inc ==="
$incPath = Join-Path $dir "rgie.inc"
$incLines = Get-Content $incPath
$patchedInc = New-Object System.Collections.Generic.List[string]
foreach ($line in $incLines) {
    if ($line -match '^\s*;.*EXTERN') { $patchedInc.Add($line); continue }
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

# 2. Fix each .asm file: add __IMPL guards per PROC, ensure END, fix syntax
Write-Host "=== [2/6] Fixing .asm files (guards + END) ==="
Get-ChildItem -Filter "*.asm" | ForEach-Object {
    $asmFile = $_.FullName
    $asmText = Get-Content $asmFile -Raw
    
    # Find all PROC symbols in this file
    $localSyms = @()
    foreach ($line in ($asmText -split "`r?`n")) {
        if ($line -match '^\s*([A-Za-z0-9_@?$]+)\s+PROC\b') {
            $localSyms += $Matches[1]
        }
    }
    $localSyms = $localSyms | Select-Object -Unique
    
    # Build header guards - each on separate line
    $headerGuards = @()
    foreach ($sym in $localSyms) {
        $headerGuards += "__IMPL_$sym EQU 1"
    }
    
    # Remove any existing __IMPL_ EQU lines to avoid duplicates
    $cleanedLines = ($asmText -split "`r?`n") | Where-Object { $_ -notmatch '^__IMPL_.*EQU 1$' }
    $cleanedBody = $cleanedLines -join "`r`n"
    
    # Ensure file ends with END
    if ($cleanedBody -notmatch '^\s*END\s*$') {
        $cleanedBody = $cleanedBody.TrimEnd() + "`r`nEND"
    }
    
    $finalText = ($headerGuards -join "`r`n") + "`r`n" + $cleanedBody
    Set-Content -Path $asmFile -Value $finalText -Encoding ASCII
}

# 3. Add missing EXTERN kernel32 imports to modules that need them
Write-Host "=== [3/6] Adding missing EXTERN kernel32 imports ==="
$kernel32Imports = @"
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
"@
$filesNeedingKernel32 = @(
    "rgie_context.asm", "rgie_graph.asm", "rgie_stream.asm", 
    "rgie_demo.asm", "rgie_utf8.asm", "rgie_core.asm"
)
foreach ($f in $filesNeedingKernel32) {
    $path = Join-Path $dir $f
    if (Test-Path $path) {
        $text = Get-Content $path -Raw
        if ($text -notmatch 'EXTERN GetProcessHeap:PROC') {
            $lines = [System.Collections.Generic.List[string]]::new()
            $inserted = $false
            foreach ($l in ($text -split "`r?`n")) {
                Add-ToList -list $lines -item $l
                if ($l -match '^INCLUDE rgie\.inc' -and -not $inserted) {
                    Add-ToList -list $lines -item $kernel32Imports
                    $inserted = $true
                }
            }
            Set-Content -Path $path -Value ($lines -join "`r`n") -Encoding ASCII
        }
    }
}

# 4. Fix specific syntax issues in known problematic files
Write-Host "=== [4/6] Fixing specific syntax issues ==="

# Fix rgie_utf8.asm: hex constants need h suffix
$utf8Path = Join-Path $dir "rgie_utf8.asm"
$utf8Text = Get-Content $utf8Path -Raw
$utf8Text = $utf8Text -replace 'cmp al, 0x7F', 'cmp al, 7Fh'
$utf8Text = $utf8Text -replace 'cmp al, 0xC2', 'cmp al, 0C2h'
$utf8Text = $utf8Text -replace 'cmp al, 0xDF', 'cmp al, 0DFh'
$utf8Text = $utf8Text -replace 'cmp al, 0xEF', 'cmp al, 0EFh'
$utf8Text = $utf8Text -replace 'cmp al, 0xF4', 'cmp al, 0F4h'
$utf8Text = $utf8Text -replace 'cmp al, 0xE0', 'cmp al, 0E0h'
$utf8Text = $utf8Text -replace 'cmp al, 0xED', 'cmp al, 0EDh'
$utf8Text = $utf8Text -replace 'cmp al, 0xF0', 'cmp al, 0F0h'
$utf8Text = $utf8Text -replace 'cmp al, 0x90', 'cmp al, 90h'
$utf8Text = $utf8Text -replace 'cmp al, 0x80', 'cmp al, 80h'
$utf8Text = $utf8Text -replace 'cmp al, 0xBF', 'cmp al, 0BFh'
$utf8Text = $utf8Text -replace 'cmp al, 0xA0', 'cmp al, 0A0h'
$utf8Text = $utf8Text -replace 'cmp dl, 0x90', 'cmp dl, 90h'
$utf8Text = $utf8Text -replace 'movzx r8d, byte \[rsi \+ rax \+ 3\]', 'movzx r8d, byte [rsi + rax + 3]'
$utf8Text = $utf8Text -replace 'movzx edx, byte \[rsi \+ rax \+ 1\]', 'movzx edx, byte [rsi + rax + 1]'
$utf8Text = $utf8Text -replace 'movzx ecx, byte \[rsi \+ rax \+ 2\]', 'movzx ecx, byte [rsi + rax + 2]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rax\]', 'movzx eax, byte [rsi + rax]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx\]', 'movzx eax, byte [rsi + rbx]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx \+ 1\]', 'movzx eax, byte [rsi + rbx + 1]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx \+ 2\]', 'movzx eax, byte [rsi + rbx + 2]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx \+ 3\]', 'movzx eax, byte [rsi + rbx + 3]'
Set-Content -Path (Join-Path $dir "rgie_utf8.asm") -Value $utf8Text -Encoding ASCII

# Fix rgie_context.asm - fix label syntax
$ctxPath = Join-Path $dir "rgie_context.asm"
$ctxText = Get-Content $ctxPath -Raw
$ctxText = $ctxText -replace 'jz \.fail', 'jz @@fail'
$ctxText = $ctxText -replace 'jz \.done', 'jz @@done'
$ctxText = $ctxText -replace 'jnz \.go', 'jnz @@go'
$ctxText = $ctxText -replace 'jz \.err', 'jz @@err'
$ctxText = $ctxText -replace 'jz \.ok', 'jz @@ok'
$ctxText = $ctxText -replace 'fail:', '@@fail:'
$ctxText = $ctxText -replace 'done:', '@@done:'
$ctxText = $ctxText -replace 'go:', '@@go:'
$ctxText = $ctxText -replace 'err:', '@@err:'
$ctxText = $ctxText -replace 'ok:', '@@ok:'
$ctxText = $ctxText -replace 'push rbx\s+call GetProcessHeap\s+mov rbx, rax\s+mov rcx, rbx', "push rbx`n    call GetProcessHeap`n    mov rbx, rax`n    mov rcx, rbx"
$ctxText = $ctxText -replace 'pop rbx\s+ret', "pop rbx`n    ret"
Set-Content -Path $ctxPath -Value $ctxText -Encoding ASCII

# Fix rgie_graph.asm - label syntax
$graphPath = Join-Path $dir "rgie_graph.asm"
$graphText = Get-Content $graphPath -Raw
$graphText = $graphText -replace 'jz \.fail', 'jz @@fail'
$graphText = $graphText -replace 'jz \.ok', 'jz @@ok'
$graphText = $graphText -replace 'jnb \.full', 'jnb @@full'
$graphText = $graphText -replace 'jge \.done', 'jge @@done'
$graphText = $graphText -replace 'jge \.notfound', 'jge @@notfound'
$graphText = $graphText -replace 'jne \.next', 'jne @@next'
$graphText = $graphText -replace 'jmp \.find', 'jmp @@find'
$graphText = $graphText -replace 'jmp \.cmploop', 'jmp @@cmploop'
$graphText = $graphText -replace 'jmp \.next', 'jmp @@next'
$graphText = $graphText -replace 'jmp \.advance', 'jmp @@advance'
$graphText = $graphText -replace 'fail:', '@@fail:'
$graphText = $graphText -replace 'full:', '@@full:'
$graphText = $graphText -replace 'done:', '@@done:'
$graphText = $graphText -replace 'notfound:', '@@notfound:'
$graphText = $graphText -replace 'next:', '@@next:'
$graphText = $graphText -replace 'find:', '@@find:'
$graphText = $graphText -replace 'cmploop:', '@@cmploop:'
$graphText = $graphText -replace 'advance:', '@@advance:'
$graphText = $graphText -replace 'cmpeq:', '@@cmpeq:'
$graphText = $graphText -replace 'scan:', '@@scan:'
$graphText = $graphText -replace 'countit:', '@@countit:'
Set-Content -Path $graphPath -Value $graphText -Encoding ASCII

# Fix rgie_demo.asm - add missing EXTERN
$demoPath = Join-Path $dir "rgie_demo.asm"
$demoText = Get-Content $demoPath -Raw
if ($demoText -notmatch 'EXTERN GetProcessHeap:PROC') {
    $lines = [System.Collections.Generic.List[string]]::new()
    $inserted = $false
    foreach ($l in ($demoText -split "`r?`n")) {
        Add-ToList -list $lines -item $l
        if ($l -match '^INCLUDE rgie\.inc' -and -not $inserted) {
            Add-ToList -list $lines -item @"
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
"@
            $inserted = $true
        }
    }
    Set-Content -Path $demoPath -Value ($lines -join "`r`n") -Encoding ASCII
}

# Fix rgie_stream.asm - add EXTERN
$streamPath = Join-Path $dir "rgie_stream.asm"
$streamText = Get-Content $streamPath -Raw
if ($streamText -notmatch 'EXTERN GetStdHandle:PROC') {
    $lines = [System.Collections.Generic.List[string]]::new()
    $inserted = $false
    foreach ($l in ($streamText -split "`r?`n")) {
        Add-ToList -list $lines -item $l
        if ($l -match '^INCLUDE rgie\.inc' -and -not $inserted) {
            Add-ToList -list $lines -item @"
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
"@
            $inserted = $true
        }
    }
    Set-Content -Path $streamPath -Value ($lines -join "`r`n") -Encoding ASCII
}

# Fix rgie.inc - ensure constants are NOT wrapped in IFNDEF
Write-Host "=== Fixing rgie.inc constants ==="
$incPath = Join-Path $dir "rgie.inc"
$incText = Get-Content $incPath -Raw
# Only wrap EXTERN PROC lines, not EQU constants
$incText = $incText -replace '(?s)IFNDEF __IMPL_(CTX_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(TOK_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(CAN_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(EVD_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(NODE_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(EDGE_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(RGIE_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(FL_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(ERR_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(GEN_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(OP_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(TOK_TYPE_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(EVD_SRC_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(INTENT_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
$incText = $incText -replace '(?s)IFNDEF __IMPL_(Q16_[A-Z0-9_]+)\s+EQU\s+\d+\s+ENDIF', '$1 EQU'
Set-Content -Path $incPath -Value $incText -Encoding ASCII

# Fix rgie_utf8.asm hex constants
$utf8Path = Join-Path $dir "rgie_utf8.asm"
$utf8Text = Get-Content $utf8Path -Raw
$utf8Text = $utf8Text -replace 'cmp al, 0x7F', 'cmp al, 7Fh'
$utf8Text = $utf8Text -replace 'cmp al, 0xC2', 'cmp al, 0C2h'
$utf8Text = $utf8Text -replace 'cmp al, 0xDF', 'cmp al, 0DFh'
$utf8Text = $utf8Text -replace 'cmp al, 0xEF', 'cmp al, 0EFh'
$utf8Text = $utf8Text -replace 'cmp al, 0xF4', 'cmp al, 0F4h'
$utf8Text = $utf8Text -replace 'cmp al, 0xE0', 'cmp al, 0E0h'
$utf8Text = $utf8Text -replace 'cmp al, 0xED', 'cmp al, 0EDh'
$utf8Text = $utf8Text -replace 'cmp al, 0xF0', 'cmp al, 0F0h'
$utf8Text = $utf8Text -replace 'cmp al, 0x90', 'cmp al, 90h'
$utf8Text = $utf8Text -replace 'cmp al, 0x80', 'cmp al, 80h'
$utf8Text = $utf8Text -replace 'cmp al, 0xBF', 'cmp al, 0BFh'
$utf8Text = $utf8Text -replace 'cmp al, 0xA0', 'cmp al, 0A0h'
$utf8Text = $utf8Text -replace 'cmp dl, 0x90', 'cmp dl, 90h'
$utf8Text = $utf8Text -replace 'movzx r8d, byte \[rsi \+ rax \+ 3\]', 'movzx r8d, byte [rsi + rax + 3]'
$utf8Text = $utf8Text -replace 'movzx edx, byte \[rsi \+ rax \+ 1\]', 'movzx edx, byte [rsi + rax + 1]'
$utf8Text = $utf8Text -replace 'movzx ecx, byte \[rsi \+ rax \+ 2\]', 'movzx ecx, byte [rsi + rax + 2]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rax\]', 'movzx eax, byte [rsi + rax]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx\]', 'movzx eax, byte [rsi + rbx]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx \+ 1\]', 'movzx eax, byte [rsi + rbx + 1]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx \+ 2\]', 'movzx eax, byte [rsi + rbx + 2]'
$utf8Text = $utf8Text -replace 'movzx eax, byte \[rsi \+ rbx \+ 3\]', 'movzx eax, byte [rsi + rbx + 3]'
Set-Content -Path (Join-Path $dir "rgie_utf8.asm") -Value $utf8Text -Encoding ASCII

# Now add __IMPL guards and ensure END for all .asm files
Write-Host "=== Adding __IMPL guards and END directives ==="
Get-ChildItem -Filter "*.asm" | ForEach-Object {
    $asmFile = $_.FullName
    $asmText = Get-Content $asmFile -Raw
    
    # Find all PROC symbols in this file
    $localSyms = @()
    foreach ($line in ($asmText -split "`r?`n")) {
        if ($line -match '^\s*([A-Za-z0-9_@?$]+)\s+PROC\b') {
            $localSyms += $Matches[1]
        }
    }
    $localSyms = $localSyms | Select-Object -Unique
    
    # Build header guards - each on separate line
    $headerGuards = @()
    foreach ($sym in $localSyms) {
        $headerGuards += "__IMPL_$sym EQU 1"
    }
    
    # Remove any existing __IMPL_ EQU lines to avoid duplicates
    $cleanedLines = ($asmText -split "`r?`n") | Where-Object { $_ -notmatch '^__IMPL_.*EQU 1$' }
    $cleanedBody = $cleanedLines -join "`r`n"
    
    # Ensure file ends with END
    if ($cleanedBody -notmatch '^\s*END\s*$') {
        $cleanedBody = $cleanedBody.TrimEnd() + "`r`nEND"
    }
    
    $finalText = ($headerGuards -join "`r`n") + "`r`n" + $cleanedBody
    Set-Content -Path $asmFile -Value $finalText -Encoding ASCII
}

Write-Host "=== Build fixes applied. Running final assembly test ==="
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