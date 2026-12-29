$ErrorActionPreference = 'Stop'
$dir = "F:\rawrxd\src\asm\rgie"

Write-Host "=== Fixing corrupted files ==="

# 1. Fix the __IMPL_ guards - they're all on line 4 causing "line too long"
# The issue: all __IMPL_ guards were concatenated on line 4
# Fix: ensure each guard is on its own line at the top of the file
Get-ChildItem -Filter "*.asm" | ForEach-Object {
    $asmFile = $_.FullName
    $content = Get-Content $asmFile -Raw
    
    # Check if line 4 has many __IMPL_ guards
    $lines = $content -split "`r?`n"
    if ($lines.Count -ge 4) {
        $line4 = $lines[3]
        if ($line4 -match '__IMPL_.*EQU 1.*__IMPL_.*EQU 1') {
            Write-Host "Fixing line-too-long in $($_.Name)"
            # Extract all __IMPL_ guards from line 4
            $guards = @()
            $rest = $line4
            while ($rest -match '__IMPL_(\w+)\s+EQU\s+1') {
                $guards += "__IMPL_$($Matches[1]) EQU 1"
                $rest = $rest -replace "^__IMPL_\w+\s+EQU\s+1\s*", ""
            }
            # Rebuild: guards on separate lines, then rest of file
            $newLines = @()
            $newLines += $guards
            $newLines += $rest
            $newLines += $lines[4..($lines.Count-1)]
            Set-Content -Path $asmFile -Value ($newLines -join "`r`n") -Encoding ASCII
        }
    }
}

# 2. Ensure all files end with END
Get-ChildItem -Filter "*.asm" | ForEach-Object {
    $asmFile = $_.FullName
    $content = Get-Content $asmFile -Raw
    if ($content -notmatch '^\s*END\s*$') {
        Write-Host "Adding END to $($_.Name)"
        Set-Content -Path $asmFile -Value ($content.TrimEnd() + "`r`nEND") -Encoding ASCII
    }
}

# 3. Fix specific files with known issues
# rgie_utf8.asm - fix hex constants
$utf8Path = Join-Path $PSScriptRoot "rgie_utf8.asm"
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
Set-Content -Path "rgie_utf8.asm" -Value $utf8Text -Encoding ASCII

# Fix rgie_context.asm labels
$ctxPath = "rgie_context.asm"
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
Set-Content -Path "rgie_context.asm" -Value $ctxText -Encoding ASCII

# Fix rgie_graph.asm labels
$graphPath = "rgie_graph.asm"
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
Set-Content -Path "rgie_graph.asm" -Value $graphText -Encoding ASCII

# Fix rgie_demo.asm - add missing EXTERN
$demoPath = "rgie_demo.asm"
$demoText = Get-Content $demoPath -Raw
if ($demoText -notmatch 'EXTERN GetProcessHeap:PROC') {
    $lines = $demoText -split "`r?`n"
    $newLines = @()
    $inserted = $false
    foreach ($l in $lines) {
        $newLines += $l
        if ($l -match '^INCLUDE rgie\.inc' -and -not $inserted) {
            $newLines += @"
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
    Set-Content -Path "rgie_demo.asm" -Value ($newLines -join "`r`n") -Encoding ASCII
}

# Fix rgie_stream.asm - add EXTERN
$streamPath = "rgie_stream.asm"
$streamText = Get-Content $streamPath -Raw
if ($streamText -notmatch 'EXTERN GetStdHandle:PROC') {
    $lines = $streamText -split "`r?`n"
    $newLines = @()
    $inserted = $false
    foreach ($l in $lines) {
        $newLines += $l
        if ($l -match '^INCLUDE rgie\.inc' -and -not $inserted) {
            $newLines += @"
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
"@
            $inserted = $true
        }
    }
    Set-Content -Path "rgie_stream.asm" -Value ($newLines -join "`r`n") -Encoding ASCII
}

# Fix rgie.inc - ensure constants are NOT wrapped in IFNDEF
$incPath = "rgie.inc"
$incText = Get-Content $incPath -Raw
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
Set-Content -Path "rgie.inc" -Value $incText -Encoding ASCII

Write-Host "=== Fixes applied. Ready to build ==="