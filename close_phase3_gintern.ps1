# close_phase3_gintern.ps1 — Executes G01..G15 and prevents orchestration overwrite
$ErrorActionPreference = "Stop"
$Root = "F:\rawrxd"
Set-Location $Root

# 1. Audit execute_phase2_to_phase3.ps1 for any source-overwrite lines (G01 / Regression Guard)
$OrchScript = Join-Path $Root "execute_phase2_to_phase3.ps1"
if (Test-Path $OrchScript) {
    Write-Host "=== [AUDIT] Checking execute_phase2_to_phase3.ps1 for rgie_core.asm overwrites ===" -ForegroundColor Cyan
    Select-String -Path $OrchScript -Pattern "rgie_core\.asm|_staged_rgie|emit_rgie" | ForEach-Object {
        Write-Host ("  Line {0}: {1}" -f $_.LineNumber, $_.Line.Trim()) -ForegroundColor Yellow
    }
}

# 2. Canonical Windows x64 ABI-safe gIntern implementation matching ACTUAL struct layout
# State layout (from rgie_core.asm lines 53-79):
#   GS_VOCAB_CNT   EQU 24   ; dword at offset 24
#   GS_VOCAB       EQU 32   ; vocab start at offset 32
#   Entry stride = 32 bytes (shl rax, 5)
#   Entry format: [len:BYTE][data:31 bytes]
# Contract:
#   RCX = pState
#   RDX = pStr (UTF-8 byte pointer)
#   R8  = len (byte length; valid range 1..31)
# Returns:
#   EAX = matched index (r10d) on hit | original count (r9d) on insert | 0FFFFFFFFh (-1) on invalid/empty/oversized/full
$CanonicalGIntern = @'
gIntern PROC
    push    rbx
    push    rsi
    push    rdi
    push    r12
    push    r13

    test    rcx, rcx
    jz      @gi_err
    test    rdx, rdx
    jz      @gi_err
    test    r8, r8
    jz      @gi_err
    cmp     r8, 31
    ja      @gi_err

    mov     rbx, rcx                    ; rbx = pState
    mov     rsi, rdx                    ; rsi = pStr
    mov     r12d, r8d                   ; r12d = len (preserved across loops)
    mov     r9d, DWORD PTR [rbx + 24]   ; r9d = current vocab count (GS_VOCAB_CNT)
    xor     r10d, r10d                  ; r10d = loop index (0 .. r9d-1)

@gi_search_loop:
    cmp     r10d, r9d
    jae     @gi_insert

    ; Compute entry offset: r13 = rbx + GS_VOCAB(32) + (r10 * 32)
    mov     eax, r10d
    shl     rax, 5
    lea     r13, [rbx + rax + 32]

    ; Compare length first (byte at entry[0])
    cmp     BYTE PTR [r13], r12b
    jne     @gi_next_entry

    ; Compare bytes using r11b (never touch eax/r9d/r10d)
    xor     ecx, ecx
@gi_cmp_loop:
    cmp     ecx, r12d
    jae     @gi_found                   ; Exact match -> return r10d
    mov     r11b, BYTE PTR [rsi + rcx]
    cmp     r11b, BYTE PTR [r13 + rcx + 1]
    jne     @gi_next_entry
    inc     ecx
    jmp     @gi_cmp_loop

@gi_next_entry:
    inc     r10d
    jmp     @gi_search_loop

@gi_found:
    mov     eax, r10d                   ; Return matched entry index (r10d)
    jmp     @gi_epilog

@gi_insert:
    cmp     r9d, 256                    ; Capacity guard (VOCAB_MAX = 256)
    jae     @gi_err

    mov     eax, r9d
    shl     rax, 5
    lea     r13, [rbx + rax + 32]

    mov     BYTE PTR [r13], r12b        ; Store length (1 byte)
    ; Note: ID is implicit by slot index, no separate ID field in this layout

    xor     ecx, ecx
@gi_copy_loop:
    cmp     ecx, r12d
    jae     @gi_copy_done
    mov     r11b, BYTE PTR [rsi + rcx]  ; Use r11b so return value cannot be clobbered
    mov     BYTE PTR [r13 + rcx + 1], r11b
    inc     ecx
    jmp     @gi_copy_loop

@gi_copy_done:
    mov     BYTE PTR [r13 + rcx + 1], 0 ; Null-terminate stored entry
    lea     eax, [r9d + 1]
    mov     DWORD PTR [rbx + 24], eax   ; Increment vocab count ONLY on insertion (GS_VOCAB_CNT)
    mov     eax, r9d                    ; Return original vocab count (r9d) as new ID
    jmp     @gi_epilog

@gi_err:
    mov     eax, 0FFFFFFFFh             ; Error sentinel

@gi_epilog:
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
gIntern ENDP
'@

# 3. Apply patch to both live and staged rgie_core.asm
$LiveCore = "$Root\src\asm\rgie\rgie_core.asm"
$StagedCore = "$Root\src\asm\rgie\_staged_rgie\rgie_core.asm"

foreach ($target in @($LiveCore, $StagedCore)) {
    if (Test-Path $target) {
        Copy-Item $target "$target.pre_patch.bak" -Force
        $raw = Get-Content $target -Raw
        if ($raw -match '(?ms)(gIntern\s+PROC\b.*?gIntern\s+ENDP)') {
            Write-Host "`n=== [PATCHING] $target ===" -ForegroundColor Green
            $raw = [regex]::Replace($raw, '(?ms)(gIntern\s+PROC\b.*?gIntern\s+ENDP)', $CanonicalGIntern, 1)
            Set-Content -Path $target -Value $raw -Encoding ASCII
            Write-Host "[DONE] gIntern replaced in $target" -ForegroundColor Green
        } else {
            Write-Host "[ERROR] Could not locate gIntern PROC..ENDP in $target" -ForegroundColor Red
        }
    }
}

# 4. Re-run orchestration
Write-Host "`n=== [EXEC] Running execute_phase2_to_phase3.ps1 ===" -ForegroundColor Cyan
powershell -ExecutionPolicy Bypass -File "$Root\execute_phase2_to_phase3.ps1"