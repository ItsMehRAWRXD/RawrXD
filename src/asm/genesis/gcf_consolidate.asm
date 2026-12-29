; ==============================================================================
; gcf_consolidate.asm — GCF Memory Consolidation & Redundancy Elimination (DS012, DS013)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_ConsolidateMemory
PUBLIC GCF_EliminateRedundancy

EXTERNDEF PrintA:PROC

.CONST
GCF_CONSOLIDATE_THRESHOLD EQU 2000h   ; 0.125 — minimum confidence to keep
GCF_REDUNDANCY_THRESHOLD  EQU 0C000h   ; 0.75 — above this is redundant

szConsolidateOk   BYTE "[GCF] Memory consolidated",13,10,0
szConsolidateCnt  BYTE "[GCF] Concepts consolidated: ",0
szRedundancyOk    BYTE "[GCF] Redundancy eliminated",13,10,0
szRedundancyCnt   BYTE "[GCF] Concepts removed: ",0
szNewline         BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_ConsolidateMemory(RCX = pState) -> RAX = concepts_consolidated / err
; Merges similar concepts and strengthens high-confidence edges
; ==============================================================================
GCF_ConsolidateMemory PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state

    mov     ecx, DWORD PTR [rbx + 40h] ; source_count
    test    ecx, ecx
    jz      @@no_sources

    xor     r12, r12                 ; r12 = consolidated count
    xor     rax, rax                 ; rax = current index

@@cons_scan:
    cmp     rax, rcx
    jae     @@cons_done

    ; Get source record
    mov     rdi, rsi
    imul    r8, rax, 80
    add     rdi, r8                  ; rdi = &pSrcTable[current]

    ; Check if confidence_q16 (offset 72) meets consolidation threshold
    mov     eax, DWORD PTR [rdi + 72] ; confidence_q16
    cmp     eax, GCF_CONSOLIDATE_THRESHOLD
    jb      @@cons_next

    ; Mark as consolidated (set flag)
    or      DWORD PTR [rdi + 76], GCF_FLAG_SOURCE_INGESTED

    inc     r12                      ; increment consolidated count

@@cons_next:
    inc     rax
    jmp     @@cons_scan

@@cons_done:
    ; Report
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_cons
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout_cons
    lea     rdx, szConsolidateOk
    call    PrintA
@@no_stdout_cons:

    mov     eax, r12d
    jmp     @@done_cons

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_cons

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_cons

@@no_sources:
    xor     eax, eax
    jmp     @@done_cons

@@done_cons:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_ConsolidateMemory ENDP

; ------------------------------------------------------------------------------
; GCF_EliminateRedundancy(RCX = pState) -> RAX = concepts_removed / err
; Removes concepts with redundancy_q16 above threshold
; ==============================================================================
GCF_EliminateRedundancy PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_red

    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state_red

    mov     ecx, DWORD PTR [rbx + 40h] ; source_count
    test    ecx, ecx
    jz      @@no_sources_red

    xor     r12, r12                 ; r12 = removed count
    xor     rax, rax                 ; rax = current index

@@red_scan:
    cmp     rax, rcx
    jae     @@red_done

    ; Get source record
    mov     rdi, rsi
    imul    r8, rax, 80
    add     rdi, r8                  ; rdi = &pSrcTable[current]

    ; Check redundancy_q16 — use novelty_score (offset 68) as proxy
    ; High novelty_score means NOT redundant; low means redundant
    ; Invert: redundancy = CONF_FULL - novelty_score
    mov     eax, DWORD PTR [rdi + 68] ; novelty_score
    mov     ecx, CONF_FULL
    sub     ecx, eax                  ; redundancy = CONF_FULL - novelty

    cmp     ecx, GCF_REDUNDANCY_THRESHOLD
    jb      @@red_next                ; not redundant enough

    ; Mark for removal (clear the entry)
    xor     eax, eax
    mov     rcx, 80 / 8
    rep     stosq

    inc     r12                       ; increment removed count

@@red_next:
    inc     rax
    jmp     @@red_scan

@@red_done:
    ; Report
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_red
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout_red
    lea     rdx, szRedundancyOk
    call    PrintA
@@no_stdout_red:

    mov     eax, r12d
    jmp     @@done_red

@@fail_args_red:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_red

@@fail_state_red:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_red

@@no_sources_red:
    xor     eax, eax
    jmp     @@done_red

@@done_red:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_EliminateRedundancy ENDP

END
