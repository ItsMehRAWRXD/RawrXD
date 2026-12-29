; ==============================================================================
; gcf_contradiction.asm — GCF Contradiction Detection (DS009)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_DetectContradiction
PUBLIC GCF_ContradictionScore

EXTERNDEF PrintA:PROC

.CONST
GCF_CONTRADICTION_THRESHOLD EQU 0C000h   ; 0.75 — above this is a strong contradiction

szContradOk   BYTE "[GCF] Contradiction checked",13,10,0
szContradFound BYTE "[GCF] Contradiction found",13,10,0
szNewline     BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_DetectContradiction(RCX = pState, RDX = src_id, R8D = dst_id) -> RAX = contradiction_score / err
; Computes contradiction score between two concepts (0 = no contradiction, CONF_FULL = strong)
; ==============================================================================
GCF_DetectContradiction PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    ; Get source table to look up both concepts
    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state

    ; Get source records for both IDs
    mov     rdi, rsi
    mov     r8, rdx                  ; r8 = src_id
    imul    r8, 80                   ; r8 = src_id * 80
    add     rdi, r8                  ; rdi = &pSrcTable[src_id]

    movzx   eax, WORD PTR [rdi + 6]   ; src reliability_q16

    mov     rdi, rsi                 ; rdi = pSrcTable
    mov     r8, rdx                  ; r8 = dst_id
    imul    r8, r8, 80               ; r8 = dst_id * 80
    add     rdi, r8                  ; rdi = &pSrcTable[dst_id]

    movzx   ecx, WORD PTR [rdi + 6]   ; dst reliability_q16

    ; Contradiction score = |src_reliability - dst_reliability| / CONF_FULL
    ; Large difference = high contradiction
    cmp     eax, ecx
    jge     @@src_higher
    sub     ecx, eax                  ; dst - src
    mov     eax, ecx
    jmp     @@diff_computed

@@src_higher:
    sub     eax, ecx                  ; src - dst

@@diff_computed:
    ; Contradiction score = difference (already Q16)
    mov     ecx, eax

    ; Clamp to CONF_FULL
    cmp     ecx, CONF_FULL
    jbe     @@not_over_ct
    mov     ecx, CONF_FULL
@@not_over_ct:

    ; Report via stdout if strong contradiction
    cmp     ecx, GCF_CONTRADICTION_THRESHOLD
    jb      @@no_stdout_ct
    mov     rcx, QWORD PTR [rbx + 8]   ; pCtx -> hStdOut
    test    rcx, rcx
    jz      @@no_stdout_ct
    mov     rcx, QWORD PTR [rcx + 0A8h]
    test    rcx, rcx
    jz      @@no_stdout_ct
    lea     rdx, szContradFound
    call    PrintA
@@no_stdout_ct:

    mov     eax, ecx
    jmp     @@done_ct

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_ct

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_ct

@@done_ct:
    add     rsp, 40
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_DetectContradiction ENDP

; ------------------------------------------------------------------------------
; GCF_ContradictionScore(RCX = pState, RDX = hypothesis_id) -> RAX = score / err
; Returns contradiction score for a hypothesis
; ==============================================================================
GCF_ContradictionScore PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_ch

    cmp     edx, GCF_CAP_HYPOTHESES
    jae     @@fail_args_ch

    mov     rsi, QWORD PTR [rbx + 28h] ; pHypothesisTable
    test    rsi, rsi
    jz      @@fail_state_ch

    ; Read contradiction_id from hypothesis record (offset 24)
    mov     r8, rdx
    imul    r8, 64                     ; hypothesis_id * sizeof(GCF_HYPOTHESIS_REC)
    mov     eax, DWORD PTR [rsi + r8 + 24] ; contradiction_id

    ; If contradiction_id is 0, no contradiction
    test    eax, eax
    jz      @@no_contradiction

    ; Return contradiction score from evidence_flags (offset 16)
    mov     eax, DWORD PTR [rsi + r8 + 16] ; evidence_flags
    jmp     @@done_ch

@@no_contradiction:
    xor     eax, eax
    jmp     @@done_ch

@@fail_args_ch:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_ch

@@fail_state_ch:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_ch

@@done_ch:
    add     rsp, 40
    pop     rbx
    ret
GCF_ContradictionScore ENDP

END
