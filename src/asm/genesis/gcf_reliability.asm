; ==============================================================================
; gcf_reliability.asm — GCF Source Reliability Weighting (DS010)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_ReliabilityScore
PUBLIC GCF_SourceWeight

EXTERNDEF PrintA:PROC

.CONST
GCF_RELIABILITY_BASE   EQU 4000h   ; 0.25 base reliability for new sources
GCF_RELIABILITY_MAX    EQU 0C000h   ; 0.75 max reliability

szRelOk    BYTE "[GCF] Reliability scored",13,10,0
szNewline  BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_ReliabilityScore(RCX = pState, RDX = source_id) -> RAX = reliability_q16 / err
; Returns the reliability weight for a source (Q16.16 fixed-point)
; ==============================================================================
GCF_ReliabilityScore PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    cmp     edx, GCF_CAP_SOURCES
    jae     @@fail_args

    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state

    ; Source record at offset 6 = reliability_q16 (WORD)
    mov     rdi, rsi
    mov     r8, rdx
    imul    r8, 80                    ; source_id * 80
    add     rdi, r8                   ; rdi = &pSrcTable[source_id]

    movzx   eax, WORD PTR [rdi + 6]   ; reliability_q16

    jmp     @@done_rel

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_rel

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_rel

@@done_rel:
    add     rsp, 40
    pop     rbx
    ret
GCF_ReliabilityScore ENDP

; ------------------------------------------------------------------------------
; GCF_SourceWeight(RCX = pState, RDX = source_id) -> RAX = weight_q16 / err
; Returns the effective weight for source-based acquisition decisions
; Weight = reliability * novelty_factor (sources with high novelty get higher weight)
; ==============================================================================
GCF_SourceWeight PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_w

    cmp     edx, GCF_CAP_SOURCES
    jae     @@fail_args_w

    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state_w

    mov     rdi, rsi
    mov     r8, rdx
    imul    r8, 80                    ; source_id * 80
    add     rdi, r8                   ; rdi = &pSrcTable[source_id]

    ; reliability_q16 at offset 6
    movzx   eax, WORD PTR [rdi + 6]   ; reliability_q16

    ; novelty_score at offset 68
    mov     ecx, DWORD PTR [rdi + 68] ; novelty_score

    ; weight = reliability * novelty (both Q16, result Q16 after shift)
    imul    eax, ecx
    shr     eax, 16                   ; Q16 result

    ; Clamp to [GCF_RELIABILITY_BASE, GCF_RELIABILITY_MAX]
    cmp     eax, GCF_RELIABILITY_BASE
    jb      @@set_base
    cmp     eax, GCF_RELIABILITY_MAX
    jbe     @@not_over_w
    mov     eax, GCF_RELIABILITY_MAX
    jmp     @@done_w

@@set_base:
    mov     eax, GCF_RELIABILITY_BASE

@@not_over_w:

    ; Store weight back (reuse curiosity_score field at offset 72)
    mov     DWORD PTR [rdi + 72], eax

    jmp     @@done_w

@@fail_args_w:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_w

@@fail_state_w:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_w

@@done_w:
    add     rsp, 40
    pop     rsi
    pop     rbx
    ret
GCF_SourceWeight ENDP

END
