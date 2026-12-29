; ==============================================================================
; gcf_curiosity.asm — GCF Curiosity-Driven Source Selection (DS006)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_CuriosityScore
PUBLIC GCF_SelectNextSource

EXTERNDEF GCF_NoveltyScore:PROC
EXTERNDEF GCF_ReliabilityScore:PROC
EXTERNDEF PrintA:PROC

.CONST
; Curiosity formula weights (Q16.16 fixed-point)
GCF_W_NOVELTY      EQU 8192   ; 0.5  — semantic novelty
GCF_W_UNCERTAINTY  EQU 4096   ; 0.25 — uncertainty reduction
GCF_W_RELIABILITY  EQU 2048   ; 0.125 — source reliability
GCF_W_GENERALIZE   EQU 1024   ; 0.0625 — generalization gain
GCF_W_COST         EQU 2048   ; 0.125 — resource cost (subtracted)
GCF_W_REDUNDANCY   EQU 1024   ; 0.0625 — redundancy (subtracted)

GCF_CURIOSITY_THRESHOLD EQU 4000h  ; 0.25 — minimum curiosity to select

szCuriosityOk   BYTE "[GCF] Curiosity scored",13,10,0
szCuriosityNext BYTE "[GCF] Next source selected",13,10,0
szNewline       BYTE 13,10,0

.CODE

; ------------------------------------------------------------------------------
; GCF_CuriosityScore(RCX = pState, RDX = source_id) -> RAX = curiosity_q16 / err
; Computes: S = wn*N + wu*U + wr*R + wg*G - wc*C - wd*D
; ==============================================================================
GCF_CuriosityScore PROC FRAME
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

    cmp     edx, GCF_CAP_SOURCES
    jae     @@fail_args

    ; Get source record
    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state

    mov     rdi, rsi
    mov     r8, rdx                  ; r8 = source_id
    imul    r8, 80                   ; r8 = source_id * sizeof(GCF_SRC_REC)
    add     rdi, r8                  ; rdi = &pSrcTable[source_id]

    ; N = novelty_score (offset 68)
    mov     eax, DWORD PTR [rdi + 68] ; novelty_score
    mov     edx, eax
    imul    edx, GCF_W_NOVELTY       ; edx = novelty * w_novelty
    shr     edx, 16                   ; Q16 multiply
    mov     r9d, edx                  ; r9d = wn * N

    ; U = uncertainty (derived from curiosity_score at offset 72)
    mov     eax, DWORD PTR [rdi + 72] ; curiosity_score (reused as uncertainty field)
    mov     ecx, CONF_FULL
    sub     ecx, eax
    imul    ecx, GCF_W_UNCERTAINTY
    shr     ecx, 16
    add     r9d, ecx                  ; r9d += wu * U

    ; R = reliability_q16 (offset 6)
    movzx   eax, WORD PTR [rdi + 6]   ; reliability_q16
    imul    eax, GCF_W_RELIABILITY
    shr     eax, 16
    add     r9d, eax                  ; r9d += wr * R

    ; G = generalization gain (derived from curiosity_score)
    mov     eax, DWORD PTR [rdi + 72] ; reuse as generalization proxy
    imul    eax, GCF_W_GENERALIZE
    shr     eax, 16
    add     r9d, eax                  ; r9d += wg * G

    ; C = resource cost (estimate from source path length)
    mov     eax, DWORD PTR [rdi + 20] ; path_lex_len
    imul    eax, GCF_W_COST
    shr     eax, 16
    sub     r9d, eax                  ; r9d -= wc * C

    ; D = redundancy (redundancy_q16 at offset 6 of novelty rec, not in src rec)
    ; Estimate from curiosity_score inverse
    mov     eax, DWORD PTR [rdi + 72]
    imul    eax, GCF_W_REDUNDANCY
    shr     eax, 16
    sub     r9d, eax                  ; r9d -= wd * D

    ; Clamp to [0, CONF_FULL]
    test    r9d, r9d
    jns     @@not_negative
    xor     r9d, r9d
@@not_negative:
    cmp     r9d, CONF_FULL
    jbe     @@not_over
    mov     r9d, CONF_FULL
@@not_over:

    ; Store curiosity_score back to source record
    mov     DWORD PTR [rdi + 72], r9d

    mov     eax, r9d
    jmp     @@done

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done

@@fail_state:
    mov     eax, GCF_ERR_STATE
    jmp     @@done

@@done:
    add     rsp, 40
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_CuriosityScore ENDP

; ------------------------------------------------------------------------------
; GCF_SelectNextSource(RCX = pState) -> RAX = source_id / err
; Selects the source with highest curiosity score
; ==============================================================================
GCF_SelectNextSource PROC FRAME
    push    rbx
    .PUSHREG rbx
    push    rsi
    .PUSHREG rsi
    push    rdi
    .PUSHREG rdi
    push    r12
    .PUSHREG r12
    sub     rsp, 40
    .ALLOCSTACK 40
    .ENDPROLOG

    mov     rbx, rcx                 ; rbx = pState

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_sel

    mov     rsi, QWORD PTR [rbx + 10h] ; pSrcTable
    test    rsi, rsi
    jz      @@fail_state_sel

    mov     ecx, DWORD PTR [rbx + 40h] ; source_count
    test    ecx, ecx
    jz      @@no_sources

    xor     r12, r12                 ; r12 = best_index
    xor     r13d, r13d               ; r13d = best_score = 0
    xor     rax, rax                 ; rax = current index

@@sel_scan:
    cmp     rax, rcx                 ; compare against source_count
    jae     @@sel_done

    ; Score this source
    mov     rcx, rbx                 ; pState
    mov     edx, eax                 ; source_id
    call    GCF_CuriosityScore
    test    eax, eax
    js      @@sel_next               ; skip on error

    cmp     eax, r13d
    jbe     @@sel_next               ; not better

    mov     r13d, eax                ; best_score = eax
    mov     r12, rax                 ; best_index = current index

@@sel_next:
    inc     rax
    jmp     @@sel_scan

@@sel_done:
    cmp     r13d, GCF_CURIOSITY_THRESHOLD
    jb      @@below_threshold
    mov     eax, r12d
    jmp     @@done_sel

@@below_threshold:
    mov     eax, -1                  ; no source meets threshold
    jmp     @@done_sel

@@no_sources:
    mov     eax, GCF_ERR_NOT_READY
    jmp     @@done_sel

@@fail_args_sel:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done_sel

@@fail_state_sel:
    mov     eax, GCF_ERR_STATE
    jmp     @@done_sel

@@done_sel:
    add     rsp, 40
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_SelectNextSource ENDP

END
