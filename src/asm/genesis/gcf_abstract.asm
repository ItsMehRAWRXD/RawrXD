; ==============================================================================
; gcf_abstract.asm — GCF Pattern Abstraction (DS008)
; Pure x64 MASM | Zero-CRT | Kernel32 Only
; Integrates with: genesis_g19.inc, genesis_gcf.inc
; ==============================================================================

INCLUDE genesis_gcf.inc

OPTION CASEMAP:NONE

PUBLIC GCF_AbstractPattern
PUBLIC GCF_ExtractPattern

EXTERNDEF PrintA:PROC

.CONST
GCF_CAP_PATTERNS   EQU 1024
GCF_PATTERN_SZ     EQU 64

szAbstractOk   BYTE "[GCF] Pattern abstracted",13,10,0
szNewline      BYTE 13,10,0

; GCF_PATTERN_REC — pattern abstraction record
;   00h pattern_id        DD   ; dense index
;   04h pattern_hash      DQ   ; FNV-1a hash of pattern
;   08h concept_count     DD   ; concepts in pattern
;   0Ch confidence_q16    DD   ; pattern confidence
;   10h total = 24 bytes
GCF_PATTERN_REC STRUCT 8
    pattern_id          DD ?
    pattern_hash        DQ ?
    concept_count       DD ?
    confidence_q16      DD ?
    reserved            DD 2 DUP(?)
GCF_PATTERN_REC ENDS

.DATA?
ALIGN 8
g_PatternTable   GCF_PATTERN_REC GCF_CAP_PATTERNS DUP(<>)
g_PatternCount   DD ?

.CODE

; ------------------------------------------------------------------------------
; GCF_AbstractPattern(RCX = pState, RDX = pattern_buf, R8D = patternLen) -> RAX = pattern_id / err
; Abstracts a pattern buffer into a reusable pattern record
; ==============================================================================
GCF_AbstractPattern PROC FRAME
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
    mov     rsi, rdx                 ; rsi = pattern_buf
    mov     r12d, r8d                ; r12d = patternLen

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args

    test    rsi, rsi
    jz      @@fail_args
    test    r12d, r12d
    jz      @@fail_args

    ; Check pattern capacity
    cmp     DWORD PTR [g_PatternCount], GCF_CAP_PATTERNS
    jae     @@fail_capacity

    ; Compute FNV-1a hash of pattern
    mov     rax, 14695981039346656037   ; FNV_OFFSET_BASIS
    mov     r8, 1099511628211            ; FNV_PRIME
    xor     r9, r9                       ; r9 = index

@@hash_loop:
    cmp     r9, r12
    jae     @@hash_done
    movzx   r10d, BYTE PTR [rsi + r9]
    xor     rax, r10
    imul    rax, r8
    inc     r9
    jmp     @@hash_loop

@@hash_done:
    test    rax, rax
    jnz     @@hash_ok
    mov     rax, 1                     ; reserve 0 for empty
@@hash_ok:

    ; Write pattern record
    mov     ecx, DWORD PTR [g_PatternCount]
    lea     rdi, g_PatternTable
    imul    rcx, 24                   ; * sizeof(GCF_PATTERN_REC)
    add     rdi, rcx                  ; rdi = &g_PatternTable[count]

    mov     DWORD PTR [rdi], ecx              ; pattern_id
    mov     QWORD PTR [rdi + 8], rax          ; pattern_hash
    mov     DWORD PTR [rdi + 16], r12d        ; concept_count
    mov     DWORD PTR [rdi + 20], 8000h       ; confidence_q16 = 0.5 initial
    mov     DWORD PTR [rdi + 28], 0           ; reserved
    mov     DWORD PTR [rdi + 32], 0           ; reserved

    ; Increment count
    inc     DWORD PTR [g_PatternCount]

    mov     eax, ecx                 ; return pattern_id
    jmp     @@done

@@fail_args:
    mov     eax, GCF_ERR_ARGS
    jmp     @@done

@@fail_capacity:
    mov     eax, GCF_ERR_CAPACITY
    jmp     @@done

@@done:
    add     rsp, 32
    pop     rdi
    pop     rsi
    pop     rbx
    ret
GCF_AbstractPattern ENDP

; ------------------------------------------------------------------------------
; GCF_ExtractPattern(RCX = pState, RDX = concept_id) -> RAX = pattern_id / err
; Extracts a pattern associated with a concept
; ==============================================================================
GCF_ExtractPattern PROC FRAME
    push    rbx
    .PUSHREG rbx
    sub     rsp, 32
    .ALLOCSTACK 32
    .ENDPROLOG

    mov     rbx, rcx

    cmp     DWORD PTR [rbx], GCF_MAGIC
    jne     @@fail_args_ext

    ; Search pattern table for matching concept_count or hash
    ; Simplified: return first pattern if any exist
    cmp     DWORD PTR [g_PatternCount], 0
    je      @@no_patterns

    mov     eax, 0                   ; return first pattern_id
    jmp     @@done_ext

@@no_patterns:
    mov     eax, -1                  ; no patterns
    jmp     @@done_ext

@@fail_args_ext:
    mov     eax, GCF_ERR_ARGS
@@done_ext:
    add     rsp, 32
    pop     rbx
    ret
GCF_ExtractPattern ENDP

END
