INCLUDE rgie.inc
EXTERN GetProcessHeap:PROC
EXTERN HeapAlloc:PROC
EXTERN HeapFree:PROC
EXTERN GetStdHandle:PROC
EXTERN WriteFile:PROC
EXTERN ExitProcess:PROC
__IMPL_rgie_contradiction_check EQU 1
__IMPL_rgie_contradiction_scan_claims EQU 1
; ==============================================================================
; RGIE ??? Contradiction Detection Module (`rgie_contradiction.asm`)
; Pure x64 MASM | Zero Deps | No CRT | Polarity & Negation Clash Detection
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC rgie_contradiction_check
PUBLIC rgie_contradiction_scan_claims

.CONST
FNV_OFFSET_BASIS        EQU 14695981039346656037
FNV_PRIME               EQU 1099511628211

; Claim Descriptor (32 bytes):
;   [+0]  subject_hash  (QWORD)
;   [+8]  predicate_hash(QWORD)
;   [+16] object_hash   (QWORD)
;   [+24] polarity      (DWORD: +1 = affirmed, -1 = negated, 0 = neutral)
;   [+28] confidence_q16(DWORD: Q16.16)
CLAIM_SIZE              EQU 32
CLM_SUBJ                EQU 0
CLM_PRED                EQU 8
CLM_OBJ                 EQU 16
CLM_POL                 EQU 24
CLM_CONF                EQU 28

.CODE

; ------------------------------------------------------------------------------
; rgie_contradiction_check(RCX = const CLAIM* a, RDX = const CLAIM* b) -> EAX = 1/0
; Returns 1 if Claim A and Claim B share (subject, predicate, object) with
; opposite polarities (+1 vs -1), or share (subject, predicate) with mutually
; exclusive objects when both are affirmed.
; ------------------------------------------------------------------------------
rgie_contradiction_check PROC FRAME
    @@rgie_contradiction_check_endprolog
    test    rcx, rcx
    jz      @@no_clash
    test    rdx, rdx
    jz      @@no_clash

    ; Must share subject and predicate
    mov     rax, QWORD PTR [rcx + CLM_SUBJ]
    cmp     rax, QWORD PTR [rdx + CLM_SUBJ]
    jne     @@no_clash

    mov     rax, QWORD PTR [rcx + CLM_PRED]
    cmp     rax, QWORD PTR [rdx + CLM_PRED]
    jne     @@no_clash

    mov     r8d, DWORD PTR [rcx + CLM_POL]
    mov     r9d, DWORD PTR [rdx + CLM_POL]

    mov     rax, QWORD PTR [rcx + CLM_OBJ]
    cmp     rax, QWORD PTR [rdx + CLM_OBJ]
    jne     @@diff_obj

    ; Same (S, P, O): clash if polarity signs oppose (r8d * r9d < 0)
    imul    r8d, r9d
    test    r8d, r8d
    js      @@clash
    jmp     @@no_clash

@@diff_obj:
    ; Same (S, P) with different O: clash if both strongly affirmed (+1 and +1)
    cmp     r8d, 1
    jne     @@no_clash
    cmp     r9d, 1
    jne     @@no_clash

@@clash:
    mov     eax, 1
    ret

@@no_clash:
    xor     eax, eax
    ret
rgie_contradiction_check ENDP

; ------------------------------------------------------------------------------
; rgie_contradiction_scan_claims(RCX = const CLAIM* claims, RDX = count,
;                                R8 = DWORD* out_idx_a, R9 = DWORD* out_idx_b)
; Scans an array of claims for the first contradicting pair.
; Returns EAX = 1 if contradiction found (writes indices), 0 if all consistent.
; ------------------------------------------------------------------------------
rgie_contradiction_scan_claims PROC FRAME
    push    rbx
    @@rgie_contradiction_scan_claims_pushreg rbx
    push    rsi
    @@rgie_contradiction_scan_claims_pushreg rsi
    push    rdi
    @@rgie_contradiction_scan_claims_pushreg rdi
    push    r12
    @@rgie_contradiction_scan_claims_pushreg r12
    push    r13
    @@rgie_contradiction_scan_claims_pushreg r13
    sub     rsp, 32
    @@rgie_contradiction_scan_claims_allocstack 32
    @@rgie_contradiction_scan_claims_endprolog

    test    rcx, rcx
    jz      @@scan_clean
    cmp     rdx, 2
    jb      @@scan_clean

    mov     rbx, rcx                    ; claims base
    mov     rsi, rdx                    ; count
    mov     r12, r8                     ; out_idx_a
    mov     r13, r9                     ; out_idx_b
    xor     edi, edi                    ; i = 0

@@outer_i:
    lea     rax, [rdi + 1]
    cmp     rax, rsi
    jae     @@scan_clean
    mov     r10, rax                    ; j = i + 1

@@inner_j:
    cmp     r10, rsi
    jae     @@next_i

    mov     rcx, rdi
    shl     rcx, 5
    add     rcx, rbx                    ; &claims[i]

    mov     rdx, r10
    shl     rdx, 5
    add     rdx, rbx                    ; &claims[j]

    push    r10
    sub     rsp, 40
    call    rgie_contradiction_check
    add     rsp, 40
    pop     r10

    test    eax, eax
    jnz     @@found_pair

    inc     r10
    jmp     @@inner_j

@@next_i:
    inc     edi
    jmp     @@outer_i

@@found_pair:
    test    r12, r12
    jz      @@skip_a
    mov     DWORD PTR [r12], edi
@@skip_a:
    test    r13, r13
    jz      @@skip_b
    mov     DWORD PTR [r13], r10d
@@skip_b:
    mov     eax, 1
    jmp     @@scan_exit

@@scan_clean:
    xor     eax, eax
@@scan_exit:
    add     rsp, 32
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
rgie_contradiction_scan_claims ENDP

END
