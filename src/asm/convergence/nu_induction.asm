; ============================================================================
; nu_induction.asm — Bounded hypothesis induction engine
; Discovers which of 16 computational primitives explains examples
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

NU_OP_ADD       EQU 1
NU_OP_SUB       EQU 2
NU_OP_MUL       EQU 3
NU_OP_MIN       EQU 4
NU_OP_MAX       EQU 5
NU_OP_AND       EQU 6
NU_OP_OR        EQU 7
NU_OP_XOR       EQU 8
NU_OP_EQ        EQU 9
NU_OP_LT        EQU 10
NU_OP_GT        EQU 11
NU_OP_SHL       EQU 12
NU_OP_SHR       EQU 13
NU_OP_DIV       EQU 14
NU_OP_MOD       EQU 15
NU_OP_GCD       EQU 16

NU_OP_COUNT     EQU 16
NU_MAX_TRIALS   EQU 1000000

NU_EXAMPLE STRUCT 8

    A           QWORD ?
    B           QWORD ?
    Expected    QWORD ?

NU_EXAMPLE ENDS

PUBLIC ni_eval
PUBLIC ni_match
PUBLIC ni_discover

; ---------------------------------------------------------------------------
; ni_eval — evaluate operation on two inputs
; RCX = op ID, RDX = A, R8 = B
; RAX = result, RDX = 1 valid / 0 invalid
; ---------------------------------------------------------------------------

.code

ni_eval PROC

    mov     rax, rdx

    cmp     ecx, NU_OP_ADD
    je      nie_add

    cmp     ecx, NU_OP_SUB
    je      nie_sub

    cmp     ecx, NU_OP_MUL
    je      nie_mul

    cmp     ecx, NU_OP_MIN
    je      nie_min

    cmp     ecx, NU_OP_MAX
    je      nie_max

    cmp     ecx, NU_OP_AND
    je      nie_and

    cmp     ecx, NU_OP_OR
    je      nie_or

    cmp     ecx, NU_OP_XOR
    je      nie_xor

    cmp     ecx, NU_OP_EQ
    je      nie_eq

    cmp     ecx, NU_OP_LT
    je      nie_lt

    cmp     ecx, NU_OP_GT
    je      nie_gt

    cmp     ecx, NU_OP_SHL
    je      nie_shl

    cmp     ecx, NU_OP_SHR
    je      nie_shr

    cmp     ecx, NU_OP_DIV
    je      nie_div

    cmp     ecx, NU_OP_MOD
    je      nie_mod

    cmp     ecx, NU_OP_GCD
    je      nie_gcd

    jmp     nie_invalid

nie_add:

    add     rax, r8
    jmp     nie_ok

nie_sub:

    sub     rax, r8
    jmp     nie_ok

nie_mul:

    imul    rax, r8
    jmp     nie_ok

nie_min:

    cmp     rax, r8
    cmova   rax, r8
    jmp     nie_ok

nie_max:

    cmp     rax, r8
    cmovb   rax, r8
    jmp     nie_ok

nie_and:

    and     rax, r8
    jmp     nie_ok

nie_or:

    or      rax, r8
    jmp     nie_ok

nie_xor:

    xor     rax, r8
    jmp     nie_ok

nie_eq:

    cmp     rax, r8
    sete    al
    movzx   eax, al
    jmp     nie_ok

nie_lt:

    cmp     rax, r8
    setb    al
    movzx   eax, al
    jmp     nie_ok

nie_gt:

    cmp     rax, r8
    seta    al
    movzx   eax, al
    jmp     nie_ok

nie_shl:

    cmp     r8, 63
    ja      nie_invalid

    mov     ecx, r8d

    shl     rax, cl
    jmp     nie_ok

nie_shr:

    cmp     r8, 63
    ja      nie_invalid

    mov     ecx, r8d

    shr     rax, cl
    jmp     nie_ok

nie_div:

    test    r8, r8
    jz      nie_invalid

    xor     edx, edx
    div     r8
    jmp     nie_ok

nie_mod:

    test    r8, r8
    jz      nie_invalid

    xor     edx, edx
    div     r8
    mov     rax, rdx
    jmp     nie_ok

nie_gcd:

    test    r8, r8
    jz      nie_ok

nie_gcd_loop:

    xor     edx, edx
    div     r8

    mov     rax, r8
    mov     r8, rdx

    test    r8, r8
    jnz     nie_gcd_loop

nie_ok:

    mov     edx, 1
    ret

nie_invalid:

    xor     eax, eax
    xor     edx, edx

    ret

ni_eval ENDP

; ---------------------------------------------------------------------------
; ni_match — test if operation matches all examples
; RCX = op ID, RDX = example array, R8 = count
; RAX = 1 if all match
; ---------------------------------------------------------------------------

ni_match PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    push    rdi
    .pushreg rdi

    sub     rsp, 20h
    .allocstack 20h

    .endprolog

    mov     ebx, ecx
    mov     rsi, rdx
    mov     rdi, r8

    test    rsi, rsi
    jz      nim_fail

    test    rdi, rdi
    jz      nim_fail

    cmp     rdi, NU_MAX_TRIALS
    ja      nim_fail

    mov     rax, rdi

    imul    rax, SIZEOF NU_EXAMPLE

    add     rax, rsi
    jc        nim_fail

nim_loop:

    mov     ecx, ebx

    mov     rdx, [rsi].NU_EXAMPLE.A
    mov     r8, [rsi].NU_EXAMPLE.B

    call    ni_eval

    test    edx, edx
    jz        nim_fail

    cmp     rax, [rsi].NU_EXAMPLE.Expected
    jne       nim_fail

    add     rsi, SIZEOF NU_EXAMPLE

    dec     rdi
    jnz       nim_loop

    mov     eax, 1
    jmp       nim_done

nim_fail:

    xor     eax, eax

nim_done:

    add     rsp, 20h

    pop     rdi
    pop     rsi
    pop     rbx

    ret

ni_match ENDP

; ---------------------------------------------------------------------------
; ni_discover — find unique operation matching training, validate on held-out
; RCX = training, RDX = training count, R8 = held-out, R9 = held-out count
; RAX = op ID or 0 if unknown/ambiguous
; ---------------------------------------------------------------------------

ni_discover PROC FRAME

    push    rbx
    .pushreg rbx

    push    rsi
    .pushreg rsi

    push    rdi
    .pushreg rdi

    push    r12
    .pushreg r12

    push    r13
    .pushreg r13

    push    r14
    .pushreg r14

    sub     rsp, 28h
    .allocstack 28h

    .endprolog

    mov     rsi, rcx
    mov     rdi, rdx
    mov     r12, r8
    mov     r13, r9

    mov     ebx, 1
    xor     r14d, r14d

    test    rsi, rsi
    jz      nid_fail

    test    r12, r12
    jz      nid_fail

    test    rdi, rdi
    jz      nid_fail

    test    r13, r13
    jz      nid_fail

nid_loop:

    mov     ecx, ebx
    mov     rdx, rsi
    mov     r8, rdi

    call    ni_match

    test    eax, eax
    jz        nid_next

    test    r14d, r14d
    jnz       nid_fail

    mov     r14d, ebx

nid_next:

    inc     ebx

    cmp     ebx, NU_OP_COUNT
    jbe     nid_loop

    test    r14d, r14d
    jz        nid_fail

    mov     ecx, r14d
    mov     rdx, r12
    mov     r8, r13

    call    ni_match

    test    eax, eax
    jz        nid_fail

    mov     eax, r14d
    jmp       nid_done

nid_fail:

    xor     eax, eax

nid_done:

    add     rsp, 28h

    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx

    ret

ni_discover ENDP

END
