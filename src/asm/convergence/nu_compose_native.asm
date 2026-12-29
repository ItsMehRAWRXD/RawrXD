; ============================================================================
; nu_compose_native.asm — Bounded computational composition
; Executes a program of acquired primitive operations on a workspace
; Windows x64 MASM, zero CRT
; ============================================================================
OPTION CASEMAP:NONE

EXTERN ni_eval:PROC

PUBLIC nc_execute

NC_MAX_STEPS EQU 256
NC_MAX_SLOTS EQU 256

NC_STEP STRUCT 8

    Operation       QWORD ?
    InputA          QWORD ?
    InputB          QWORD ?
    Destination     QWORD ?

NC_STEP ENDS

.code

; ---------------------------------------------------------------------------
; nc_execute — execute expression program
; RCX = NC_STEP array, RDX = step count, R8 = workspace, R9 = slot count
; RAX = 1 on success
; ---------------------------------------------------------------------------

nc_execute PROC FRAME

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

    sub     rsp, 20h
    .allocstack 20h

    .endprolog

    mov     rsi, rcx
    mov     rdi, rdx
    mov     r12, r8
    mov     r13, r9

    test    rsi, rsi
    jz      nce_fail

    test    r12, r12
    jz      nce_fail

    test    rdi, rdi
    jz      nce_fail

    cmp     rdi, NC_MAX_STEPS
    ja      nce_fail

    test    r13, r13
    jz      nce_fail

    cmp     r13, NC_MAX_SLOTS
    ja      nce_fail

    mov     rax, rdi
    shl     rax, 5
    add     rax, rsi
    jc        nce_fail

    mov     rax, r13
    shl     rax, 3
    add     rax, r12
    jc        nce_fail

nce_loop:

    mov     rax, [rsi].NC_STEP.InputA

    cmp     rax, r13
    jae       nce_fail

    mov     rdx, [r12+rax*8]

    mov     rax, [rsi].NC_STEP.InputB

    cmp     rax, r13
    jae       nce_fail

    mov     r8, [r12+rax*8]

    mov     rbx, [rsi].NC_STEP.Destination

    cmp     rbx, r13
    jae       nce_fail

    mov     rcx, [rsi].NC_STEP.Operation

    cmp     rcx, 16
    ja        nce_fail

    call    ni_eval

    test    edx, edx
    jz        nce_fail

    mov     [r12+rbx*8], rax

    add       rsi, SIZEOF NC_STEP

    dec       rdi
    jnz       nce_loop

    mov       eax, 1
    jmp       nce_done

nce_fail:

    xor       eax, eax

nce_done:

    add       rsp, 20h

    pop       r13
    pop       r12
    pop       rdi
    pop       rsi
    pop       rbx

    ret

nc_execute ENDP

END
