; ============================================================================
; RawrXD_Pyre_Transcendental.asm  --  Native Pyre SiLU + Softmax (MASM x64)
; ============================================================================
;   int asm_pyre_silu(float* data, uint32_t count);
;       RCX=data  EDX=count
;   int asm_pyre_softmax(float* data, uint32_t count);
;       RCX=data  EDX=count
;
; exp() is computed with the x87 FPU (F2XM1/FSCALE) -- no CRT, no external
; symbol, no lookup table. Internal leaf helper pyre_exp_neg computes exp(x)
; for x <= 0.
; ============================================================================

OPTION CASEMAP:NONE

.const
pyre_log2e REAL8 1.4426950408889634074
pyre_one   REAL8 1.0
pyre_min   REAL8 -745.0

.code

PUBLIC asm_pyre_silu
PUBLIC asm_pyre_softmax

; ---- internal: xmm0 = x (double, <= 0) -> xmm0 = exp(x) -------------------
pyre_exp_neg PROC
    comisd xmm0, QWORD PTR [pyre_min]
    jb exp_zero
    mulsd  xmm0, QWORD PTR [pyre_log2e]
    sub rsp, 8
    movsd QWORD PTR [rsp], xmm0
    fld QWORD PTR [rsp]
    fld st(0)
    frndint
    fxch st(1)
    fsub st(0), st(1)
    f2xm1
    fld1
    faddp st(1), st(0)
    fscale
    fstp st(1)
    fstp QWORD PTR [rsp]
    movsd xmm0, QWORD PTR [rsp]
    add rsp, 8
    ret
exp_zero:
    xorpd xmm0, xmm0
    ret
pyre_exp_neg ENDP

; ---- SiLU: x>=0 -> x/(1+exp(-x)); x<0 -> x*exp(x)/(1+exp(x)) --------------
asm_pyre_silu PROC FRAME
    sub rsp, 56
    .allocstack 56
    .endprolog

    test rcx, rcx
    jz silu_bad
    test edx, edx
    jz silu_bad

    xor r8d, r8d
silu_loop:
    movss xmm0, DWORD PTR [rcx+r8*4]
    cvtss2sd xmm0, xmm0
    movsd QWORD PTR [rsp+32], xmm0       ; save x
    xorpd xmm1, xmm1
    comisd xmm0, xmm1
    jb silu_neg

    ; x >= 0
    subsd xmm1, xmm0                     ; -x
    movapd xmm0, xmm1
    call pyre_exp_neg                    ; exp(-x)
    addsd xmm0, QWORD PTR [pyre_one]
    movsd xmm1, QWORD PTR [rsp+32]
    divsd xmm1, xmm0
    jmp silu_store

silu_neg:
    ; xmm0 = x (< 0)
    call pyre_exp_neg                    ; exp(x)
    movsd xmm1, QWORD PTR [rsp+32]
    mulsd xmm1, xmm0
    addsd xmm0, QWORD PTR [pyre_one]
    divsd xmm1, xmm0

silu_store:
    cvtsd2ss xmm1, xmm1
    movss DWORD PTR [rcx+r8*4], xmm1
    inc r8d
    cmp r8d, edx
    jb silu_loop

    xor eax, eax
    jmp silu_done
silu_bad:
    mov eax, -1
silu_done:
    add rsp, 56
    ret
asm_pyre_silu ENDP

; ---- stable softmax -------------------------------------------------------
asm_pyre_softmax PROC FRAME
    sub rsp, 64
    .allocstack 64
    .endprolog

    test rcx, rcx
    jz sm_bad
    test edx, edx
    jz sm_bad

    movss xmm0, DWORD PTR [rcx]          ; running max
    xor r8d, r8d
sm_max:
    maxss xmm0, DWORD PTR [rcx+r8*4]
    inc r8d
    cmp r8d, edx
    jb sm_max
    cvtss2sd xmm0, xmm0
    movsd QWORD PTR [rsp+32], xmm0       ; max (double)

    xorpd xmm0, xmm0
    movsd QWORD PTR [rsp+40], xmm0       ; sum = 0
    xor r8d, r8d
sm_sum:
    movss xmm0, DWORD PTR [rcx+r8*4]
    cvtss2sd xmm0, xmm0
    subsd xmm0, QWORD PTR [rsp+32]
    call pyre_exp_neg
    addsd xmm0, QWORD PTR [rsp+40]
    movsd QWORD PTR [rsp+40], xmm0
    inc r8d
    cmp r8d, edx
    jb sm_sum

    xor r8d, r8d
sm_norm:
    movss xmm0, DWORD PTR [rcx+r8*4]
    cvtss2sd xmm0, xmm0
    subsd xmm0, QWORD PTR [rsp+32]
    call pyre_exp_neg
    divsd xmm0, QWORD PTR [rsp+40]
    cvtsd2ss xmm0, xmm0
    movss DWORD PTR [rcx+r8*4], xmm0
    inc r8d
    cmp r8d, edx
    jb sm_norm

    xor eax, eax
    jmp sm_done
sm_bad:
    mov eax, -1
sm_done:
    add rsp, 64
    ret
asm_pyre_softmax ENDP

END