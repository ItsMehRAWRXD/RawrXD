; ============================================================================
; RawrXD_Pyre_RoPE.asm  --  Native Pyre rotary positional embedding (MASM x64)
; ============================================================================
;   int asm_pyre_rope(float* data, uint32_t seqLen, uint32_t headDim,
;                     uint32_t seqOffset, float theta);
;       RCX=data  RDX=seqLen  R8D=headDim  R9D=seqOffset  [RSP+28h]=theta
;
; Adjacent-pair rotation:
;   pos = seqOffset + p
;   freq = theta^(-d/headDim)
;   angle = pos * freq
;   (a,b) = (row[d], row[d+1])
;   row[d]   = a*cos - b*sin
;   row[d+1] = a*sin + b*cos
;
; Transcendentals via x87 (FYL2X/F2XM1/FSCALE/FSINCOS). No CRT, no external
; symbol. Caller-owned buffers; headDim must be even; theta > 0.
; ============================================================================

OPTION CASEMAP:NONE

.code

PUBLIC asm_pyre_rope

asm_pyre_rope PROC FRAME
    sub rsp, 128
    .allocstack 128
    .endprolog

    test rcx, rcx
    jz rope_bad
    test rdx, rdx
    jz rope_bad
    test r8d, r8d
    jz rope_bad
    mov eax, r8d
    and eax, 1
    jnz rope_bad                       ; headDim must be even

    mov [rsp+0], rcx                   ; data
    mov [rsp+8], rdx                   ; seqLen
    mov [rsp+16], r8                   ; headDim
    mov [rsp+24], r9                   ; seqOffset

    movss xmm0, DWORD PTR [rsp+0A8h]   ; theta (5th arg: 28h + 80h)
    cvtss2sd xmm0, xmm0
    movsd QWORD PTR [rsp+32], xmm0               ; theta (double)
    xorpd xmm1, xmm1
    comisd xmm0, xmm1
    jbe rope_bad                       ; theta <= 0 or NaN

    mov r10d, 0
    mov [rsp+40], r10                  ; p = 0
rope_p:
    mov r10, [rsp+40]
    cmp r10, [rsp+8]
    jae rope_ok

    mov rax, [rsp+24]                  ; seqOffset
    add rax, r10                       ; position = seqOffset + p
    mov [rsp+120], rax

    mov rax, [rsp+16]                  ; headDim
    imul rax, r10                      ; p*headDim
    shl rax, 2
    add rax, [rsp+0]
    mov [rsp+104], rax                 ; row

    mov r10d, 0
    mov [rsp+48], r10                  ; d = 0
rope_d:
    mov r10, [rsp+48]
    cmp r10, [rsp+16]
    jae rope_next_p

    ; exponent = -d/headDim
    cvtsi2sd xmm0, r10
    cvtsi2sd xmm1, QWORD PTR [rsp+16]
    divsd xmm0, xmm1
    xorpd xmm1, xmm1
    subsd xmm1, xmm0
    movsd QWORD PTR [rsp+112], xmm1              ; exponent

    ; y = exponent * log2(theta); freq = 2^y
    fld QWORD PTR [rsp+32]             ; theta
    fld QWORD PTR [rsp+112]            ; exponent
    fyl2x                              ; st0 = exponent*log2(theta)
    fld st(0)
    frndint
    fxch st(1)
    fsub st(0), st(1)
    f2xm1
    fld1
    faddp st(1), st(0)
    fscale
    fstp st(1)
    fstp QWORD PTR [rsp+56]            ; freq

    ; angle = position * freq
    fld QWORD PTR [rsp+56]
    fild QWORD PTR [rsp+120]
    fmulp st(1), st(0)
    fstp QWORD PTR [rsp+64]            ; angle

    ; fsincos: ST0=cos, ST1=sin
    fld QWORD PTR [rsp+64]
    fsincos
    fstp QWORD PTR [rsp+72]            ; cos
    fstp QWORD PTR [rsp+80]            ; sin

    ; a = row[d], b = row[d+1]
    mov rax, [rsp+104]
    mov r10, [rsp+48]
    movss xmm0, DWORD PTR [rax+r10*4]
    cvtss2sd xmm0, xmm0
    movsd QWORD PTR [rsp+88], xmm0               ; a
    movss xmm0, DWORD PTR [rax+r10*4+4]
    cvtss2sd xmm0, xmm0
    movsd QWORD PTR [rsp+96], xmm0               ; b

    ; row[d] = a*cos - b*sin
    movsd xmm0, QWORD PTR [rsp+88]
    mulsd xmm0, QWORD PTR [rsp+72]
    movsd xmm1, QWORD PTR [rsp+96]
    mulsd xmm1, QWORD PTR [rsp+80]
    subsd xmm0, xmm1
    cvtsd2ss xmm0, xmm0
    movss DWORD PTR [rax+r10*4], xmm0

    ; row[d+1] = a*sin + b*cos
    movsd xmm0, QWORD PTR [rsp+88]
    mulsd xmm0, QWORD PTR [rsp+80]
    movsd xmm1, QWORD PTR [rsp+96]
    mulsd xmm1, QWORD PTR [rsp+72]
    addsd xmm0, xmm1
    cvtsd2ss xmm0, xmm0
    movss DWORD PTR [rax+r10*4+4], xmm0

    mov r10, [rsp+48]
    add r10, 2
    mov [rsp+48], r10
    jmp rope_d

rope_next_p:
    mov r10, [rsp+40]
    inc r10
    mov [rsp+40], r10
    jmp rope_p

rope_ok:
    xor eax, eax
    jmp rope_done
rope_bad:
    mov eax, -1
rope_done:
    add rsp, 128
    ret
asm_pyre_rope ENDP

END