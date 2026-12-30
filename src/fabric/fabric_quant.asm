; fabric_quant.asm - x64 MASM decoders and row kernels for the GGML tensor
; types used by the DeepSeek R1 and Kimi K2 Q4_K_M checkpoints.
; Requires AVX2, FMA3 and F16C. No CRT dependency.
;
;   void  FabricQuantDequant(uint32 type, const uint8* src, float* dst, uint64 n)
;   float FabricQuantDot(uint32 type, const uint8* row, const float* x, uint64 n)
;   void  FabricQuantAxpy(uint32 type, const uint8* row, float s, float* out, uint64 n)

T_F32   EQU 0
T_F16   EQU 1
T_Q8_0  EQU 8
T_Q4_K  EQU 12
T_Q5_K  EQU 13
T_Q6_K  EQU 14
T_BF16  EQU 30

M_STORE EQU 0
M_DOT   EQU 1
M_AXPY  EQU 2

; Frame layout (rsp is 32-byte aligned after setup).
F_BUF   EQU 0          ; 32 decoded floats
F_SAVE  EQU 128        ; xmm6-xmm15
F_TAIL  EQU 288
F_S     EQU 292
F_SIZE  EQU 320

.const
ALIGN 16
kM4     DB 16 DUP(0Fh)
kM2     DB 16 DUP(03h)
kC16    DB 16 DUP(10h)
kC32    DB 16 DUP(20h)
kSign   DD 80000000h, 0, 0, 0
kOne    REAL8 1.0

.code

; H2F: xmm0 <- float(word [mem])
H2F MACRO mem
    movzx   eax, WORD PTR mem
    vmovd   xmm0, eax
    vcvtph2ps xmm0, xmm0
ENDM

; Decode one 32-element group of a quantized block into [rsp+F_BUF].
; In: r12d = type, r13 = block, r14d = group index (0..7).
; Clobbers rax, rcx, rdx, r8-r11, xmm0-xmm5. Called with the frame at [rsp+8].
Decode32 PROC
    lea     r11, [rsp+8+F_BUF]
    cmp     r12d, T_Q8_0
    jne     d_k
    H2F     [r13]
    vbroadcastss ymm4, xmm0
    xor     ecx, ecx
d_q8:
    vpmovsxbd ymm0, QWORD PTR [r13+2+rcx]
    vcvtdq2ps ymm0, ymm0
    vmulps  ymm0, ymm0, ymm4
    vmovups YMMWORD PTR [r11+rcx*4], ymm0
    add     ecx, 8
    cmp     ecx, 32
    jb      d_q8
    ret

d_k:
    cmp     r12d, T_Q6_K
    je      d_q6
    ; Q4_K / Q5_K scale and min for group r14d.
    lea     r8, [r13+4]
    mov     ecx, r14d
    cmp     ecx, 4
    jae     d_hi
    movzx   edx, BYTE PTR [r8+rcx]
    and     edx, 63
    movzx   r9d, BYTE PTR [r8+rcx+4]
    and     r9d, 63
    jmp     d_sm
d_hi:
    movzx   edx, BYTE PTR [r8+rcx+4]
    mov     r9d, edx
    and     edx, 0Fh
    shr     r9d, 4
    movzx   eax, BYTE PTR [r8+rcx-4]
    shr     eax, 6
    shl     eax, 4
    or      edx, eax
    movzx   eax, BYTE PTR [r8+rcx]
    shr     eax, 6
    shl     eax, 4
    or      r9d, eax
d_sm:
    H2F     [r13]
    vcvtsi2ss xmm1, xmm1, edx
    vmulss  xmm4, xmm0, xmm1
    vbroadcastss ymm4, xmm4
    H2F     [r13+2]
    vxorps  xmm0, xmm0, XMMWORD PTR [kSign]
    vcvtsi2ss xmm1, xmm1, r9d
    vmulss  xmm5, xmm0, xmm1
    vbroadcastss ymm5, xmm5
    mov     r8d, r14d
    shr     r8d, 1
    shl     r8d, 5
    cmp     r12d, T_Q5_K
    je      d_q5
    lea     r8, [r13+16+r8]
    jmp     d_q
d_q5:
    lea     r8, [r13+48+r8]
    mov     ecx, r14d
    mov     eax, 1
    shl     eax, cl
    vmovd   xmm3, eax
    vpbroadcastb xmm3, xmm3
d_q:
    xor     ecx, ecx
d_ql:
    vmovq   xmm0, QWORD PTR [r8+rcx]
    test    r14d, 1
    jz      d_lo
    vpsrlw  xmm0, xmm0, 4
d_lo:
    vpand   xmm0, xmm0, XMMWORD PTR [kM4]
    cmp     r12d, T_Q5_K
    jne     d_out
    vmovq   xmm1, QWORD PTR [r13+16+rcx]
    vpand   xmm1, xmm1, xmm3
    vpcmpeqb xmm1, xmm1, xmm3
    vpand   xmm1, xmm1, XMMWORD PTR [kC16]
    vpor    xmm0, xmm0, xmm1
d_out:
    vpmovzxbd ymm0, xmm0
    vcvtdq2ps ymm0, ymm0
    vfmadd213ps ymm0, ymm4, ymm5
    vmovups YMMWORD PTR [r11+rcx*4], ymm0
    add     ecx, 8
    cmp     ecx, 32
    jb      d_ql
    ret

d_q6:
    H2F     [r13+208]
    vmovaps xmm2, xmm0
    mov     r9d, r14d
    shr     r9d, 2              ; half
    mov     r10d, r14d
    and     r10d, 3             ; k
    mov     eax, r9d
    shl     eax, 6
    mov     ecx, r10d
    and     ecx, 1
    shl     ecx, 5
    add     eax, ecx
    lea     r8, [r13+rax]       ; ql
    mov     eax, r9d
    shl     eax, 5
    lea     rdx, [r13+128+rax]  ; qh
    lea     eax, [r10*2]
    vmovd   xmm3, eax
    lea     eax, [r14*2]
    movsx   ecx, BYTE PTR [r13+192+rax]
    vcvtsi2ss xmm1, xmm1, ecx
    vmulss  xmm4, xmm2, xmm1
    vbroadcastss ymm4, xmm4
    movsx   ecx, BYTE PTR [r13+193+rax]
    vcvtsi2ss xmm1, xmm1, ecx
    vmulss  xmm5, xmm2, xmm1
    vbroadcastss ymm5, xmm5
    xor     ecx, ecx
d_6l:
    vmovq   xmm0, QWORD PTR [r8+rcx]
    cmp     r10d, 2
    jb      d_6lo
    vpsrlw  xmm0, xmm0, 4
d_6lo:
    vpand   xmm0, xmm0, XMMWORD PTR [kM4]
    vmovq   xmm1, QWORD PTR [rdx+rcx]
    vpsrlw  xmm1, xmm1, xmm3
    vpand   xmm1, xmm1, XMMWORD PTR [kM2]
    vpsllw  xmm1, xmm1, 4
    vpor    xmm0, xmm0, xmm1
    vpsubb  xmm0, xmm0, XMMWORD PTR [kC32]
    vpmovsxbd ymm0, xmm0
    vcvtdq2ps ymm0, ymm0
    cmp     ecx, 16
    jae     d_6h
    vmulps  ymm0, ymm0, ymm4
    jmp     d_6s
d_6h:
    vmulps  ymm0, ymm0, ymm5
d_6s:
    vmovups YMMWORD PTR [r11+rcx*4], ymm0
    add     ecx, 8
    cmp     ecx, 32
    jb      d_6l
    ret
Decode32 ENDP

; Shared driver. In: ecx type, rdx src, r8 io, r9 n, eax mode, xmm2 s.
; rsi = io, rdi = n, rbx = offset, r15d = mode.
QuantRun PROC FRAME
    push    rbx
    .pushreg rbx
    push    rsi
    .pushreg rsi
    push    rdi
    .pushreg rdi
    push    rbp
    .pushreg rbp
    push    r12
    .pushreg r12
    push    r13
    .pushreg r13
    push    r14
    .pushreg r14
    push    r15
    .pushreg r15
    mov     rbp, rsp
    .setframe rbp, 0
    .endprolog
    sub     rsp, F_SIZE
    and     rsp, -32
    vmovups XMMWORD PTR [rsp+F_SAVE+0], xmm6
    vmovups XMMWORD PTR [rsp+F_SAVE+16], xmm7
    vmovups XMMWORD PTR [rsp+F_SAVE+32], xmm8
    vmovups XMMWORD PTR [rsp+F_SAVE+48], xmm9
    vmovups XMMWORD PTR [rsp+F_SAVE+64], xmm10
    mov     r12d, ecx
    mov     r13, rdx
    mov     rsi, r8
    mov     rdi, r9
    mov     r15d, eax
    vmovss  DWORD PTR [rsp+F_S], xmm2
    vbroadcastss ymm10, xmm2
    xor     eax, eax
    mov     DWORD PTR [rsp+F_TAIL], eax
    vxorps  ymm6, ymm6, ymm6
    vxorps  ymm7, ymm7, ymm7
    vxorps  ymm8, ymm8, ymm8
    vxorps  ymm9, ymm9, ymm9
    xor     ebx, ebx

    cmp     r12d, T_Q8_0
    je      r_quant
    cmp     r12d, T_Q4_K
    je      r_quant
    cmp     r12d, T_Q5_K
    je      r_quant
    cmp     r12d, T_Q6_K
    je      r_quant
    cmp     r12d, T_F32
    je      r_f32
    cmp     r12d, T_F16
    je      r_half
    cmp     r12d, T_BF16
    je      r_half
    jmp     r_done

r_quant:
    cmp     rbx, rdi
    jae     r_done
    xor     r14d, r14d
r_grp:
    call    Decode32
    lea     r8, [rsp+F_BUF]
    lea     r9, [rsi+rbx*4]
    call    Emit32
    add     rbx, 32
    cmp     r12d, T_Q8_0
    je      r_next
    inc     r14d
    cmp     r14d, 8
    jb      r_grp
r_next:
    mov     eax, 34
    cmp     r12d, T_Q8_0
    je      r_adv
    mov     eax, 144
    cmp     r12d, T_Q4_K
    je      r_adv
    mov     eax, 176
    cmp     r12d, T_Q5_K
    je      r_adv
    mov     eax, 210
r_adv:
    add     r13, rax
    jmp     r_quant

r_f32:
    cmp     r15d, M_STORE
    jne     r_f32d
    mov     rcx, rdi
    mov     rdx, rsi
    mov     r8, r13
    push    rsi
    push    rdi
    mov     rdi, rdx
    mov     rsi, r8
    rep     movsd
    pop     rdi
    pop     rsi
    jmp     r_done
r_f32d:
    cmp     r15d, M_DOT
    jne     r_f32a
r_f32v:
    lea     rax, [rbx+32]
    cmp     rax, rdi
    ja      r_f32t
    lea     r8, [r13+rbx*4]
    lea     r9, [rsi+rbx*4]
    call    Emit32
    add     rbx, 32
    jmp     r_f32v
r_f32t:
    cmp     rbx, rdi
    jae     r_done
    vmovss  xmm0, DWORD PTR [r13+rbx*4]
    vmulss  xmm0, xmm0, DWORD PTR [rsi+rbx*4]
    vaddss  xmm0, xmm0, DWORD PTR [rsp+F_TAIL]
    vmovss  DWORD PTR [rsp+F_TAIL], xmm0
    inc     rbx
    jmp     r_f32t
r_f32a:
    cmp     rbx, rdi
    jae     r_done
    vmovss  xmm0, DWORD PTR [r13+rbx*4]
    vmulss  xmm0, xmm0, DWORD PTR [rsp+F_S]
    vaddss  xmm0, xmm0, DWORD PTR [rsi+rbx*4]
    vmovss  DWORD PTR [rsi+rbx*4], xmm0
    inc     rbx
    jmp     r_f32a

r_half:
    cmp     rbx, rdi
    jae     r_done
    movzx   eax, WORD PTR [r13+rbx*2]
    cmp     r12d, T_BF16
    je      r_bf
    vmovd   xmm0, eax
    vcvtph2ps xmm0, xmm0
    jmp     r_hv
r_bf:
    shl     eax, 16
    vmovd   xmm0, eax
r_hv:
    cmp     r15d, M_STORE
    jne     r_hd
    vmovss  DWORD PTR [rsi+rbx*4], xmm0
    jmp     r_hn
r_hd:
    cmp     r15d, M_DOT
    jne     r_ha
    vmulss  xmm0, xmm0, DWORD PTR [rsi+rbx*4]
    vaddss  xmm0, xmm0, DWORD PTR [rsp+F_TAIL]
    vmovss  DWORD PTR [rsp+F_TAIL], xmm0
    jmp     r_hn
r_ha:
    vmulss  xmm0, xmm0, DWORD PTR [rsp+F_S]
    vaddss  xmm0, xmm0, DWORD PTR [rsi+rbx*4]
    vmovss  DWORD PTR [rsi+rbx*4], xmm0
r_hn:
    inc     rbx
    jmp     r_half

r_done:
    vaddps  ymm0, ymm6, ymm7
    vaddps  ymm1, ymm8, ymm9
    vaddps  ymm0, ymm0, ymm1
    vextractf128 xmm1, ymm0, 1
    vaddps  xmm0, xmm0, xmm1
    vmovhlps xmm1, xmm0, xmm0
    vaddps  xmm0, xmm0, xmm1
    vshufps xmm1, xmm0, xmm0, 1
    vaddss  xmm0, xmm0, xmm1
    vaddss  xmm0, xmm0, DWORD PTR [rsp+F_TAIL]
    vmovups xmm6, XMMWORD PTR [rsp+F_SAVE+0]
    vmovups xmm7, XMMWORD PTR [rsp+F_SAVE+16]
    vmovups xmm8, XMMWORD PTR [rsp+F_SAVE+32]
    vmovups xmm9, XMMWORD PTR [rsp+F_SAVE+48]
    vmovups xmm10, XMMWORD PTR [rsp+F_SAVE+64]
    vzeroupper
    mov     rsp, rbp
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rbp
    pop     rdi
    pop     rsi
    pop     rbx
    ret
QuantRun ENDP

; r8 = 32 decoded weights, r9 = io position, r15d = mode.
Emit32 PROC
    vmovups ymm0, YMMWORD PTR [r8]
    vmovups ymm1, YMMWORD PTR [r8+32]
    vmovups ymm2, YMMWORD PTR [r8+64]
    vmovups ymm3, YMMWORD PTR [r8+96]
    cmp     r15d, M_DOT
    je      e_dot
    cmp     r15d, M_AXPY
    je      e_axpy
    jmp     e_st
e_dot:
    vfmadd231ps ymm6, ymm0, YMMWORD PTR [r9]
    vfmadd231ps ymm7, ymm1, YMMWORD PTR [r9+32]
    vfmadd231ps ymm8, ymm2, YMMWORD PTR [r9+64]
    vfmadd231ps ymm9, ymm3, YMMWORD PTR [r9+96]
    ret
e_axpy:
    vfmadd213ps ymm0, ymm10, YMMWORD PTR [r9]
    vfmadd213ps ymm1, ymm10, YMMWORD PTR [r9+32]
    vfmadd213ps ymm2, ymm10, YMMWORD PTR [r9+64]
    vfmadd213ps ymm3, ymm10, YMMWORD PTR [r9+96]
e_st:
    vmovups YMMWORD PTR [r9], ymm0
    vmovups YMMWORD PTR [r9+32], ymm1
    vmovups YMMWORD PTR [r9+64], ymm2
    vmovups YMMWORD PTR [r9+96], ymm3
    ret
Emit32 ENDP

PUBLIC FabricQuantDequant
FabricQuantDequant PROC
    mov     eax, M_STORE
    vxorps  xmm2, xmm2, xmm2
    jmp     QuantRun
FabricQuantDequant ENDP

PUBLIC FabricQuantDot
FabricQuantDot PROC
    mov     eax, M_DOT
    vxorps  xmm2, xmm2, xmm2
    jmp     QuantRun
FabricQuantDot ENDP

PUBLIC FabricQuantAxpy
FabricQuantAxpy PROC
    mov     r8, r9
    mov     r9, QWORD PTR [rsp+40]
    mov     eax, M_AXPY
    jmp     QuantRun
FabricQuantAxpy ENDP

; void FabricRmsNorm(const float* x, const float* g, float* y, uint64 n, float eps)
PUBLIC FabricRmsNorm
FabricRmsNorm PROC
    vxorpd  xmm0, xmm0, xmm0
    xor     eax, eax
n_ss:
    cmp     rax, r9
    jae     n_inv
    vcvtss2sd xmm1, xmm1, DWORD PTR [rcx+rax*4]
    vmulsd  xmm1, xmm1, xmm1
    vaddsd  xmm0, xmm0, xmm1
    inc     rax
    jmp     n_ss
n_inv:
    vcvtsi2sd xmm1, xmm1, r9
    vdivsd  xmm0, xmm0, xmm1
    vcvtss2sd xmm1, xmm1, DWORD PTR [rsp+40]
    vaddsd  xmm0, xmm0, xmm1
    vsqrtsd xmm0, xmm0, xmm0
    vmovsd  xmm1, kOne
    vdivsd  xmm1, xmm1, xmm0
    vcvtsd2ss xmm1, xmm1, xmm1
    xor     eax, eax
n_out:
    cmp     rax, r9
    jae     n_ret
    vmulss  xmm0, xmm1, DWORD PTR [rcx+rax*4]
    vmulss  xmm0, xmm0, DWORD PTR [rdx+rax*4]
    vmovss  DWORD PTR [r8+rax*4], xmm0
    inc     rax
    jmp     n_out
n_ret:
    ret
FabricRmsNorm ENDP

END
