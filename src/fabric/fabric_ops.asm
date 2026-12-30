; fabric_ops.asm - x64 MASM inference operators for the DeepSeek/Kimi runtime.
; Struct layouts match fabric_ops.h. No CRT dependency.

EXTERN FabricQuantDot:PROC
EXTERN FabricQuantAxpy:PROC

; FabricAttnHead
AH_QH     EQU 0
AH_CACHE  EQU 8
AH_KB     EQU 16
AH_VB     EQU 24
AH_QABS   EQU 32
AH_ACC    EQU 40
AH_SCORES EQU 48
AH_OUT    EQU 56
AH_KROW   EQU 64
AH_VROW   EQU 72
AH_N      EQU 80
AH_KTYPE  EQU 88
AH_VTYPE  EQU 92
AH_KVLORA EQU 96
AH_NOPE   EQU 100
AH_ROT    EQU 104
AH_VDIM   EQU 108
AH_SPLIT  EQU 112
AH_SCALE  EQU 116

; FabricRouteArgs
RA_PROBS  EQU 0
RA_BIAS   EQU 8
RA_SEL    EQU 16
RA_GSCORE EQU 24
RA_IDX    EQU 32
RA_WEIGHT EQU 40
RA_NEXP   EQU 48
RA_NUSED  EQU 52
RA_NGROUP EQU 56
RA_NGUSED EQU 60
RA_NORM   EQU 64
RA_SCALE  EQU 68

.const
ALIGN 16
kSignMask DD 80000000h, 0, 0, 0
kOneF     REAL4 1.0
kExpHi    REAL4 89.0
kExpLo    REAL4 -110.0
kNegInf   DD 0FF800000h
kMinSum   DD 38800000h          ; 6.103515625e-5

.code

; Frame: seven saved registers align rsp; 40h holds shadow space, a fifth
; argument and two locals.
ENTER_FRAME MACRO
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
    push    r15
    .pushreg r15
    sub     rsp, 40h
    .allocstack 40h
    .endprolog
ENDM

LEAVE_FRAME MACRO
    add     rsp, 40h
    pop     r15
    pop     r14
    pop     r13
    pop     r12
    pop     rdi
    pop     rsi
    pop     rbx
    ret
ENDM

L0 EQU 30h
L1 EQU 38h

; float FabricExp(float x)
PUBLIC FabricExp
FabricExp PROC
    vminss  xmm0, xmm0, kExpHi
    vmaxss  xmm0, xmm0, kExpLo
    vmovss  DWORD PTR [rsp+8], xmm0
    fld     DWORD PTR [rsp+8]
    fldl2e
    fmulp   st(1), st(0)
    fld     st(0)
    frndint
    fsub    st(1), st(0)
    fxch    st(1)
    f2xm1
    fld1
    faddp   st(1), st(0)
    fscale
    fstp    st(1)
    fstp    DWORD PTR [rsp+8]
    vmovss  xmm0, DWORD PTR [rsp+8]
    ret
FabricExp ENDP

; void FabricRope(float* v, const float* freq, uint32 pairs, uint32 pos, float mul)
PUBLIC FabricRope
FabricRope PROC
    vmovss  xmm5, DWORD PTR [rsp+40]
    mov     eax, r9d
    vcvtsi2ss xmm4, xmm4, rax
    mov     r8d, r8d
    xor     eax, eax
rp_loop:
    cmp     rax, r8
    jae     rp_ret
    vmulss  xmm0, xmm4, DWORD PTR [rdx+rax*4]
    vmovss  DWORD PTR [rsp+8], xmm0
    fld     DWORD PTR [rsp+8]
    fsincos
    fstp    DWORD PTR [rsp+8]
    fstp    DWORD PTR [rsp+12]
    vmulss  xmm2, xmm5, DWORD PTR [rsp+8]     ; c
    vmulss  xmm3, xmm5, DWORD PTR [rsp+12]    ; s
    vmovss  xmm0, DWORD PTR [rcx+rax*8]
    vmovss  xmm1, DWORD PTR [rcx+rax*8+4]
    vmulss  xmm0, xmm0, xmm2
    vmulss  xmm1, xmm1, xmm3
    vsubss  xmm0, xmm0, xmm1
    vmovss  DWORD PTR [rsp+8], xmm0
    vmulss  xmm0, xmm3, DWORD PTR [rcx+rax*8]
    vmulss  xmm1, xmm2, DWORD PTR [rcx+rax*8+4]
    vaddss  xmm0, xmm0, xmm1
    vmovss  DWORD PTR [rcx+rax*8+4], xmm0
    mov     r10d, DWORD PTR [rsp+8]
    mov     DWORD PTR [rcx+rax*8], r10d
    inc     rax
    jmp     rp_loop
rp_ret:
    ret
FabricRope ENDP

; void FabricSwiglu(float* gate, const float* up, uint64 n)
PUBLIC FabricSwiglu
FabricSwiglu PROC FRAME
    ENTER_FRAME
    mov     rsi, rcx
    mov     rdi, rdx
    mov     r12, r8
    xor     ebx, ebx
sw_loop:
    cmp     rbx, r12
    jae     sw_done
    vmovss  xmm0, DWORD PTR [rsi+rbx*4]
    vxorps  xmm0, xmm0, XMMWORD PTR [kSignMask]
    call    FabricExp
    vaddss  xmm0, xmm0, kOneF
    vmovss  xmm1, DWORD PTR [rsi+rbx*4]
    vdivss  xmm1, xmm1, xmm0
    vmulss  xmm1, xmm1, DWORD PTR [rdi+rbx*4]
    vmovss  DWORD PTR [rsi+rbx*4], xmm1
    inc     rbx
    jmp     sw_loop
sw_done:
    LEAVE_FRAME
FabricSwiglu ENDP

; void FabricSigmoid(float* x, uint64 n)
PUBLIC FabricSigmoid
FabricSigmoid PROC FRAME
    ENTER_FRAME
    mov     rsi, rcx
    mov     r12, rdx
    xor     ebx, ebx
sg_loop:
    cmp     rbx, r12
    jae     sg_done
    vmovss  xmm0, DWORD PTR [rsi+rbx*4]
    vxorps  xmm0, xmm0, XMMWORD PTR [kSignMask]
    call    FabricExp
    vaddss  xmm0, xmm0, kOneF
    vmovss  xmm1, kOneF
    vdivss  xmm1, xmm1, xmm0
    vmovss  DWORD PTR [rsi+rbx*4], xmm1
    inc     rbx
    jmp     sg_loop
sg_done:
    LEAVE_FRAME
FabricSigmoid ENDP

; void FabricAdd(float* y, const float* x, uint64 n)
PUBLIC FabricAdd
FabricAdd PROC
    xor     eax, eax
ad_v:
    lea     r9, [rax+8]
    cmp     r9, r8
    ja      ad_t
    vmovups ymm0, YMMWORD PTR [rcx+rax*4]
    vaddps  ymm0, ymm0, YMMWORD PTR [rdx+rax*4]
    vmovups YMMWORD PTR [rcx+rax*4], ymm0
    mov     rax, r9
    jmp     ad_v
ad_t:
    vzeroupper
ad_s:
    cmp     rax, r8
    jae     ad_ret
    vmovss  xmm0, DWORD PTR [rcx+rax*4]
    vaddss  xmm0, xmm0, DWORD PTR [rdx+rax*4]
    vmovss  DWORD PTR [rcx+rax*4], xmm0
    inc     rax
    jmp     ad_s
ad_ret:
    ret
FabricAdd ENDP

; void FabricAxpy(float* y, const float* x, float s, uint64 n)
PUBLIC FabricAxpy
FabricAxpy PROC
    vbroadcastss ymm2, xmm2
    xor     eax, eax
ax_v:
    lea     r8, [rax+8]
    cmp     r8, r9
    ja      ax_t
    vmulps  ymm0, ymm2, YMMWORD PTR [rdx+rax*4]
    vaddps  ymm0, ymm0, YMMWORD PTR [rcx+rax*4]
    vmovups YMMWORD PTR [rcx+rax*4], ymm0
    mov     rax, r8
    jmp     ax_v
ax_t:
    cmp     rax, r9
    jae     ax_ret
    vmulss  xmm0, xmm2, DWORD PTR [rdx+rax*4]
    vaddss  xmm0, xmm0, DWORD PTR [rcx+rax*4]
    vmovss  DWORD PTR [rcx+rax*4], xmm0
    inc     rax
    jmp     ax_t
ax_ret:
    vzeroupper
    ret
FabricAxpy ENDP

; void FabricZero(float* y, uint64 n)
PUBLIC FabricZero
FabricZero PROC
    xor     eax, eax
zr_l:
    cmp     rax, rdx
    jae     zr_ret
    mov     DWORD PTR [rcx+rax*4], 0
    inc     rax
    jmp     zr_l
zr_ret:
    ret
FabricZero ENDP

; int FabricAllFinite(const float* x, uint64 n)
PUBLIC FabricAllFinite
FabricAllFinite PROC
    xor     r8d, r8d
fn_l:
    cmp     r8, rdx
    jae     fn_ok
    mov     eax, DWORD PTR [rcx+r8*4]
    and     eax, 7F800000h
    cmp     eax, 7F800000h
    je      fn_bad
    inc     r8
    jmp     fn_l
fn_bad:
    xor     eax, eax
    ret
fn_ok:
    mov     eax, 1
    ret
FabricAllFinite ENDP

; void FabricAttentionHead(const FabricAttnHead* head)
; rbx = head, rsi = index, rdi = row pointer
PUBLIC FabricAttentionHead
FabricAttentionHead PROC FRAME
    ENTER_FRAME
    mov     rbx, rcx
    mov     r12, QWORD PTR [rbx+AH_QH]
    mov     r13, QWORD PTR [rbx+AH_QABS]
    mov     rdi, QWORD PTR [rbx+AH_KB]
    xor     esi, esi
    cmp     DWORD PTR [rbx+AH_SPLIT], 0
    je      at_fused
at_split:
    cmp     esi, DWORD PTR [rbx+AH_KVLORA]
    jae     at_scores
    mov     ecx, DWORD PTR [rbx+AH_KTYPE]
    mov     rdx, rdi
    mov     r8, r12
    mov     r9d, DWORD PTR [rbx+AH_NOPE]
    call    FabricQuantDot
    vmovss  DWORD PTR [r13+rsi*4], xmm0
    add     rdi, QWORD PTR [rbx+AH_KROW]
    inc     esi
    jmp     at_split
at_fused:
    mov     rcx, r13
    mov     edx, DWORD PTR [rbx+AH_KVLORA]
    call    FabricZero
at_fl:
    cmp     esi, DWORD PTR [rbx+AH_NOPE]
    jae     at_scores
    mov     ecx, DWORD PTR [rbx+AH_KTYPE]
    mov     rdx, rdi
    vmovss  xmm2, DWORD PTR [r12+rsi*4]
    mov     r9, r13
    mov     eax, DWORD PTR [rbx+AH_KVLORA]
    mov     QWORD PTR [rsp+20h], rax
    call    FabricQuantAxpy
    add     rdi, QWORD PTR [rbx+AH_KROW]
    inc     esi
    jmp     at_fl

at_scores:
    mov     r14, QWORD PTR [rbx+AH_SCORES]
    mov     rdi, QWORD PTR [rbx+AH_CACHE]
    mov     r15d, DWORD PTR [rbx+AH_KVLORA]
    add     r15d, DWORD PTR [rbx+AH_ROT]
    shl     r15, 2                              ; cache row bytes
    mov     eax, kNegInf
    mov     DWORD PTR [rsp+L0], eax             ; max score
    xor     esi, esi
at_s:
    cmp     rsi, QWORD PTR [rbx+AH_N]
    jae     at_exp
    xor     ecx, ecx
    mov     rdx, rdi
    mov     r8, r13
    mov     r9d, DWORD PTR [rbx+AH_KVLORA]
    call    FabricQuantDot
    vmovss  DWORD PTR [rsp+L1], xmm0
    xor     ecx, ecx
    mov     eax, DWORD PTR [rbx+AH_KVLORA]
    lea     rdx, [rdi+rax*4]
    mov     eax, DWORD PTR [rbx+AH_NOPE]
    lea     r8, [r12+rax*4]
    mov     r9d, DWORD PTR [rbx+AH_ROT]
    call    FabricQuantDot
    vaddss  xmm0, xmm0, DWORD PTR [rsp+L1]
    vmulss  xmm0, xmm0, DWORD PTR [rbx+AH_SCALE]
    vmovss  DWORD PTR [r14+rsi*4], xmm0
    vmovss  xmm1, DWORD PTR [rsp+L0]
    vmaxss  xmm1, xmm0, xmm1
    vmovss  DWORD PTR [rsp+L0], xmm1
    add     rdi, r15
    inc     rsi
    jmp     at_s

at_exp:
    xor     eax, eax
    mov     QWORD PTR [rsp+L1], rax             ; double sum
    xor     esi, esi
at_e:
    cmp     rsi, QWORD PTR [rbx+AH_N]
    jae     at_acc
    vmovss  xmm0, DWORD PTR [r14+rsi*4]
    vsubss  xmm0, xmm0, DWORD PTR [rsp+L0]
    call    FabricExp
    vmovss  DWORD PTR [r14+rsi*4], xmm0
    vcvtss2sd xmm0, xmm0, xmm0
    vaddsd  xmm0, xmm0, QWORD PTR [rsp+L1]
    vmovsd  QWORD PTR [rsp+L1], xmm0
    inc     rsi
    jmp     at_e

at_acc:
    mov     r13, QWORD PTR [rbx+AH_ACC]
    mov     rcx, r13
    mov     edx, DWORD PTR [rbx+AH_KVLORA]
    call    FabricZero
    mov     rdi, QWORD PTR [rbx+AH_CACHE]
    xor     esi, esi
at_a:
    cmp     rsi, QWORD PTR [rbx+AH_N]
    jae     at_v
    vcvtss2sd xmm2, xmm2, DWORD PTR [r14+rsi*4]
    vdivsd  xmm2, xmm2, QWORD PTR [rsp+L1]
    vcvtsd2ss xmm2, xmm2, xmm2
    mov     rcx, r13
    mov     rdx, rdi
    mov     r9d, DWORD PTR [rbx+AH_KVLORA]
    call    FabricAxpy
    add     rdi, r15
    inc     rsi
    jmp     at_a

at_v:
    mov     rdi, QWORD PTR [rbx+AH_VB]
    mov     r12, QWORD PTR [rbx+AH_OUT]
    xor     esi, esi
at_vl:
    cmp     esi, DWORD PTR [rbx+AH_VDIM]
    jae     at_done
    mov     ecx, DWORD PTR [rbx+AH_VTYPE]
    mov     rdx, rdi
    mov     r8, r13
    mov     r9d, DWORD PTR [rbx+AH_KVLORA]
    call    FabricQuantDot
    vmovss  DWORD PTR [r12+rsi*4], xmm0
    add     rdi, QWORD PTR [rbx+AH_VROW]
    inc     esi
    jmp     at_vl
at_done:
    LEAVE_FRAME
FabricAttentionHead ENDP

; int FabricRoute(const FabricRouteArgs* args)
; Ties select the lower expert or group index.
PUBLIC FabricRoute
FabricRoute PROC FRAME
    ENTER_FRAME
    mov     rbx, rcx
    xor     eax, eax
    mov     r12d, DWORD PTR [rbx+RA_NEXP]
    mov     r13d, DWORD PTR [rbx+RA_NUSED]
    mov     r14d, DWORD PTR [rbx+RA_NGROUP]
    mov     r15d, DWORD PTR [rbx+RA_NGUSED]
    test    r12d, r12d
    jz      rt_done
    test    r13d, r13d
    jz      rt_done
    cmp     r13d, r12d
    ja      rt_done
    test    r14d, r14d
    jz      rt_done
    cmp     r14d, 1
    je      rt_sel
    test    r15d, r15d
    jz      rt_done
    cmp     r15d, r14d
    ja      rt_done
    mov     eax, r12d
    xor     edx, edx
    div     r14d
    test    edx, edx
    jnz     rt_fail
    cmp     eax, 2
    jb      rt_fail
    mov     DWORD PTR [rsp+L0], eax             ; experts per group
    imul    eax, r15d
    cmp     eax, r13d
    jb      rt_fail

rt_sel:
    mov     rsi, QWORD PTR [rbx+RA_SEL]
    mov     rcx, QWORD PTR [rbx+RA_PROBS]
    mov     rdx, QWORD PTR [rbx+RA_BIAS]
    xor     eax, eax
rt_s:
    vmovss  xmm0, DWORD PTR [rcx+rax*4]
    vaddss  xmm0, xmm0, DWORD PTR [rdx+rax*4]
    vmovss  DWORD PTR [rsi+rax*4], xmm0
    inc     eax
    cmp     eax, r12d
    jb      rt_s
    cmp     r14d, 1
    je      rt_top

    ; Group score is the sum of the group's two highest selection scores.
    mov     rdi, QWORD PTR [rbx+RA_GSCORE]
    mov     r8d, DWORD PTR [rsp+L0]
    mov     r9, rsi
    xor     ecx, ecx
rt_g:
    vmovss  xmm0, kNegInf
    vmovaps xmm1, xmm0
    xor     edx, edx
rt_gi:
    vmovss  xmm2, DWORD PTR [r9+rdx*4]
    vcomiss xmm2, xmm0
    jbe     rt_g2
    vmovaps xmm1, xmm0
    vmovaps xmm0, xmm2
    jmp     rt_gn
rt_g2:
    vmaxss  xmm1, xmm2, xmm1
rt_gn:
    inc     edx
    cmp     edx, r8d
    jb      rt_gi
    vaddss  xmm0, xmm0, xmm1
    vmovss  DWORD PTR [rdi+rcx*4], xmm0
    lea     r9, [r9+r8*4]
    inc     ecx
    cmp     ecx, r14d
    jb      rt_g

    ; Mark the chosen groups with the quiet NaN pattern 0x7FC00000.
    xor     ecx, ecx
rt_pick:
    mov     r10d, -1
    xor     edx, edx
rt_pg:
    mov     eax, DWORD PTR [rdi+rdx*4]
    cmp     eax, 7FC00000h
    je      rt_pn
    cmp     r10d, -1
    je      rt_pt
    vmovss  xmm1, DWORD PTR [rdi+rdx*4]
    vcomiss xmm1, xmm0
    jbe     rt_pn
rt_pt:
    mov     r10d, edx
    vmovss  xmm0, DWORD PTR [rdi+rdx*4]
rt_pn:
    inc     edx
    cmp     edx, r14d
    jb      rt_pg
    mov     DWORD PTR [rdi+r10*4], 7FC00000h
    inc     ecx
    cmp     ecx, r15d
    jb      rt_pick

    mov     r9, rsi
    xor     ecx, ecx
rt_m:
    cmp     DWORD PTR [rdi+rcx*4], 7FC00000h
    je      rt_mn
    xor     edx, edx
rt_mi:
    mov     DWORD PTR [r9+rdx*4], 0FF800000h
    inc     edx
    cmp     edx, r8d
    jb      rt_mi
rt_mn:
    lea     r9, [r9+r8*4]
    inc     ecx
    cmp     ecx, r14d
    jb      rt_m

rt_top:
    mov     rdi, QWORD PTR [rbx+RA_IDX]
    mov     r9, QWORD PTR [rbx+RA_WEIGHT]
    mov     r8, QWORD PTR [rbx+RA_PROBS]
    vxorps  xmm3, xmm3, xmm3
    xor     ecx, ecx
rt_k:
    mov     r10d, -1
    xor     edx, edx
rt_e:
    cmp     DWORD PTR [rsi+rdx*4], 7FC00000h
    je      rt_en
    cmp     r10d, -1
    je      rt_et
    vmovss  xmm1, DWORD PTR [rsi+rdx*4]
    vcomiss xmm1, xmm0
    jbe     rt_en
rt_et:
    mov     r10d, edx
    vmovss  xmm0, DWORD PTR [rsi+rdx*4]
rt_en:
    inc     edx
    cmp     edx, r12d
    jb      rt_e
    mov     DWORD PTR [rsi+r10*4], 7FC00000h
    mov     DWORD PTR [rdi+rcx*4], r10d
    vmovss  xmm1, DWORD PTR [r8+r10*4]
    vmovss  DWORD PTR [r9+rcx*4], xmm1
    vaddss  xmm3, xmm3, xmm1
    inc     ecx
    cmp     ecx, r13d
    jb      rt_k

    vmovss  xmm4, kMinSum
    vmaxss  xmm3, xmm4, xmm3
    vmovss  xmm4, DWORD PTR [rbx+RA_SCALE]
    xor     ecx, ecx
rt_w:
    vmovss  xmm0, DWORD PTR [r9+rcx*4]
    cmp     DWORD PTR [rbx+RA_NORM], 0
    je      rt_ws
    vdivss  xmm0, xmm0, xmm3
rt_ws:
    vmulss  xmm0, xmm0, xmm4
    vmovss  DWORD PTR [r9+rcx*4], xmm0
    inc     ecx
    cmp     ecx, r13d
    jb      rt_w
    mov     eax, 1
    jmp     rt_done
rt_fail:
    xor     eax, eax
rt_done:
    LEAVE_FRAME
FabricRoute ENDP

END
