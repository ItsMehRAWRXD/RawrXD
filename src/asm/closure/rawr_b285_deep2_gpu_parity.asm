; ==============================================================================
; rawr_b285_deep2_gpu_parity.asm
; Pure x64 MASM (ml64.exe) - B285 Deep2 Q8_0 / Q4_K AVX2+FMA & Parity Verifier
; ==============================================================================
option casemap:none

BLOCK_Q8_0_BYTES            equ 34
BLOCK_Q4_K_BYTES            equ 144

.const
align 16
LOW_NIBBLE_MASK_16          db 16 dup(0Fh)
SIGN_MASK_F32               dd 7FFFFFFFh
INF_MASK_F32                dd 7F800000h

.code

; ==============================================================================
; InternalFp16ToF32
; CX = fp16 bits, returns XMM0 = f32
; ==============================================================================
InternalFp16ToF32 proc
    movzx eax, cx
    mov edx, eax
    and edx, 7FFFh
    jz @@zero
    mov ecx, edx
    shr ecx, 10
    cmp ecx, 31
    je @@nan_inf
    and eax, 8000h
    shl eax, 16
    test ecx, ecx
    jz @@subnorm
    add ecx, 112
    shl ecx, 23
    and edx, 03FFh
    shl edx, 13
    or eax, ecx
    or eax, edx
    vmovd xmm0, eax
    ret
@@subnorm:
    and edx, 03FFh
    vcvtsi2ss xmm0, xmm0, edx
    mov ecx, 33800000h
    vmovd xmm1, ecx
    vmulps xmm0, xmm0, xmm1
    test eax, eax
    jz @@sub_ok
    vxorps xmm2, xmm2, xmm2
    vsubss xmm0, xmm2, xmm0
@@sub_ok:
    ret
@@nan_inf:
    vxorps xmm0, xmm0, xmm0
    ret
@@zero:
    and eax, 8000h
    shl eax, 16
    vmovd xmm0, eax
    ret
InternalFp16ToF32 endp

; ==============================================================================
; Deep2GemvQ8_0_F32
; RCX = ptr to block_q8_0 array, RDX = float32* x, R8 = nb, R9 = float32* out
; ==============================================================================
public Deep2GemvQ8_0_F32
Deep2GemvQ8_0_F32 proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 32
    .allocstack 32
    .endprolog

    mov rsi, rcx
    mov rdi, rdx
    mov rbx, r8
    vxorps ymm4, ymm4, ymm4

    test rbx, rbx
    jz @@done

@@blk_loop:
    movzx ecx, word ptr [rsi]
    call InternalFp16ToF32
    vbroadcastss ymm1, xmm0

    vmovdqu ymm2, ymmword ptr [rsi + 2]

    vpmovsxbd ymm3, xmm2
    vcvtdq2ps ymm3, ymm3
    vmulps ymm3, ymm3, ymm1
    vfmadd231ps ymm4, ymm3, ymmword ptr [rdi]

    vpsrldq xmm6, xmm2, 8
    vpmovsxbd ymm3, xmm6
    vcvtdq2ps ymm3, ymm3
    vmulps ymm3, ymm3, ymm1
    vfmadd231ps ymm4, ymm3, ymmword ptr [rdi + 32]

    vextracti128 xmm5, ymm2, 1
    vpmovsxbd ymm3, xmm5
    vcvtdq2ps ymm3, ymm3
    vmulps ymm3, ymm3, ymm1
    vfmadd231ps ymm4, ymm3, ymmword ptr [rdi + 64]

    vpsrldq xmm6, xmm5, 8
    vpmovsxbd ymm3, xmm6
    vcvtdq2ps ymm3, ymm3
    vmulps ymm3, ymm3, ymm1
    vfmadd231ps ymm4, ymm3, ymmword ptr [rdi + 96]

    add rsi, BLOCK_Q8_0_BYTES
    add rdi, 128
    dec rbx
    jnz @@blk_loop

@@done:
    vextractf128 xmm0, ymm4, 1
    vaddps xmm0, xmm0, xmm4
    vhaddps xmm0, xmm0, xmm0
    vhaddps xmm0, xmm0, xmm0
    vmovss dword ptr [r9], xmm0
    vzeroupper

    add rsp, 32
    pop rdi
    pop rsi
    pop rbx
    ret
Deep2GemvQ8_0_F32 endp

; ==============================================================================
; Deep2GemvQ4_K_F32
; RCX = ptr to block_q4_K array, RDX = float32* x, R8 = nb, R9 = float32* out
; Exact 6-bit scale/min unpacking for sub-blocks j = 0..7.
; ==============================================================================
public Deep2GemvQ4_K_F32
Deep2GemvQ4_K_F32 proc frame
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    push r13
    .pushreg r13
    sub rsp, 48
    .allocstack 48
    .endprolog

    mov rsi, rcx
    mov rdi, rdx
    mov rbx, r8
    vxorps ymm7, ymm7, ymm7

    test rbx, rbx
    jz @@q4_done

@@sb_loop:
    movzx ecx, word ptr [rsi + 0]
    call InternalFp16ToF32
    vmovss dword ptr [rsp + 32], xmm0

    movzx ecx, word ptr [rsi + 2]
    call InternalFp16ToF32
    vmovss dword ptr [rsp + 36], xmm0

    xor r12d, r12d
    lea r13, [rsi + 16]

@@grp_loop:
    mov eax, r12d
    shl eax, 1
    cmp eax, 4
    jae @@hi_scales

    movzx ecx, byte ptr [rsi + 4 + rax]
    and ecx, 3Fh
    movzx edx, byte ptr [rsi + 4 + rax + 4]
    and edx, 3Fh
    movzx r8d, byte ptr [rsi + 4 + rax + 1]
    and r8d, 3Fh
    movzx r9d, byte ptr [rsi + 4 + rax + 5]
    and r9d, 3Fh
    jmp @@do_fma

@@hi_scales:
    movzx ecx, byte ptr [rsi + 4 + rax + 4]
    and ecx, 0Fh
    movzx edx, byte ptr [rsi + 4 + rax - 4]
    shr edx, 6
    shl edx, 4
    or ecx, edx

    movzx edx, byte ptr [rsi + 4 + rax + 4]
    shr edx, 4
    movzx r8d, byte ptr [rsi + 4 + rax]
    shr r8d, 6
    shl r8d, 4
    or edx, r8d

    movzx r8d, byte ptr [rsi + 4 + rax + 5]
    and r8d, 0Fh
    movzx r9d, byte ptr [rsi + 4 + rax - 3]
    shr r9d, 6
    shl r9d, 4
    or r8d, r9d

    movzx r9d, byte ptr [rsi + 4 + rax + 5]
    shr r9d, 4
    movzx r10d, byte ptr [rsi + 4 + rax + 1]
    shr r10d, 6
    shl r10d, 4
    or r9d, r10d

@@do_fma:
    vcvtsi2ss xmm1, xmm1, ecx
    vmulss xmm1, xmm1, dword ptr [rsp + 32]
    vbroadcastss ymm1, xmm1

    vcvtsi2ss xmm2, xmm2, edx
    vmulss xmm2, xmm2, dword ptr [rsp + 36]
    vbroadcastss ymm2, xmm2

    vcvtsi2ss xmm3, xmm3, r8d
    vmulss xmm3, xmm3, dword ptr [rsp + 32]
    vbroadcastss ymm3, xmm3

    vcvtsi2ss xmm4, xmm4, r9d
    vmulss xmm4, xmm4, dword ptr [rsp + 36]
    vbroadcastss ymm4, xmm4

    vmovdqu ymm5, ymmword ptr [r13]
    vpbroadcastb ymm6, byte ptr [LOW_NIBBLE_MASK_16]

    vpand ymm8, ymm5, ymm6
    vpmovzxbd ymm9, xmm8
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm1, ymm2
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi]

    vpsrldq xmm10, xmm8, 8
    vpmovzxbd ymm9, xmm10
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm1, ymm2
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 32]

    vextracti128 xmm11, ymm8, 1
    vpmovzxbd ymm9, xmm11
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm1, ymm2
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 64]

    vpsrldq xmm10, xmm11, 8
    vpmovzxbd ymm9, xmm10
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm1, ymm2
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 96]

    vpsrlw ymm8, ymm5, 4
    vpand ymm8, ymm8, ymm6
    vpmovzxbd ymm9, xmm8
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm3, ymm4
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 128]

    vpsrldq xmm10, xmm8, 8
    vpmovzxbd ymm9, xmm10
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm3, ymm4
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 160]

    vextracti128 xmm11, ymm8, 1
    vpmovzxbd ymm9, xmm11
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm3, ymm4
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 192]

    vpsrldq xmm10, xmm11, 8
    vpmovzxbd ymm9, xmm10
    vcvtdq2ps ymm9, ymm9
    vfmsub213ps ymm9, ymm3, ymm4
    vfmadd231ps ymm7, ymm9, ymmword ptr [rdi + 224]

    add r13, 32
    add rdi, 256
    inc r12d
    cmp r12d, 4
    jb @@grp_loop

    add rsi, BLOCK_Q4_K_BYTES
    dec rbx
    jnz @@sb_loop

@@q4_done:
    vextractf128 xmm0, ymm7, 1
    vaddps xmm0, xmm0, xmm7
    vhaddps xmm0, xmm0, xmm0
    vhaddps xmm0, xmm0, xmm0
    vmovss dword ptr [r9], xmm0
    vzeroupper

    add rsp, 48
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Deep2GemvQ4_K_F32 endp

; ==============================================================================
; Deep2VerifyNumericalParityF32
; RCX = actual float32*, RDX = ref float32*, R8 = count, XMM3 = max_tol
; Fail-closed parity check: returns EAX = 1 iff finite and max_abs_err <= XMM3.
; ==============================================================================
public Deep2VerifyNumericalParityF32
Deep2VerifyNumericalParityF32 proc
    test rcx, rcx
    jz @@bad
    test rdx, rdx
    jz @@bad
    test r8, r8
    jz @@bad

    vxorps xmm4, xmm4, xmm4
    vmovss xmm5, dword ptr [SIGN_MASK_F32]
    mov r10d, dword ptr [INF_MASK_F32]
    xor r9, r9

@@loop:
    cmp r9, r8
    jae @@cmp
    mov eax, dword ptr [rcx + r9*4]
    and eax, 7FFFFFFFh
    cmp eax, r10d
    jae @@bad
    mov eax, dword ptr [rdx + r9*4]
    and eax, 7FFFFFFFh
    cmp eax, r10d
    jae @@bad

    vmovss xmm0, dword ptr [rcx + r9*4]
    vsubss xmm0, xmm0, dword ptr [rdx + r9*4]
    vandps xmm0, xmm0, xmm5
    vmaxss xmm4, xmm4, xmm0
    inc r9
    jmp @@loop

@@cmp:
    vucomiss xmm4, xmm3
    jp @@bad
    ja @@bad
    mov eax, 1
    ret
@@bad:
    xor eax, eax
    ret
Deep2VerifyNumericalParityF32 endp

end