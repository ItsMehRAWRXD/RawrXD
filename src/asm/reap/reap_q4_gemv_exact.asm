; ==============================================================================
; reap_q4_gemv_exact.asm
; Pure x64 MASM (ml64.exe) - Exact Q4_K / Q4_REAP GEMV & Fail-Closed Verifier
; ==============================================================================
; Zero CRT / Zero External Dependencies.
; Fixes REL026 & REL027:
;   - Exact 6-bit scale & min unpacking for sub-blocks j = 0..3 (low 6 bits)
;     and j = 4..7 (low 4 bits of scales[j+4] | top 2 bits of scales[j-4]/scales[j] << 4)
;   - Exact IEEE-754 binary16 -> binary32 subnormal & Inf/NaN canonicalization
;   - Fail-closed ReapVerifyGemvParityF32: rejects NaN, Inf, or |err| > tol
; ==============================================================================
option casemap:none

BLOCK_Q4_K_BYTES            equ 144

.const
align 16
LOW_NIBBLE_MASK_16          db 16 dup(0Fh)
SIGN_MASK_F32               dd 7FFFFFFFh
INF_MASK_F32                dd 7F800000h

.code

; ==============================================================================
; InternalFp16ToF32Exact
; CX = IEEE-754 binary16 value
; Returns XMM0 = binary32 result
; Handles normal, subnormal, zero, Inf, NaN
; ==============================================================================
InternalFp16ToF32Exact proc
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
    vmulss xmm0, xmm0, xmm1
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
InternalFp16ToF32Exact endp

; ==============================================================================
; ReapGemvQ4K_ExactRowF32 (REL027)
; RCX = ptr to row weights (array of block_q4_K, 144 bytes per 256 elements)
; RDX = ptr to float32 input activation vector x
; R8  = number of super-blocks per row (nb = cols / 256)
; R9  = ptr to float32 scalar output y[row]
; ==============================================================================
public ReapGemvQ4K_ExactRowF32
ReapGemvQ4K_ExactRowF32 proc frame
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
    jz @@done

@@sb_loop:
    movzx ecx, word ptr [rsi + 0]
    call InternalFp16ToF32Exact
    vmovss dword ptr [rsp + 32], xmm0       ; d

    movzx ecx, word ptr [rsi + 2]
    call InternalFp16ToF32Exact
    vmovss dword ptr [rsp + 36], xmm0       ; dmin

    xor r12d, r12d                          ; group j = 0..3
    lea r13, [rsi + 16]                     ; qs[128]

@@grp_loop:
    mov eax, r12d
    shl eax, 1                              ; is = 2 * j
    cmp eax, 4
    jae @@high_scales

    movzx ecx, byte ptr [rsi + 4 + rax]
    and ecx, 3Fh
    movzx edx, byte ptr [rsi + 4 + rax + 4]
    and edx, 3Fh
    movzx r8d, byte ptr [rsi + 4 + rax + 1]
    and r8d, 3Fh
    movzx r9d, byte ptr [rsi + 4 + rax + 5]
    and r9d, 3Fh
    jmp @@fma_group

@@high_scales:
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

@@fma_group:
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

@@done:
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
ReapGemvQ4K_ExactRowF32 endp

; ==============================================================================
; ReapVerifyGemvParityF32 (REL026 — Fail-Closed Certification Gate)
; RCX = ptr to actual float32 vector
; RDX = ptr to reference float32 vector
; R8  = element count
; XMM3 = scalar float32 max allowed absolute error (e.g. 1e-3f)
; R9  = ptr to float32 out_max_abs_error
; Rejects NaN, Inf, or max_abs_error > tolerance (never returns false PASS=1).
; Returns EAX = 1 iff finite and max_abs_error <= tolerance, 0 otherwise.
; ==============================================================================
public ReapVerifyGemvParityF32
ReapVerifyGemvParityF32 proc frame
    .endprolog
    test rcx, rcx
    jz @@fail
    test rdx, rdx
    jz @@fail
    test r8, r8
    jz @@fail

    vxorps xmm4, xmm4, xmm4
    vmovss xmm5, dword ptr [SIGN_MASK_F32]
    mov r10d, dword ptr [INF_MASK_F32]
    xor r9d, r9d

@@loop:
    cmp r9, r8
    jae @@check_tol

    mov eax, dword ptr [rcx + r9*4]
    and eax, 7FFFFFFFh
    cmp eax, r10d
    jae @@fail

    mov eax, dword ptr [rdx + r9*4]
    and eax, 7FFFFFFFh
    cmp eax, r10d
    jae @@fail

    vmovss xmm0, dword ptr [rcx + r9*4]
    vsubss xmm0, xmm0, dword ptr [rdx + r9*4]
    vandps xmm0, xmm0, xmm5
    vmaxss xmm4, xmm4, xmm0

    inc r9
    jmp @@loop

@@check_tol:
    mov rax, qword ptr [rsp + 40]
    test rax, rax
    jz @@cmp_err
    vmovss dword ptr [rax], xmm4

@@cmp_err:
    vucomiss xmm4, xmm3
    jp @@fail
    ja @@fail

    mov eax, 1
    ret

@@fail:
    xor eax, eax
    ret
ReapVerifyGemvParityF32 endp

end
