; ============================================================================
; dequant_ggml.asm — Native x64 MASM GGML Dequantizers (Q4_K, F16, BF16, F32)
; ============================================================================
; Matches GGML dequantize_row_q4_K (3rdparty/ggml/src/ggml-quants.c).
; Pure x64 MASM, zero CRT/Qt/Python dependencies, ml64 /W3 /WX clean.
; Windows x64 ABI: only uses volatile XMM0..XMM5; saves all nonvolatile GPRs.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE bp1_layout.inc

PUBLIC DequantF16ToF32Bits
PUBLIC DequantRowQ4K
PUBLIC DequantRowF16
PUBLIC DequantRowBF16
PUBLIC DequantRowF32

.code

; ============================================================================
; uint32_t DequantF16ToF32Bits(uint32_t h16)
; ECX = IEEE 754 binary16 bits (low 16 bits). Returns binary32 bits in EAX.
; Leaf proc; clobbers EAX, EDX, R8D, R9D.
; ============================================================================
DequantF16ToF32Bits PROC
    mov eax, ecx
    and eax, 8000h
    shl eax, 16             ; eax = sign << 31

    mov edx, ecx
    shr edx, 10
    and edx, 1Fh            ; edx = exp (0..31)

    mov r8d, ecx
    and r8d, 03FFh          ; r8d = mant (0..1023)

    test edx, edx
    jz  f16_zero_or_sub
    cmp edx, 31
    je  f16_inf_or_nan

    ; Normal f16
    add edx, 112
    shl edx, 23
    shl r8d, 13
    or  eax, edx
    or  eax, r8d
    ret

f16_zero_or_sub:
    test r8d, r8d
    jz  f16_ret             ; +/-0.0f
    ; Subnormal f16: normalize mantissa
    mov edx, 113
f16_sub_loop:
    dec edx
    shl r8d, 1
    test r8d, 0400h
    jz  f16_sub_loop
    and r8d, 03FFh
    shl edx, 23
    shl r8d, 13
    or  eax, edx
    or  eax, r8d
    ret

f16_inf_or_nan:
    or  eax, 7F800000h
    shl r8d, 13
    or  eax, r8d
f16_ret:
    ret
DequantF16ToF32Bits ENDP

; ============================================================================
; Internal helper: get_scale_min_k4(j in ECX, scales ptr in RDX)
; Returns sc in EAX, m in R8D. Leaf proc.
; ============================================================================
GetScaleMinK4 PROC
    cmp ecx, 4
    jae gsm_hi
    movzx eax, byte ptr [rdx + rcx]
    and eax, 63
    movzx r8d, byte ptr [rdx + rcx + 4]
    and r8d, 63
    ret
gsm_hi:
    movzx eax, byte ptr [rdx + rcx + 4]
    mov r9d, eax
    and eax, 0Fh
    movzx r10d, byte ptr [rdx + rcx - 4]
    shr r10d, 6
    shl r10d, 4
    or  eax, r10d

    shr r9d, 4
    movzx r10d, byte ptr [rdx + rcx]
    shr r10d, 6
    shl r10d, 4
    or  r9d, r10d
    mov r8d, r9d
    ret
GetScaleMinK4 ENDP

; ============================================================================
; void DequantRowQ4K(const void* src_q4k, float* dst_f32, uint64_t n_elements)
; RCX = src_q4k (144 bytes per 256 elements), RDX = dst_f32, R8 = n_elements
; Entry RSP = 8 mod 16. 7 pushes (56B) + 40h (64B) -> RSP = 0 mod 16.
; Stack locals:
;   [rsp+20h] DWORD d_f32
;   [rsp+24h] DWORD dmin_f32
;   [rsp+28h] DWORD d1_f32
;   [rsp+2Ch] DWORD m1_f32
;   [rsp+30h] DWORD d2_f32
;   [rsp+34h] DWORD m2_f32
; ============================================================================
DequantRowQ4K PROC FRAME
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
    push r14
    .pushreg r14
    push r15
    .pushreg r15
    sub rsp, 40h
    .allocstack 40h
    .endprolog

    test rcx, rcx
    jz  dq4_done
    test rdx, rdx
    jz  dq4_done
    shr r8, 8               ; n_blocks = n_elements / 256
    jz  dq4_done

    mov rsi, rcx            ; src block ptr
    mov rdi, rdx            ; dst float ptr
    mov r12, r8             ; remaining blocks

dq4_block_loop:
    ; Convert d (f16 -> f32) and dmin (f16 -> f32)
    movzx ecx, word ptr [rsi]
    call DequantF16ToF32Bits
    mov dword ptr [rsp + 20h], eax

    movzx ecx, word ptr [rsi + 2]
    call DequantF16ToF32Bits
    mov dword ptr [rsp + 24h], eax

    lea r13, [rsi + 4]      ; scales[12]
    lea r14, [rsi + 16]     ; q = qs[128]
    xor r15d, r15d          ; is = 0, 2, 4, 6

dq4_sub_loop:
    ; get_scale_min_k4(is + 0, scales) -> sc in EAX, m in R8D
    mov ecx, r15d
    mov rdx, r13
    call GetScaleMinK4
    cvtsi2ss xmm0, eax
    mulss xmm0, dword ptr [rsp + 20h]   ; d1 = d * sc1
    movss dword ptr [rsp + 28h], xmm0
    cvtsi2ss xmm1, r8d
    mulss xmm1, dword ptr [rsp + 24h]   ; m1 = dmin * m1
    movss dword ptr [rsp + 2Ch], xmm1

    ; get_scale_min_k4(is + 1, scales) -> sc in EAX, m in R8D
    lea ecx, [r15d + 1]
    mov rdx, r13
    call GetScaleMinK4
    cvtsi2ss xmm2, eax
    mulss xmm2, dword ptr [rsp + 20h]   ; d2 = d * sc2
    movss dword ptr [rsp + 30h], xmm2
    cvtsi2ss xmm3, r8d
    mulss xmm3, dword ptr [rsp + 24h]   ; m2 = dmin * m2
    movss dword ptr [rsp + 34h], xmm3

    ; Reload d1, m1, d2, m2 into volatile xmm0..xmm3
    movss xmm0, dword ptr [rsp + 28h]
    movss xmm1, dword ptr [rsp + 2Ch]
    movss xmm2, dword ptr [rsp + 30h]
    movss xmm3, dword ptr [rsp + 34h]

    ; Emit 32 low-nibble floats into dst[0..31] and 32 high-nibble floats into dst[32..63]
    xor ebx, ebx
dq4_nib_loop:
    movzx eax, byte ptr [r14 + rbx]
    mov edx, eax
    and eax, 0Fh
    cvtsi2ss xmm4, eax
    mulss xmm4, xmm0
    subss xmm4, xmm1
    movss dword ptr [rdi + rbx*4], xmm4

    shr edx, 4
    cvtsi2ss xmm5, edx
    mulss xmm5, xmm2
    subss xmm5, xmm3
    movss dword ptr [rdi + rbx*4 + 128], xmm5

    inc ebx
    cmp ebx, 32
    jb  dq4_nib_loop

    add r14, 32
    add rdi, 256            ; 64 floats * 4 bytes
    add r15d, 2
    cmp r15d, 8
    jb  dq4_sub_loop

    add rsi, 144            ; sizeof(block_q4_K)
    dec r12
    jnz dq4_block_loop

dq4_done:
    add rsp, 40h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
DequantRowQ4K ENDP

; ============================================================================
; void DequantRowF16(const uint16_t* src, float* dst, uint64_t n_elements)
; ============================================================================
DequantRowF16 PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    test rcx, rcx
    jz  df16_done
    test rdx, rdx
    jz  df16_done
    test r8, r8
    jz  df16_done

    mov rsi, rcx
    mov rdi, rdx
    mov r12, r8

df16_loop:
    movzx ecx, word ptr [rsi]
    call DequantF16ToF32Bits
    mov dword ptr [rdi], eax
    add rsi, 2
    add rdi, 4
    dec r12
    jnz df16_loop

df16_done:
    add rsp, 20h
    pop r12
    pop rdi
    pop rsi
    ret
DequantRowF16 ENDP

; ============================================================================
; void DequantRowBF16(const uint16_t* src, float* dst, uint64_t n_elements)
; ============================================================================
DequantRowBF16 PROC
    test rcx, rcx
    jz  dbf16_done
    test rdx, rdx
    jz  dbf16_done
    test r8, r8
    jz  dbf16_done

dbf16_loop:
    movzx eax, word ptr [rcx]
    shl eax, 16
    mov dword ptr [rdx], eax
    add rcx, 2
    add rdx, 4
    dec r8
    jnz dbf16_loop

dbf16_done:
    ret
DequantRowBF16 ENDP

; ============================================================================
; void DequantRowF32(const float* src, float* dst, uint64_t n_elements)
; ============================================================================
DequantRowF32 PROC FRAME
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    .endprolog

    test rcx, rcx
    jz  df32_done
    test rdx, rdx
    jz  df32_done
    test r8, r8
    jz  df32_done

    mov rsi, rcx
    mov rdi, rdx
    mov rcx, r8
    rep movsd

df32_done:
    pop rdi
    pop rsi
    ret
DequantRowF32 ENDP

END
