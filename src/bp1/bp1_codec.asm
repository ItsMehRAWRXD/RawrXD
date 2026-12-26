; ============================================================================
; bp1_codec.asm — Native x64 MASM BP1 (1-bit sign + f32 amax) Codec
; ============================================================================
; Implements docs/bp1/BP1_BRAID_SPEC.md:
;   - 32-element BP1 group: [f32 scale (4B)][u8 sign_bits[4] (4B)] = 8 bytes
;   - LSB-first bit order: bit k = (src[k] >= 0.0f) ? 1 : 0
;   - Decode: dst[k] = bit ? +scale : -scale
;   - Non-finite sanitization: NaN -> +0.0f, +Inf -> +FLT_MAX, -Inf -> -FLT_MAX
;   - AVX2 fast path selected via CPUID + XGETBV, with bit-exact scalar fallback
; Zero CRT/Qt/Python dependencies. ml64 /W3 /WX clean.
; ============================================================================

OPTION CASEMAP:NONE

INCLUDE bp1_layout.inc

PUBLIC Bp1DetectAvx2
PUBLIC Bp1EncodeGroupScalar
PUBLIC Bp1DecodeGroupScalar
PUBLIC Bp1EncodeGroupAvx2
PUBLIC Bp1DecodeGroupAvx2
PUBLIC Bp1EncodeBlock
PUBLIC Bp1DecodeBlock

.data
ALIGN 16
g_avx2_abs_mask     DWORD 8 DUP(7FFFFFFFh)
g_avx2_exp_mask     DWORD 8 DUP(7F800000h)
g_avx2_sign_mask    DWORD 8 DUP(80000000h)
g_avx2_zero         DWORD 8 DUP(0)
g_avx2_bit_lanes    DWORD 1, 2, 4, 8, 16, 32, 64, 128

g_bp1_avx2_checked  DWORD 0
g_bp1_has_avx2      DWORD 0

.code

; ============================================================================
; int Bp1DetectAvx2(void)
; Returns 1 if OS + CPU support AVX2, else 0.
; ============================================================================
Bp1DetectAvx2 PROC FRAME
    push rbx
    .pushreg rbx
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    cmp dword ptr [g_bp1_avx2_checked], 0
    jne bda_cached

    ; CPUID leaf 1: ECX bit 27 (OSXSAVE) and bit 28 (AVX)
    mov eax, 1
    xor ecx, ecx
    cpuid
    mov eax, ecx
    and eax, 18000000h
    cmp eax, 18000000h
    jne bda_no_avx2

    ; XGETBV(0): EAX bits 1 (XMM) and 2 (YMM) must be set
    xor ecx, ecx
    xgetbv
    and eax, 06h
    cmp eax, 06h
    jne bda_no_avx2

    ; CPUID leaf 7, subleaf 0: EBX bit 5 (AVX2)
    mov eax, 7
    xor ecx, ecx
    cpuid
    test ebx, 20h
    jz  bda_no_avx2

    mov dword ptr [g_bp1_has_avx2], 1
    jmp bda_mark

bda_no_avx2:
    mov dword ptr [g_bp1_has_avx2], 0

bda_mark:
    mov dword ptr [g_bp1_avx2_checked], 1

bda_cached:
    mov eax, dword ptr [g_bp1_has_avx2]
    add rsp, 20h
    pop rbx
    ret
Bp1DetectAvx2 ENDP

; ============================================================================
; void Bp1EncodeGroupScalar(const float* src, uint32_t count,
;                           uint8_t* dst8, uint64_t* nonfinite_out)
; RCX = src, EDX = count (1..32), R8 = dst8, R9 = nonfinite_out (nullable)
; ============================================================================
Bp1EncodeGroupScalar PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    .endprolog

    test rcx, rcx
    jz  begs_ret
    test r8, r8
    jz  begs_ret
    test edx, edx
    jz  begs_ret
    cmp edx, BP1_GROUP_SIZE
    jbe begs_cnt_ok
    mov edx, BP1_GROUP_SIZE
begs_cnt_ok:

    xor eax, eax            ; eax = amax_bits (unsigned IEEE 754 f32 abs max)
    xor ebx, ebx            ; ebx = packed 32-bit sign mask (LSB-first)
    xor esi, esi            ; esi = loop index i
    xor r12d, r12d          ; r12d = nonfinite count

begs_loop:
    mov edi, dword ptr [rcx + rsi*4]    ; raw IEEE 754 bits
    mov r10d, edi
    and r10d, 7F800000h
    cmp r10d, 7F800000h
    jne begs_finite

    ; Non-finite sanitization
    inc r12d
    mov r10d, edi
    and r10d, 007FFFFFh
    jnz begs_is_nan
    ; +/-Inf -> +/-FLT_MAX
    and edi, 80000000h
    or  edi, 7F7FFFFFh
    jmp begs_finite
begs_is_nan:
    xor edi, edi            ; NaN -> +0.0f

begs_finite:
    mov r10d, edi
    and r10d, 7FFFFFFFh     ; abs_bits
    cmp r10d, eax
    cmova eax, r10d         ; amax_bits = max(amax_bits, abs_bits)

    ; Sign bit: v >= 0.0f iff (sign == 0) || (abs_bits == 0)
    test edi, 80000000h
    jz  begs_set_bit
    test r10d, r10d
    jnz begs_next
begs_set_bit:
    bts ebx, esi

begs_next:
    inc esi
    cmp esi, edx
    jb  begs_loop

    mov dword ptr [r8], eax             ; f32 scale
    mov dword ptr [r8 + 4], ebx         ; 4B sign bits

    test r9, r9
    jz  begs_ret
    test r12d, r12d
    jz  begs_ret
    add qword ptr [r9], r12

begs_ret:
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Bp1EncodeGroupScalar ENDP

; ============================================================================
; void Bp1DecodeGroupScalar(const uint8_t* src8, uint32_t count, float* dst)
; RCX = src8, EDX = count (1..32), R8 = dst
; ============================================================================
Bp1DecodeGroupScalar PROC FRAME
    push rbx
    .pushreg rbx
    .endprolog

    test rcx, rcx
    jz  bdgs_ret
    test r8, r8
    jz  bdgs_ret
    test edx, edx
    jz  bdgs_ret
    cmp edx, BP1_GROUP_SIZE
    jbe bdgs_cnt_ok
    mov edx, BP1_GROUP_SIZE
bdgs_cnt_ok:

    mov eax, dword ptr [rcx]        ; +scale bits
    mov r9d, eax
    xor r9d, 80000000h              ; -scale bits
    mov r10d, dword ptr [rcx + 4]   ; 32-bit sign mask
    xor r11d, r11d                  ; index i

bdgs_loop:
    mov ebx, r9d                    ; default -scale
    shr r10d, 1
    cmovc ebx, eax                  ; if bit == 1, +scale
    mov dword ptr [r8 + r11*4], ebx
    inc r11d
    cmp r11d, edx
    jb  bdgs_loop

bdgs_ret:
    pop rbx
    ret
Bp1DecodeGroupScalar ENDP

; ============================================================================
; void Bp1EncodeGroupAvx2(const float* src, uint32_t count,
;                         uint8_t* dst8, uint64_t* nonfinite_out)
; RCX = src, EDX = count, R8 = dst8, R9 = nonfinite_out
; Fast AVX2 path for full 32-element finite groups; falls back to scalar for
; partial groups or any NaN/Inf.
; ============================================================================
Bp1EncodeGroupAvx2 PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp edx, BP1_GROUP_SIZE
    jne bega_fallback
    test rcx, rcx
    jz  bega_ret
    test r8, r8
    jz  bega_ret

    ; Load 32 floats (4 x YMM)
    vmovups ymm0, ymmword ptr [rcx]
    vmovups ymm1, ymmword ptr [rcx + 32]
    vmovups ymm2, ymmword ptr [rcx + 64]
    vmovups ymm3, ymmword ptr [rcx + 96]

    ; Non-finite check: (v & 0x7F800000) == 0x7F800000
    vmovdqu ymm4, ymmword ptr [g_avx2_exp_mask]
    vpand ymm5, ymm0, ymm4
    vpcmpeqd ymm5, ymm5, ymm4
    vpand ymm6, ymm1, ymm4
    vpcmpeqd ymm6, ymm6, ymm4
    vpor ymm5, ymm5, ymm6
    vpand ymm6, ymm2, ymm4
    vpcmpeqd ymm6, ymm6, ymm4
    vpor ymm5, ymm5, ymm6
    vpand ymm6, ymm3, ymm4
    vpcmpeqd ymm6, ymm6, ymm4
    vpor ymm5, ymm5, ymm6
    vptest ymm5, ymm5
    jnz bega_vzero_fallback

    ; All 32 elements are finite!
    ; 1. Compute sign bits: v >= 0.0f (_CMP_GE_OS = 0Dh handles +0.0f and -0.0f -> 1)
    vxorps ymm4, ymm4, ymm4
    vcmpps ymm5, ymm0, ymm4, 0Dh
    vmovmskps eax, ymm5
    vcmpps ymm5, ymm1, ymm4, 0Dh
    vmovmskps r10d, ymm5
    shl r10d, 8
    or  eax, r10d
    vcmpps ymm5, ymm2, ymm4, 0Dh
    vmovmskps r10d, ymm5
    shl r10d, 16
    or  eax, r10d
    vcmpps ymm5, ymm3, ymm4, 0Dh
    vmovmskps r10d, ymm5
    shl r10d, 24
    or  eax, r10d
    mov dword ptr [r8 + 4], eax     ; store 32-bit sign mask

    ; 2. Compute amax across all 32 elements
    vmovups ymm4, ymmword ptr [g_avx2_abs_mask]
    vandps ymm0, ymm0, ymm4
    vandps ymm1, ymm1, ymm4
    vandps ymm2, ymm2, ymm4
    vandps ymm3, ymm3, ymm4
    vmaxps ymm0, ymm0, ymm1
    vmaxps ymm2, ymm2, ymm3
    vmaxps ymm0, ymm0, ymm2

    ; Horizontal max of ymm0 -> xmm0[0]
    vextractf128 xmm1, ymm0, 1
    vmaxps xmm0, xmm0, xmm1
    vshufps xmm1, xmm0, xmm0, 4Eh   ; swap 64-bit halves
    vmaxps xmm0, xmm0, xmm1
    vshufps xmm1, xmm0, xmm0, 0B1h  ; swap 32-bit pairs
    vmaxps xmm0, xmm0, xmm1
    vmovss dword ptr [r8], xmm0     ; store f32 scale

    vzeroupper
    jmp bega_ret

bega_vzero_fallback:
    vzeroupper
bega_fallback:
    call Bp1EncodeGroupScalar
bega_ret:
    add rsp, 28h
    ret
Bp1EncodeGroupAvx2 ENDP

; ============================================================================
; void Bp1DecodeGroupAvx2(const uint8_t* src8, uint32_t count, float* dst)
; RCX = src8, EDX = count, R8 = dst
; ============================================================================
Bp1DecodeGroupAvx2 PROC FRAME
    sub rsp, 28h
    .allocstack 28h
    .endprolog

    cmp edx, BP1_GROUP_SIZE
    jne bdga_fallback
    test rcx, rcx
    jz  bdga_ret
    test r8, r8
    jz  bdga_ret

    vbroadcastss ymm0, dword ptr [rcx]          ; +scale
    vxorps ymm1, ymm0, ymmword ptr [g_avx2_sign_mask] ; -scale
    vmovdqu ymm2, ymmword ptr [g_avx2_bit_lanes]
    vpxor ymm3, ymm3, ymm3

    mov eax, dword ptr [rcx + 4]                ; 32-bit sign mask

    ; Byte 0 (elements 0..7)
    vmovd xmm4, eax
    vpbroadcastd ymm4, xmm4
    vpand ymm4, ymm4, ymm2
    vpcmpeqd ymm4, ymm4, ymm3                   ; 0xFFFFFFFF where bit == 0
    vblendvps ymm5, ymm0, ymm1, ymm4            ; mask=1 -> ymm1 (-scale), mask=0 -> ymm0 (+scale)
    vmovups ymmword ptr [r8], ymm5

    ; Byte 1 (elements 8..15)
    shr eax, 8
    vmovd xmm4, eax
    vpbroadcastd ymm4, xmm4
    vpand ymm4, ymm4, ymm2
    vpcmpeqd ymm4, ymm4, ymm3
    vblendvps ymm5, ymm0, ymm1, ymm4
    vmovups ymmword ptr [r8 + 32], ymm5

    ; Byte 2 (elements 16..23)
    shr eax, 8
    vmovd xmm4, eax
    vpbroadcastd ymm4, xmm4
    vpand ymm4, ymm4, ymm2
    vpcmpeqd ymm4, ymm4, ymm3
    vblendvps ymm5, ymm0, ymm1, ymm4
    vmovups ymmword ptr [r8 + 64], ymm5

    ; Byte 3 (elements 24..31)
    shr eax, 8
    vmovd xmm4, eax
    vpbroadcastd ymm4, xmm4
    vpand ymm4, ymm4, ymm2
    vpcmpeqd ymm4, ymm4, ymm3
    vblendvps ymm5, ymm0, ymm1, ymm4
    vmovups ymmword ptr [r8 + 96], ymm5

    vzeroupper
    jmp bdga_ret

bdga_fallback:
    call Bp1DecodeGroupScalar
bdga_ret:
    add rsp, 28h
    ret
Bp1DecodeGroupAvx2 ENDP

; ============================================================================
; uint32_t Bp1EncodeBlock(const float* src, uint32_t elem_count,
;                         uint8_t* dst, uint64_t* nonfinite_out)
; Encodes elem_count floats into ceil(elem_count/32) * 8 bytes.
; Returns encoded_bytes in EAX.
; ============================================================================
Bp1EncodeBlock PROC FRAME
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
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    test rcx, rcx
    jz  beb_zero
    test r8, r8
    jz  beb_zero
    test edx, edx
    jz  beb_zero

    mov rsi, rcx            ; src
    mov ebx, edx            ; remaining elems
    mov rdi, r8             ; dst
    mov r12, r9             ; nonfinite_out
    xor r13d, r13d          ; total encoded bytes

    call Bp1DetectAvx2
    mov r14d, eax           ; has_avx2

beb_loop:
    mov r15d, ebx
    cmp r15d, BP1_GROUP_SIZE
    jbe beb_chunk_ok
    mov r15d, BP1_GROUP_SIZE
beb_chunk_ok:
    mov rcx, rsi
    mov edx, r15d
    mov r8, rdi
    mov r9, r12
    test r14d, r14d
    jz  beb_use_scalar
    call Bp1EncodeGroupAvx2
    jmp beb_next
beb_use_scalar:
    call Bp1EncodeGroupScalar
beb_next:
    mov eax, r15d
    shl rax, 2
    add rsi, rax
    add rdi, BP1_GROUP_BYTES
    add r13d, BP1_GROUP_BYTES
    sub ebx, r15d
    jnz beb_loop

    mov eax, r13d
    jmp beb_done

beb_zero:
    xor eax, eax

beb_done:
    add rsp, 20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Bp1EncodeBlock ENDP

; ============================================================================
; uint32_t Bp1DecodeBlock(const uint8_t* src, uint32_t elem_count, float* dst)
; Decodes elem_count floats from ceil(elem_count/32) * 8 bytes.
; Returns elem_count in EAX.
; ============================================================================
Bp1DecodeBlock PROC FRAME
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
    sub rsp, 20h
    .allocstack 20h
    .endprolog

    test rcx, rcx
    jz  bdb_zero
    test r8, r8
    jz  bdb_zero
    test edx, edx
    jz  bdb_zero

    mov rsi, rcx            ; src
    mov ebx, edx            ; remaining
    mov rdi, r8             ; dst
    mov r13d, edx           ; total elem_count

    call Bp1DetectAvx2
    mov r14d, eax

bdb_loop:
    mov r15d, ebx
    cmp r15d, BP1_GROUP_SIZE
    jbe bdb_chunk_ok
    mov r15d, BP1_GROUP_SIZE
bdb_chunk_ok:
    mov rcx, rsi
    mov edx, r15d
    mov r8, rdi
    test r14d, r14d
    jz  bdb_use_scalar
    call Bp1DecodeGroupAvx2
    jmp bdb_next
bdb_use_scalar:
    call Bp1DecodeGroupScalar
bdb_next:
    add rsi, BP1_GROUP_BYTES
    mov eax, r15d
    shl rax, 2
    add rdi, rax
    sub ebx, r15d
    jnz bdb_loop

    mov eax, r13d
    jmp bdb_done

bdb_zero:
    xor eax, eax

bdb_done:
    add rsp, 20h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
Bp1DecodeBlock ENDP

END
