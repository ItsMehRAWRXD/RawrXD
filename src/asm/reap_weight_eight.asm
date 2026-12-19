; ==============================================================================
; RawrXD - REAP W+EIGHT Batch 01: Eight-element packed-weight computation
; Pure x64 MASM / AVX2 / Zero dependencies
; ==============================================================================
OPTION CASEMAP:NONE

; ==============================================================================
; Constants
; ==============================================================================
NEG_INF_VEC                     DWORD 8 DUP(0FF800000h)
IDX_STEP_VEC                    DWORD 0, 1, 2, 3, 4, 5, 6, 7
IDX_EIGHT_VEC                   DWORD 8 DUP(8)
ONE_F32                         REAL4 1.0
SOFT_CLOSE_BIAS                 REAL4 12.5
SCALE_JITTER_F32                REAL4 0.00000000023283064

; Q4_K Block Constants
Q4K_BLOCK_SIZE              EQU 256
Q4K_SCALE_GROUPS            EQU 8
Q4K_SCALES_PER_GROUP        EQU 32
Q4K_MINIMUMS_PER_GROUP      EQU 32
Q4K_WEIGHTS_PER_SCALE       EQU 32
Q4K_BLOCK_BYTES             EQU 144
Q4K_SCALE_MIN_BYTES         EQU 64
Q4K_WEIGHTS_OFFSET          EQU 64
Q4K_SCALE_MIN_SIZE          EQU 64
Q4K_SCALE_MIN_SIZE          EQU 64
Q4K_WEIGHTS_OFFSET          EQU 64
Q4K_SCALE_MIN_SIZE          EQU 64

; ==============================================================================
; ReapWeightScaleMin - Extract scale and min from Q4_K block
; ==============================================================================
; RCX = const uint8_t* q4k_block (144 bytes)
; RDX = uint8_t* out_scales (32 bytes)
; R8  = uint8_t* out_mins (32 bytes)
; Returns: RAX = 1 on success, 0 on failure
; ==============================================================================
reap_weight_scale_min_extract PROC PUBLIC
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail
    test r8, r8
    jz @fail

    ; Copy 32 scales (bytes 0-31) and 32 minimums (bytes 32-63)
    mov rsi, rcx
    mov rdi, rdx
    mov rcx, 32
    rep movsb

    lea rsi, [rdx + 32]
    mov rdi, r8
    mov rcx, 32
    rep movsb

    mov eax, 1
    ret

@fail:
    xor eax, eax
    ret
reap_weight_scale_min_extract ENDP


; ==============================================================================
; ReapWeightEight - Compute eight weight-activation products
; ==============================================================================
; RCX = const uint8_t* packed_weights (16 bytes = 128 weights)
; RDX = const float* activations (128 floats)
; R8  = float* output (8 floats)
; R9D = uint32_t scale_idx
; [RSP+28h] = const uint8_t* scales (32 bytes)
; [RSP+30h] = uint8_t* mins (32 bytes)
; Returns: void
; ==============================================================================
reap_weight_eight_compute PROC PUBLIC
    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15
    sub rsp, 48h

    mov rsi, rcx                    ; packed weights
    mov rdi, r8                     ; output
    mov r12, [rsp + 28h + 30h]      ; scales
    mov r13, r8                     ; mins (r8 from caller)
    mov r14d, r9d                   ; scale_idx

    ; Decode 128 packed weights (4 bits each)
    xor r15, r15

@decode_loop:
    cmp r15, 64
    jae @compute

    movzx eax, byte ptr [rcx + r15]
    movzx r10d, al
    shr r10d, 4
    and al, 0Fh

    ; Low nibble
    movzx r10d, al
    movzx r11d, byte ptr [r12 + r10]  ; scale
    movzx r10d, byte ptr [r13 + r10]  ; min
    cvtsi2ss xmm0, r11d
    cvtsi2ss xmm1, r10d
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + r14*4], xmm2

    inc r15
    cmp r15, 64
    jae @compute

    ; High nibble
    movzx eax, byte ptr [rsi + r14]
    shr al, 4
    movzx r10d, al
    movzx r11d, byte ptr [r12 + r10]
    movzx r10d, byte ptr [r13 + r10]
    cvtsi2ss xmm0, r11d
    cvtsi2ss xmm1, r10d
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + r14*4 + 4], xmm2

    inc r15
    jmp @decode_loop

@compute:
    ; Multiply by activations and accumulate
    vmovups ymm0, YMMWORD PTR [rdx]
    vmovups ymm1, YMMWORD PTR [rdx + 32]
    vmovups ymm2, YMMWORD PTR [rdx + 64]
    vmovups ymm3, YMMWORD PTR [rdx + 96]

    vmovups ymm4, YMMWORD PTR [rdi]
    vmovups ymm5, YMMWORD PTR [rdi + 32]
    vmovups ymm4, YMMWORD PTR [rdi + 64]
    vmovups ymm5, YMMWORD PTR [rdi + 96]

    vfmadd231ps ymm0, ymm4, ymm1
    vfmadd231ps ymm1, ymm5, ymm2
    vfmadd231ps ymm2, ymm6, ymm3
    vfmadd231ps ymm3, ymm7, ymm3

    vhaddps ymm0, ymm0, ymm1
    vhaddps ymm2, ymm2, ymm3
    vhaddps ymm0, ymm0, ymm2
    vextractf128 xmm1, ymm0, 1
    vaddps xmm0, xmm0, xmm1
    vhaddps xmm0, xmm0, xmm0
    vmovss [r8], xmm0

    add rsp, 48h
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

reap_weight_eight_compute ENDP
END
Use code with caution.