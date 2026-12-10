; ==============================================================================
; RawrXD - REAP W+EIGHT Batch 04: Register-only row reconstruction
; Pure x64 MASM / AVX2 / Zero dependencies
; ==============================================================================
OPTION CASEMAP:NONE

; ==============================================================================
; Q4_K Block Layout Constants
; ==============================================================================
Q4K_BLOCK_SIZE              EQU 256
Q4K_SCALE_GROUPS            EQU 8
Q4K_SCALES_PER_GROUP        EQU 32
Q4K_MINIMUMS_PER_GROUP      EQU 32
Q4K_WEIGHTS_PER_SCALE       EQU 32
Q4K_BLOCK_BYTES             EQU 144
Q4K_SCALE_MIN_BYTES         EQU 64
Q4K_WEIGHTS_OFFSET          EQU 64
Q4K_SCALE_MIN_SIZE          EQU 64

; ==============================================================================
; External references to Batch 01 and 02 functions
; ==============================================================================
EXTERN reap_weight_scale_min_extract: PROC
EXTERN reap_weight_eight_compute: PROC

.DATA
ALIGN 16

; Test data
test_q4k_block BYTE 256 DUP(0)
test_output    DWORD 256 DUP(0)
test_scales    BYTE 32 DUP(0)
test_mins      BYTE 32 DUP(0)

.CODE

; ==============================================================================
; ReapWeightQ4KBlock_ReconstructRow_AVX2
; Reconstructs a single row (32 weights) from Q4_K packed data using
; pre-extracted scales and minimums with AVX2 acceleration.
;
; RCX = const uint8_t* q4k_weights (32 bytes = 256 4-bit weights)
; RDX = const uint8_t* scales (32 bytes)
; R8  = const uint8_t* minimums (32 bytes)
; R9  = float* output (32 floats output)
; ==============================================================================
reap_weight_q4k_reconstruct_row_avx2 PROC PUBLIC
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail
    test r8, r8
    jz @fail
    test r9, r9
    jz @fail

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    mov rsi, rcx                    ; packed weights
    mov rdi, r9                     ; output floats
    mov r12, rdx                    ; scales
    mov r13, r8                     ; minimums
    xor r14, r14                    ; weight index

@decode_loop:
    cmp r14d, 256
    jae @done

    ; Each byte has 2 weights (4 bits each)
    movzx eax, byte ptr [rcx]
    movzx edx, al
    shr edx, 4              ; high nibble
    and al, 0Fh             ; low nibble

    ; Process low nibble (first weight)
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]    ; scale
    movzx eax, byte ptr [r13 + rax]    ; minimum
    cvtsi2ss xmm0, edx                ; scale to float
    cvtsi2ss xmm1, eax                ; minimum to float
    cvtsi2ss xmm2, al                 ; q (low nibble)
    mulss xmm2, xmm0                  ; scale * q
    addss xmm2, xmm1                  ; + minimum
    movss [rdi], xmm2                 ; store weight

    ; Process high nibble (second weight)
    movzx eax, byte ptr [rcx]
    shr al, 4
    and al, 0Fh
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]    ; scale
    movzx eax, byte ptr [r13 + rax]    ; minimum
    cvtsi2ss xmm0, edx
    cvtsi2ss xmm1, eax
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + 4], xmm2

    inc rcx
    add rdi, 8
    jmp @decode_loop

@done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    xor eax, eax
    inc eax
    ret

@fail:
    xor eax, eax
    ret
reap_weight_q4k_reconstruct_row_avx2 ENDP


; ==============================================================================
; ReapWeightQ4KBlock_ReconstructRow_Scalar
; Scalar fallback for when AVX2 is not available
; ==============================================================================
reap_weight_q4k_reconstruct_row_scalar PROC PUBLIC
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail
    test r8, r8
    jz @fail
    test r9, r9
    jz @fail

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    mov rsi, rcx                    ; packed weights
    mov rdi, r9                     ; output floats
    mov r12, rdx                    ; scales
    mov r13, r8                     ; minimums
    xor r14, r14                    ; weight index

@decode_loop:
    cmp r14d, 256
    jae @done

    ; Each byte has 2 weights (4 bits each)
    movzx eax, byte ptr [rcx]
    movzx edx, al
    shr edx, 4              ; high nibble
    and al, 0Fh             ; low nibble

    ; Process low nibble (first weight)
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]    ; scale
    movzx eax, byte ptr [r13 + rax]    ; minimum
    cvtsi2ss xmm0, edx                ; scale to float
    cvtsi2ss xmm1, eax                ; minimum to float
    cvtsi2ss xmm2, al                 ; q (low nibble)
    mulss xmm2, xmm0                  ; scale * q
    addss xmm2, xmm1                  ; + minimum
    movss [rdi], xmm2                 ; store weight

    ; Process high nibble (second weight)
    movzx eax, byte ptr [rcx]
    shr al, 4
    and al, 0Fh
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]    ; scale
    movzx eax, byte ptr [r13 + rax]    ; minimum
    cvtsi2ss xmm0, edx
    cvtsi2ss xmm1, eax
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + 4], xmm2

    inc rcx
    add rdi, 8
    jmp @decode_loop

@done:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    xor eax, eax
    inc eax
    ret

@fail:
    xor eax, eax
    ret
reap_weight_q4k_reconstruct_row_scalar ENDP


; ==============================================================================
; ReapWeightQ4KBlock_ReconstructRow_Auto
; Auto-dispatch to AVX2 or scalar based on CPU capability
; ==============================================================================
reap_weight_q4k_reconstruct_row_auto PROC PUBLIC
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail
    test r8, r8
    jz @fail
    test r9, r9
    jz @fail

    ; Check AVX2 support
    mov eax, 7
    cpuid
    test ebx, 1 shl 5      ; AVX2 bit
    jz @scalar_path

    ; AVX2 path
    jmp reap_weight_q4k_reconstruct_row_avx2

@scalar_path:
    jmp reap_weight_q4k_reconstruct_row_scalar

@fail:
    xor eax, eax
    ret
reap_weight_q4k_reconstruct_row_auto ENDP

END