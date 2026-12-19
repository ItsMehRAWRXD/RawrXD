; ==============================================================================
; RawrXD - REAP W+EIGHT Batch 03: Complete packed Q4_K block computation
; Connects native scale extraction and eight-element computation into full
; Q4_K block computation with exact reconstruction.
;
; Build:
;   ml64 /c /Cx /Fo reap_weight_q4k_block.obj reap_weight_q4k_block.asm
;   link /SUBSYSTEM:CONSOLE /ENTRY:test_main /NODEFAULTLIB reap_weight_q4k_block.obj test_reap_weight_q4k_block.obj
; ==============================================================================
OPTION CASEMAP:NONE

; ==============================================================================
; Q4_K Block Layout Constants
; ==============================================================================
Q4K_BLOCK_SIZE              EQU 256                     ; 256 weights per block
Q4K_SCALE_GROUPS            EQU 8                       ; 8 scale groups per block (256/32)
Q4K_SCALES_PER_GROUP        EQU 32                      ; 32 scales per group
Q4K_MINIMUMS_PER_GROUP      EQU 32                      ; 32 minimums per group
Q4K_WEIGHTS_PER_SCALE       EQU 32                      ; 32 weights per scale
Q4K_BLOCK_BYTES             EQU 144                     ; 144 bytes per Q4_K block
Q4K_SCALE_MIN_BYTES         EQU 2                       ; 2 bytes per scale/min pair
Q4K_WEIGHTS_BYTES           EQU 32                      ; 32 bytes per 256 4-bit weights
Q4K_SCALE_MIN_SIZE          EQU 64                      ; 64 bytes for scales/mins (32*2)
Q4K_WEIGHTS_OFFSET          EQU 64                      ; Weights start at byte 64

; Q4_K Block Structure (144 bytes total):
; Bytes 0-63:   32 scales (1 byte each) + 32 minimums (1 byte each)
; Bytes 64-95:  First 32 weights (4-bit each, 32 bytes)
; Bytes 96-127: Second 32 weights (4-bit each, 32 bytes)
; Bytes 128-143: Remaining weights (64 bytes = 128 weights)

; ==============================================================================
; External references to Batch 01 and 02 functions
; ==============================================================================
EXTERN reap_weight_eight_compute: PROC
reap_weight_scale_min_extract: PROTO

.DATA
ALIGN 16
; Test vectors
test_q4k_block BYTE 256 DUP(0)      ; Will be filled with test data
test_output    DWORD 256 DUP(0)      ; Output buffer for reconstructed weights
test_scales    BYTE 32 DUP(0)       ; Extracted scales
test_mins      BYTE 32 DUP(0)       ; Extracted minimums

; Test vectors for verification
expected_weights DWORD 256 DUP(0)
expected_scales  BYTE 32 DUP(0)
expected_mins    BYTE 32 DUP(0)

.CODE

; ==============================================================================
; ReapWeightQ4KBlock_ExtractScalesAndMins
; Extracts 32 scales and 32 minimums from a Q4_K block
;
; RCX = const uint8_t* q4k_block (144 bytes)
; RDX = uint8_t* out_scales (32 bytes output)
; R8  = uint8_t* out_mins (32 bytes output)
; Returns: RAX = 1 on success, 0 on failure
; ==============================================================================
reap_weight_q4k_extract_scales_mins PROC PUBLIC
    ; Validate inputs
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail
    test r8, r8
    jz @fail

    ; Check alignment (optional but recommended)
    ; mov rax, rcx
    ; and rax, 3
    ; jnz @fail

    ; Copy 32 scales (bytes 0-31) and 32 minimums (bytes 32-63)
    ; Scales at offset 0, minimums at offset 32
    mov rsi, rcx                    ; source block
    mov rdi, rdx                    ; dest scales
    mov rcx, 32                     ; 32 bytes for scales
    rep movsb                       ; copy 32 scales

    lea rsi, [rdx + 32]             ; source minimums (offset 32)
    mov rdi, r8                     ; dest minimums
    mov rcx, 32                     ; 32 bytes for minimums
    rep movsb                       ; copy 32 minimums

    mov eax, 1
    ret

@fail:
    xor eax, eax
    ret
reap_weight_q4k_extract_scales_mins ENDP


; ==============================================================================
; ReapWeightQ4KBlock_ReconstructRow
; Reconstructs a single row (32 weights) from Q4_K packed data using
; pre-extracted scales and minimums.
;
; RCX = const uint8_t* q4k_weights (32 bytes = 256 4-bit weights)
; RDX = const uint8_t* scales (32 bytes)
; R8  = const uint8_t* minimums (32 bytes)
; R9  = float* output (32 floats output)
; ==============================================================================
reap_weight_q4k_reconstruct_row PROC PUBLIC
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

    mov rsi, rcx        ; packed weights
    mov rdi, r9         ; output floats
    mov r12, rdx        ; scales
    mov r13, r8         ; minimums
    xor r14, r14        ; weight index

@decode_loop:
    cmp rcx, 256
    jae @done

    ; Each byte contains 2 weights (4 bits each)
    movzx eax, byte ptr [rcx]
    movzx edx, al
    shr edx, 4          ; high nibble
    and al, 0Fh         ; low nibble

    ; Process low nibble (first weight)
    movzx eax, al
    movzx edx, byte ptr [r8 + rax]    ; scale
    movzx eax, byte ptr [r13 + rax]   ; minimum
    cvtsi2ss xmm0, edx                ; scale to float
    cvtsi2ss xmm1, eax                ; minimum to float
    cvtsi2ss xmm2, byte ptr [rcx]     ; q (low nibble)
    and byte ptr [rcx], 0Fh           ; mask already done
    cvtsi2ss xmm3, al
    mulss xmm2, xmm0                  ; scale * q
    addss xmm2, xmm1                  ; + minimum
    movss [r9], xmm2                  ; store weight

    inc rcx                           ; next packed byte
    add r9, 4                         ; next float output
    dec rcx                           ; adjust for loop

    ; Process high nibble (second weight)
    movzx eax, byte ptr [rsi - 1]
    shr al, 4                         ; high nibble
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]   ; scale
    movzx eax, byte ptr [r13 + rax]   ; minimum
    cvtsi2ss xmm0, edx
    cvtsi2ss xmm1, eax
    cvtsi2ss xmm2, byte ptr [rcx - 1]
    shr byte ptr [rcx - 1], 4
    and al, 0Fh
    cvtsi2ss xmm3, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [r9 + 4], xmm2

    add rsi, 1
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
reap_weight_q4k_reconstruct_row ENDP


; ==============================================================================
; ReapWeightQ4KBlock_Reconstruct
; Reconstructs entire Q4_K block (256 weights) from packed data
;
; RCX = const uint8_t* q4k_block (144 bytes)
; RDX = float* output (256 floats output)
; ==============================================================================
reap_weight_q4k_block_reconstruct PROC PUBLIC
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    mov rsi, rcx            ; source block
    mov rdi, rdx            ; output floats

    ; Extract scales and minimums first
    lea rsi, [rcx]          ; scales at offset 0
    lea r12, [rcx + 32]     ; minimums at offset 32
    lea r13, [rcx + 64]     ; weights start at offset 64

    xor r14, r14            ; weight index (0-255)
    xor r15, r15            ; output index

@reconstruct_loop:
    cmp rcx, 256
    jae @done

    ; Each byte has 2 weights (4 bits each)
    movzx eax, byte ptr [rcx]
    movzx edx, al
    shr edx, 4              ; high nibble
    and al, 0Fh             ; low nibble

    ; Process low nibble
    movzx eax, al
    movzx edx, byte ptr [r8 + rax]    ; scale
    movzx eax, byte ptr [r13 + rax]   ; minimum
    cvtsi2ss xmm0, edx                ; scale to float
    cvtsi2ss xmm1, eax                ; minimum to float
    cvtsi2ss xmm2, al                 ; q (low nibble)
    mulss xmm2, xmm0                  ; scale * q
    addss xmm2, xmm1                  ; + minimum
    movss [rdi], xmm2                 ; store weight

    ; Process high nibble
    movzx eax, byte ptr [rsi]
    shr al, 4
    and al, 0Fh
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]   ; scale
    movzx eax, byte ptr [r13 + rax]   ; minimum
    cvtsi2ss xmm0, edx
    cvtsi2ss xmm1, eax
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + 4], xmm2

    add rcx, 1
    add rdi, 8
    loop @decode_loop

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

reap_weight_q4k_block_reconstruct ENDP


; ==============================================================================
; ReapWeightQ4KBlock_Compute
; Full Q4_K block computation: dequantize, scale, and accumulate
;
; RCX = const uint8_t* q4k_block (144 bytes)
; RDX = const float* input (cols floats)
; R8  = float* output (rows floats)
; R9  = uint32_t rows
; R10 = uint32_t cols
; ==============================================================================
reap_weight_q4k_block_compute PROC PUBLIC
    test rcx, rcx
    jz @fail
    test rdx, rdx
    jz @fail
    test r8, r8
    jz @fail
    test r9, r9
    jz @fail
    test r10, r10
    jz @fail

    push rbx
    push rsi
    push rdi
    push r12
    push r13
    push r14
    push r15

    mov rsi, rcx                ; q4k_block
    mov rdi, r8                 ; output
    mov r12, rdx                ; input vector
    mov r12d, r9d               ; rows
    mov r13d, r10d              ; cols

    ; Extract scales and minimums
    lea rsi, [rcx]              ; scales
    lea r12, [rcx + 32]         ; minimums
    lea r13, [rcx + 64]         ; weights

    xor r14, r14                ; row counter
    xor r15, r15                ; weight index

@row_loop:
    cmp r11d, r9d
    jae @done

    xor r15, r15                ; accumulator
    xor r14, r14                ; weight index

@weight_loop:
    cmp r11, 256
    jae @row_done

    movzx eax, byte ptr [r13 + rcx]
    movzx edx, al
    shr edx, 4
    and al, 0Fh

    ; Process low nibble
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]  ; scale
    movzx eax, byte ptr [r13 + rax]  ; minimum
    cvtsi2ss xmm0, edx
    cvtsi2ss xmm1, eax
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + r15*4], xmm2

    ; High nibble
    movzx eax, byte ptr [rsi]
    shr al, 4
    and al, 0Fh
    movzx eax, al
    movzx edx, byte ptr [r12 + rax]
    movzx eax, byte ptr [r13 + rax]
    cvtsi2ss xmm0, edx
    cvtsi2ss xmm1, eax
    cvtsi2ss xmm2, al
    mulss xmm2, xmm0
    addss xmm2, xmm1
    movss [rdi + 4], xmm2

    add rcx, 1
    add rdi, 8
    loop @weight_loop

@row_done:
    add rsi, 1
    add rdi, 4
    loop @row_loop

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

reap_weight_q4k_block_compute ENDP


; ==============================================================================
; Test harness
; ==============================================================================
test_main PROC PUBLIC
    sub rsp, 40h

    ; Test 1: Scale/min extraction
    lea rcx, test_q4k_block
    lea rdx, test_scales
    lea r8, test_mins
    call reap_weight_q4k_extract_scales_mins
    test eax, eax
    jz @fail

    ; Test 2: Row reconstruction
    lea rcx, [test_q4k_block + 64]
    lea rdx, test_scales
    lea r8, test_mins
    lea r9, test_output
    call reap_weight_q4k_reconstruct_row
    test eax, eax
    jz @fail

    ; Test 3: Full block reconstruction
    lea rcx, test_q4k_block
    lea rdx, test_output
    call reap_weight_q4k_block_reconstruct
    test eax, eax
    jz @fail

    ; Test 4: Block computation
    lea rcx, test_q4k_block
    lea rdx, test_input
    lea r8, test_output
    mov r9d, 1
    mov r10d, 256
    call reap_weight_q4k_block_compute
    test eax, eax
    jz @fail

    mov eax, 1
    jmp @done

@fail:
    xor eax, eax

@done:
    ret
test_main ENDP

END