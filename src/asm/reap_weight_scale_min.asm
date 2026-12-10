; ==============================================================================
; RawrXD - REAP W+EIGHT Batch 02: Native Q4_K Scale and Minimum Extraction
; Pure x64 MASM / AVX2 / Zero dependencies
; ==============================================================================
OPTION CASEMAP:NONE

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

END
Use code with caution.