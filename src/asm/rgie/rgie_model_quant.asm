; ==============================================================================
; File: src/asm/rgie/rgie_model_quant.asm
; Zero-CRT x64 MASM64 Drop-In: AVX2+FMA Dot-Product with Post-FMA CLFLUSHOPT
; Dependencies: None (pure hardware AVX2 + FMA + CLFLUSHOPT)
; ==============================================================================

OPTION CASEMAP:NONE

PUBLIC RGIEFmaDotProductEvictF32
PUBLIC RGIEFmaDotProductHoldF32

.CODE

; ------------------------------------------------------------------------------
; float RGIEFmaDotProductEvictF32(const float* pWeights, const float* pActivations,
;                                  uint64_t elementCount)
; RCX = pWeights (32-byte aligned preferred, unaligned safe)
; RDX = pActivations
; R8  = elementCount (number of float32 elements)
; Executes 32-float unrolled AVX2+FMA loop and immediately evicts consumed
; weight cache lines (128 bytes = 2 cache lines per iteration) via CLFLUSHOPT.
; Returns: XMM0 = scalar float32 dot product
; ------------------------------------------------------------------------------
RGIEFmaDotProductEvictF32 PROC FRAME
    sub     rsp, 40
    .allocstack 40
    vmovaps XMMWORD PTR [rsp + 0], xmm6
    .savexmm128 xmm6, 0
    vmovaps XMMWORD PTR [rsp + 16], xmm7
    .savexmm128 xmm7, 16
    .endprolog

    vxorps  ymm0, ymm0, ymm0        ; Accumulator 0 (8 floats)
    vxorps  ymm1, ymm1, ymm1        ; Accumulator 1 (8 floats)
    vxorps  ymm2, ymm2, ymm2        ; Accumulator 2 (8 floats)
    vxorps  ymm3, ymm3, ymm3        ; Accumulator 3 (8 floats)

    test    rcx, rcx
    jz      @DoneZero
    test    rdx, rdx
    jz      @DoneZero
    test    r8, r8
    jz      @DoneZero

    mov     rax, r8
    shr     rax, 5                  ; Number of 32-float (128-byte) blocks
    test    rax, rax
    jz      @TailElements

@Loop32:
    vmovups ymm4, YMMWORD PTR [rcx + 0]
    vmovups ymm5, YMMWORD PTR [rcx + 32]
    vmovups ymm6, YMMWORD PTR [rcx + 64]
    vmovups ymm7, YMMWORD PTR [rcx + 96]

    vfmadd231ps ymm0, ymm4, YMMWORD PTR [rdx + 0]
    vfmadd231ps ymm1, ymm5, YMMWORD PTR [rdx + 32]
    vfmadd231ps ymm2, ymm6, YMMWORD PTR [rdx + 64]
    vfmadd231ps ymm3, ymm7, YMMWORD PTR [rdx + 96]

    ; Post-FMA cache-line eviction of consumed weight lines (2 x 64B)
    clflushopt BYTE PTR [rcx + 0]
    clflushopt BYTE PTR [rcx + 64]

    add     rcx, 128
    add     rdx, 128
    dec     rax
    jnz     @Loop32

@TailElements:
    ; Horizontal reduction of ymm0..ymm3 into ymm0
    vaddps  ymm0, ymm0, ymm1
    vaddps  ymm2, ymm2, ymm3
    vaddps  ymm0, ymm0, ymm2

    vextractf128 xmm1, ymm0, 1
    vaddps  xmm0, xmm0, xmm1
    vhaddps xmm0, xmm0, xmm0
    vhaddps xmm0, xmm0, xmm0

    ; Process remaining 0..31 scalar tail elements
    and     r8, 31
    jz      @EvictTail

    mov     r9, rcx                 ; Save tail start for cache flush
@ScalarLoop:
    vmovss  xmm4, DWORD PTR [rcx]
    vfmadd231ss xmm0, xmm4, DWORD PTR [rdx]
    add     rcx, 4
    add     rdx, 4
    dec     r8
    jnz     @ScalarLoop

    clflushopt BYTE PTR [r9]

@EvictTail:
    sfence
    vzeroupper
    jmp     @Epilogue

@DoneZero:
    vxorps  xmm0, xmm0, xmm0

@Epilogue:
    vmovaps xmm6, XMMWORD PTR [rsp + 0]
    vmovaps xmm7, XMMWORD PTR [rsp + 16]
    add     rsp, 40
    ret
RGIEFmaDotProductEvictF32 ENDP

; ------------------------------------------------------------------------------
; float RGIEFmaDotProductHoldF32(const float* pWeights, const float* pActivations,
;                                 uint64_t elementCount)
; Same AVX2+FMA kernel without cache-line eviction (used during BEACON_STATE_ACTIVE)
; ------------------------------------------------------------------------------
RGIEFmaDotProductHoldF32 PROC FRAME
    sub     rsp, 40
    .allocstack 40
    vmovaps XMMWORD PTR [rsp + 0], xmm6
    .savexmm128 xmm6, 0
    vmovaps XMMWORD PTR [rsp + 16], xmm7
    .savexmm128 xmm7, 16
    .endprolog

    vxorps  ymm0, ymm0, ymm0
    vxorps  ymm1, ymm1, ymm1
    vxorps  ymm2, ymm2, ymm2
    vxorps  ymm3, ymm3, ymm3

    test    rcx, rcx
    jz      @DoneZeroHold
    test    rdx, rdx
    jz      @DoneZeroHold
    test    r8, r8
    jz      @DoneZeroHold

    mov     rax, r8
    shr     rax, 5
    test    rax, rax
    jz      @TailHold

@Loop32Hold:
    vmovups ymm4, YMMWORD PTR [rcx + 0]
    vmovups ymm5, YMMWORD PTR [rcx + 32]
    vmovups ymm6, YMMWORD PTR [rcx + 64]
    vmovups ymm7, YMMWORD PTR [rcx + 96]

    vfmadd231ps ymm0, ymm4, YMMWORD PTR [rdx + 0]
    vfmadd231ps ymm1, ymm5, YMMWORD PTR [rdx + 32]
    vfmadd231ps ymm2, ymm6, YMMWORD PTR [rdx + 64]
    vfmadd231ps ymm3, ymm7, YMMWORD PTR [rdx + 96]

    add     rcx, 128
    add     rdx, 128
    dec     rax
    jnz     @Loop32Hold

@TailHold:
    vaddps  ymm0, ymm0, ymm1
    vaddps  ymm2, ymm2, ymm3
    vaddps  ymm0, ymm0, ymm2

    vextractf128 xmm1, ymm0, 1
    vaddps  xmm0, xmm0, xmm1
    vhaddps xmm0, xmm0, xmm0
    vhaddps xmm0, xmm0, xmm0

    and     r8, 31
    jz      @FinishHold

@ScalarLoopHold:
    vmovss  xmm4, DWORD PTR [rcx]
    vfmadd231ss xmm0, xmm4, DWORD PTR [rdx]
    add     rcx, 4
    add     rdx, 4
    dec     r8
    jnz     @ScalarLoopHold

@FinishHold:
    vzeroupper
    jmp     @EpilogueHold

@DoneZeroHold:
    vxorps  xmm0, xmm0, xmm0

@EpilogueHold:
    vmovaps xmm6, XMMWORD PTR [rsp + 0]
    vmovaps xmm7, XMMWORD PTR [rsp + 16]
    add     rsp, 40
    ret
RGIEFmaDotProductHoldF32 ENDP

END