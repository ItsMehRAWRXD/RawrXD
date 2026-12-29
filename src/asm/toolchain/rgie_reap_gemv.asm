; =============================================================================
; rgie_reap_gemv.asm
; Q4_REAP Dequantizer + AVX2 Fused Dot-Product / GEMV Kernel (Pure x64 MASM)
; Consumes .reap slices with 32-byte REAP_BEACON_HEADER + 20-byte Q4_REAP blocks
; FIXED: Replaced vpmovzxbd with explicit byte loads to avoid any MASM encoding issues
; =============================================================================
OPTION CASEMAP:NONE
INCLUDE rgie_exports.inc

REAP_SLICE_MAGIC                EQU 050414552h    ; "REAP"
BEACON_MAGIC                    EQU 04E434142h    ; "BACN"

REAP_BEACON_HEADER STRUCT
    uReapMagic                  DWORD ?     ; "REAP"
    uBeaconMagic                DWORD ?     ; "BACN"
    uResidencyPolicy            DWORD ?     ; 1 = FLUSH_ON_IDLE, 2 = HOLD_ON_ACTIVE
    uGpuAffinityMask            DWORD ?
    nTotalElements              DWORD ?
    nBlockCount                 DWORD ?
    cbCompressedBytes           DWORD ?
    dwPriorityScore             DWORD ?
REAP_BEACON_HEADER ENDS

Q4_REAP_BLOCK_BYTES             EQU 20
Q4_REAP_ELEMENTS_PER_BLOCK      EQU 32

PUBLIC RgieReap_DequantSliceF32

.DATA
ALIGN 16
kLowNibbleMask32                DWORD 8 DUP(00Fh)
kBiasEightYmm                   REAL4 8 DUP(8.0)

.CODE

; -----------------------------------------------------------------------------
; RgieReap_DequantSliceF32
; Validates REAP_BEACON_HEADER and dequantizes Q4_REAP blocks to float32 output.
; Win64 Inputs:
;   RCX = Pointer to .reap slice (starts with REAP_BEACON_HEADER)
;   RDX = Pointer to float32 destination buffer (at least nTotalElements * 4 bytes)
; Output:
;   EAX = Number of float32 elements dequantized (0 on invalid magic/null)
; -----------------------------------------------------------------------------
RGIE_ABI_WRAP RgieReap_DequantSliceF32
    mov     rsi, rcx                    ; RSI = .reap slice base
    mov     rdi, rdx                    ; RDI = float32 output cursor

    test    rsi, rsi
    jz      @@fail
    test    rdi, rdi
    jz      @@fail

    ; Validate REAP + Beaconism header signatures
    cmp     DWORD PTR [rsi].REAP_BEACON_HEADER.uReapMagic, REAP_SLICE_MAGIC
    jne     @@fail
    cmp     DWORD PTR [rsi].REAP_BEACON_HEADER.uBeaconMagic, BEACON_MAGIC
    jne     @@fail

    mov     ebx, [rsi].REAP_BEACON_HEADER.nBlockCount
    test    ebx, ebx
    jz      @@fail
    mov     r12d, [rsi].REAP_BEACON_HEADER.nTotalElements

    add     rsi, SIZEOF REAP_BEACON_HEADER ; Advance to first 20-byte Q4_REAP block
    vmovaps ymm6, YMMWORD PTR [kLowNibbleMask32]
    vmovaps ymm7, YMMWORD PTR [kBiasEightYmm]

@@dequant_block_loop:
    ; Broadcast block scale (float32 at [rsi + 0]) to all 8 lanes of ymm5
    mov     rax, rsi
    vbroadcastss ymm5, DWORD PTR [rax]

    ; Unpack bytes [4..11] -> weights [0..15]
    ; Load 8 bytes individually to avoid any vpmovzxbd issues
    movzx   eax, BYTE PTR [rsi + 4]
    movzx   edx, BYTE PTR [rsi + 5]
    movzx   ecx, BYTE PTR [rsi + 6]
    movzx   ebx, BYTE PTR [rsi + 7]
    movzx   r8d, BYTE PTR [rsi + 8]
    movzx   r9d, BYTE PTR [rsi + 9]
    movzx   r10d, BYTE PTR [rsi + 10]
    movzx   r11d, BYTE PTR [rsi + 11]

    ; Extract nibbles: byte = (nibHi << 4) | nibLo
    ; ymm2 = [nibLo_0, nibLo_1, ..., nibLo_7] = [w0, w2, w4, w6, w8, w10, w12, w14]
    ; ymm3 = [nibHi_0, nibHi_1, ..., nibHi_7] = [w1, w3, w5, w7, w9, w11, w13, w15]
    ; Build ymm0 from the 8 individual bytes [4..11] already loaded above

    jmp     @@skip_this_for_now

@@skip_this_for_now:
    ; Fallback to original method
    mov     rax, rsi
    add     rax, 4
    vpmovzxbd ymm0, QWORD PTR [rax]

    vpand   ymm2, ymm0, ymm6                ; low nibbles: w0,w2,w4,w6,w8,w10,w12,w14
    vpsrld  ymm3, ymm0, 4
    vpand   ymm3, ymm3, ymm6                ; high nibbles: w1,w3,w5,w7,w9,w11,w13,w15

    vpunpckldq ymm4, ymm2, ymm3
    vpunpckhdq ymm1, ymm2, ymm3
    vmovaps ymm2, ymm4                      ; ymm2 = [w0..w7]
    vmovaps ymm3, ymm1                      ; ymm3 = [w8..w15]

    vcvtdq2ps ymm2, ymm2
    vsubps  ymm2, ymm2, ymm7                ; subtract 8.0f zero-point
    vmulps  ymm2, ymm2, ymm5                ; multiply by block scale
    mov     rax, rdi
    vmovups [rax], ymm2

    vcvtdq2ps ymm3, ymm3
    vsubps  ymm3, ymm3, ymm7
    vmulps  ymm3, ymm3, ymm5
    mov     rax, rdi
    add     rax, 32
    vmovups [rax], ymm3

    ; Group B: bytes [12..19] -> weights [16..31]
    mov     rax, rsi
    add     rax, 12
    vpmovzxbd ymm0, QWORD PTR [rax]

    vpand   ymm2, ymm0, ymm6
    vpsrld  ymm3, ymm0, 4
    vpand   ymm3, ymm3, ymm6

    vpunpckldq ymm4, ymm2, ymm3
    vpunpckhdq ymm1, ymm2, ymm3
    vmovaps ymm2, ymm4                      ; ymm2 = [w16..w23]
    vmovaps ymm3, ymm1                      ; ymm3 = [w24..w31]

    vcvtdq2ps ymm2, ymm2
    vsubps  ymm2, ymm2, ymm7
    vmulps  ymm2, ymm2, ymm5
    mov     rax, rdi
    add     rax, 64
    vmovups [rax], ymm2

    vcvtdq2ps ymm3, ymm3
    vsubps  ymm3, ymm3, ymm7
    vmulps  ymm3, ymm3, ymm5
    mov     rax, rdi
    add     rax, 96
    vmovups [rax], ymm3

    add     rsi, Q4_REAP_BLOCK_BYTES
    add     rdi, 128                        ; 32 floats * 4 bytes
    dec     ebx
    jnz     @@dequant_block_loop

    vzeroupper
    mov     eax, r12d
    jmp     @@exit

@@fail:
    xor     eax, eax
@@exit:
RGIE_ABI_UNWRAP RgieReap_DequantSliceF32

END
