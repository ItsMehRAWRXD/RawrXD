; ============================================================================
; RawrXD_Pyre_Project_F32.asm  --  Native activation projection (MASM x64)
; ============================================================================
; Implements the measurement-derived bounded activation projection used by
; the Deep2 behavior-steering path:
;
;   int asm_pyre_project_f32(float* hidden, const float* direction,
;                            uint64_t width, float adjustment);
;
;   hidden[i] -= adjustment * direction[i]   for i in [0, width)
;
; Buffers must be valid and non-overlapping. Caller validates that
; `adjustment` is finite. Direction is expected pre-normalized.
;
; Windows x64 ABI:
;   RCX = hidden   RDX = direction   R8 = width   XMM3 = adjustment
;
; Returns: 0 success, -1 invalid input
;
; No external symbols, no CRT. SSE (unaligned) body + scalar tail.
; ============================================================================

OPTION CASEMAP:NONE

.code

PUBLIC asm_pyre_project_f32

asm_pyre_project_f32 PROC

    test rcx, rcx
    jz project_invalid
    test rdx, rdx
    jz project_invalid
    test r8, r8
    jz project_invalid

    ; width*4 must not overflow / wrap the end pointer
    mov rax, r8
    shl rax, 2
    jc project_invalid
    mov r9, rcx
    add r9, rax
    jc project_invalid
    mov r9, rdx
    add r9, rax
    jc project_invalid

    ; broadcast adjustment to all lanes
    shufps xmm3, xmm3, 0

project_vector:
    cmp r8, 4
    jb project_tail

    movups xmm0, XMMWORD PTR [rcx]
    movups xmm1, XMMWORD PTR [rdx]
    mulps xmm1, xmm3
    subps xmm0, xmm1
    movups XMMWORD PTR [rcx], xmm0

    add rcx, 16
    add rdx, 16
    sub r8, 4
    jmp project_vector

project_tail:
    test r8, r8
    jz project_done

    movss xmm0, DWORD PTR [rcx]
    movss xmm1, DWORD PTR [rdx]
    mulss xmm1, xmm3
    subss xmm0, xmm1
    movss DWORD PTR [rcx], xmm0

    add rcx, 4
    add rdx, 4
    dec r8
    jmp project_tail

project_done:
    xor eax, eax
    ret

project_invalid:
    mov eax, -1
    ret

asm_pyre_project_f32 ENDP

END