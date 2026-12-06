; ============================================================================
; RawrXD_Pyre_GEMM_FP32.asm  --  Native Pyre FP32 GEMM (MASM x64)
; ============================================================================
; Implements the canonical Pyre compute symbol:
;
;   int asm_pyre_gemm_fp32(const float* A, const float* B, float* C,
;                          uint32_t M, uint32_t N, uint32_t K);
;
; Row-major:  C[M x N] = A[M x K] * B[K x N]
; C must not overlap A or B. Caller owns all buffers.
;
; Windows x64 ABI:
;   RCX = A      RDX = B      R8 = C      R9D = M
;   [RSP+28h] = N (5th arg)   [RSP+30h] = K (6th arg)
;
; Returns:  0 success,  -1 invalid input,  -2 address-size overflow
;
; No external symbols, no CRT, no CUDA/Vulkan/BLAS. Pure scalar SSE.
; ============================================================================

OPTION CASEMAP:NONE

.code

PUBLIC asm_pyre_gemm_fp32

asm_pyre_gemm_fp32 PROC FRAME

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
    .endprolog

    ; After 7 pushes (56 bytes): 5th arg at [rsp+28h+38h]=[rsp+60h]=96,
    ; 6th arg at [rsp+30h+38h]=[rsp+68h]=104.
    mov r12, rcx                ; A
    mov r13, rdx                ; B
    mov r14, r8                 ; C
    mov r15d, r9d               ; M
    mov ebx, DWORD PTR [rsp+96] ; N
    mov esi, DWORD PTR [rsp+104]; K

    ; ---- validate input ----
    test r15d, r15d
    jz gemm_invalid
    test ebx, ebx
    jz gemm_invalid
    test esi, esi
    jz gemm_invalid
    test r12, r12
    jz gemm_invalid
    test r13, r13
    jz gemm_invalid
    test r14, r14
    jz gemm_invalid

    ; ---- validate M*K*4, K*N*4, M*N*4 do not overflow ----
    mov eax, r15d
    imul rax, rsi               ; M*K (64-bit)
    shl rax, 2
    jc gemm_overflow
    add rax, r12
    jc gemm_overflow

    mov eax, esi
    imul rax, rbx               ; K*N
    shl rax, 2
    jc gemm_overflow
    add rax, r13
    jc gemm_overflow

    mov eax, r15d
    imul rax, rbx               ; M*N
    shl rax, 2
    jc gemm_overflow
    add rax, r14
    jc gemm_overflow

    xor edi, edi                ; m = 0

gemm_row:
    xor r10d, r10d              ; n = 0

gemm_col:
    xorps xmm0, xmm0            ; acc = 0
    xor r11d, r11d              ; k = 0

gemm_inner:
    mov rax, rdi
    imul rax, rsi               ; m*K
    add rax, r11                ; m*K + k
    movss xmm1, DWORD PTR [r12 + rax*4]   ; A[m*K+k]

    mov rax, r11
    imul rax, rbx               ; k*N
    add rax, r10                ; k*N + n
    movss xmm2, DWORD PTR [r13 + rax*4]   ; B[k*N+n]

    mulss xmm1, xmm2
    addss xmm0, xmm1

    inc r11
    cmp r11, rsi
    jb gemm_inner

    mov rax, rdi
    imul rax, rbx               ; m*N
    add rax, r10                ; m*N + n
    movss DWORD PTR [r14 + rax*4], xmm0   ; C[m*N+n] = acc

    inc r10
    cmp r10, rbx
    jb gemm_col

    inc rdi
    cmp rdi, r15
    jb gemm_row

    xor eax, eax
    jmp gemm_exit

gemm_invalid:
    mov eax, -1
    jmp gemm_exit

gemm_overflow:
    mov eax, -2

gemm_exit:
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret

asm_pyre_gemm_fp32 ENDP

END