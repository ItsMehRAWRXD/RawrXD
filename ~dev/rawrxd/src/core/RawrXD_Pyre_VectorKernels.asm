; ============================================================================
; RawrXD_Pyre_VectorKernels.asm  --  Native Pyre vector kernels (MASM x64)
; ============================================================================
; Authoritative Pyre ABI (from pyre_compute.h), Windows x64:
;
;   int asm_pyre_gemv_fp32(const float* A, const float* x, float* y,
;                          uint32_t M, uint32_t K);
;       RCX=A  RDX=x  R8=y  R9D=M  [RSP+28h]=K
;
;   int asm_pyre_add_fp32(const float* a, const float* b, float* out,
;                         uint32_t count);        RCX=a RDX=b R8=out R9D=count
;
;   int asm_pyre_mul_fp32(const float* a, const float* b, float* out,
;                         uint32_t count);        RCX=a RDX=b R8=out R9D=count
;
;   int asm_pyre_rmsnorm(const float* input, const float* weight, float* out,
;                        uint32_t dim, float eps);
;       RCX=input RDX=weight R8=out R9D=dim [RSP+28h]=eps
;
;   int asm_pyre_embedding_lookup(const float* table, const uint32_t* ids,
;                                 float* out, uint32_t count, uint32_t dim);
;       RCX=table RDX=ids R8=out R9D=count [RSP+28h]=dim
;
; All routines: no external calls, no CRT, caller-owned non-overlapping buffers.
; Leaf routines use volatile registers only (except embedding, which preserves
; RSI/RDI via a frame).
; ============================================================================

OPTION CASEMAP:NONE

.code

PUBLIC asm_pyre_gemv_fp32
PUBLIC asm_pyre_add_fp32
PUBLIC asm_pyre_mul_fp32
PUBLIC asm_pyre_rmsnorm
PUBLIC asm_pyre_embedding_lookup

; ---------------------------------------------------------------- GEMV -----
asm_pyre_gemv_fp32 PROC
    test rcx, rcx
    jz gv_bad
    test rdx, rdx
    jz gv_bad
    test r8, r8
    jz gv_bad
    test r9d, r9d
    jz gv_bad
    mov r10d, DWORD PTR [rsp+28h]      ; K
    test r10d, r10d
    jz gv_bad

gv_row:
    xorps xmm0, xmm0
    xor eax, eax
gv_inner:
    movss xmm1, DWORD PTR [rcx+rax*4]
    mulss xmm1, DWORD PTR [rdx+rax*4]
    addss xmm0, xmm1
    inc eax
    cmp eax, r10d
    jb gv_inner

    movss DWORD PTR [r8], xmm0
    shl r10, 2                          ; r10 = K*4 (r10 zero-extended)
    add rcx, r10                        ; advance A by one row
    shr r10, 2                          ; restore K
    add r8, 4
    dec r9d
    jnz gv_row

    xor eax, eax
    ret
gv_bad:
    mov eax, -1
    ret
asm_pyre_gemv_fp32 ENDP

; ---------------------------------------------------------------- ADD ------
asm_pyre_add_fp32 PROC
    test rcx, rcx
    jz a_bad
    test rdx, rdx
    jz a_bad
    test r8, r8
    jz a_bad
    test r9d, r9d
    jz a_ok
    xor eax, eax
a_loop:
    movss xmm0, DWORD PTR [rcx+rax*4]
    addss xmm0, DWORD PTR [rdx+rax*4]
    movss DWORD PTR [r8+rax*4], xmm0
    inc eax
    cmp eax, r9d
    jb a_loop
a_ok:
    xor eax, eax
    ret
a_bad:
    mov eax, -1
    ret
asm_pyre_add_fp32 ENDP

; ---------------------------------------------------------------- MUL ------
asm_pyre_mul_fp32 PROC
    test rcx, rcx
    jz m_bad
    test rdx, rdx
    jz m_bad
    test r8, r8
    jz m_bad
    test r9d, r9d
    jz m_ok
    xor eax, eax
m_loop:
    movss xmm0, DWORD PTR [rcx+rax*4]
    mulss xmm0, DWORD PTR [rdx+rax*4]
    movss DWORD PTR [r8+rax*4], xmm0
    inc eax
    cmp eax, r9d
    jb m_loop
m_ok:
    xor eax, eax
    ret
m_bad:
    mov eax, -1
    ret
asm_pyre_mul_fp32 ENDP

; ---------------------------------------------------------------- RMSNorm --
; FP64 accumulation of sum(x^2); out = x / sqrt(mean + eps) * weight
asm_pyre_rmsnorm PROC
    test rcx, rcx
    jz r_bad
    test rdx, rdx
    jz r_bad
    test r8, r8
    jz r_bad
    test r9d, r9d
    jz r_bad

    movss xmm2, DWORD PTR [rsp+28h]     ; eps
    cvtss2sd xmm2, xmm2

    xorpd xmm0, xmm0                    ; sum (double)
    xor eax, eax
r_sum:
    movss xmm1, DWORD PTR [rcx+rax*4]
    cvtss2sd xmm1, xmm1
    mulsd xmm1, xmm1
    addsd xmm0, xmm1
    inc eax
    cmp eax, r9d
    jb r_sum

    mov r10d, r9d
    cvtsi2sd xmm3, r10
    divsd xmm0, xmm3                    ; mean
    addsd xmm0, xmm2                    ; mean + eps
    sqrtsd xmm0, xmm0                   ; rms

    mov rax, 3FF0000000000000h          ; 1.0
    movq xmm3, rax
    divsd xmm3, xmm0                    ; inv = 1/rms

    xor eax, eax
r_apply:
    movss xmm1, DWORD PTR [rcx+rax*4]
    cvtss2sd xmm1, xmm1
    movss xmm2, DWORD PTR [rdx+rax*4]
    cvtss2sd xmm2, xmm2
    mulsd xmm1, xmm3
    mulsd xmm1, xmm2
    cvtsd2ss xmm1, xmm1
    movss DWORD PTR [r8+rax*4], xmm1
    inc eax
    cmp eax, r9d
    jb r_apply

    xor eax, eax
    ret
r_bad:
    mov eax, -1
    ret
asm_pyre_rmsnorm ENDP

; ---------------------------------------------------------------- Embedding -
; Copies dim floats from table[ids[t]*dim] to out[t*dim].
; Pure leaf: volatile registers only, 5th arg (dim) at [rsp+28h].
asm_pyre_embedding_lookup PROC
    mov r10d, DWORD PTR [rsp+28h]       ; dim
    test r9d, r9d
    jz e_ok
    test r10d, r10d
    jz e_bad
    test rcx, rcx
    jz e_bad
    test rdx, rdx
    jz e_bad
    test r8, r8
    jz e_bad

    xor r11d, r11d                      ; token index
e_token:
    mov eax, DWORD PTR [rdx]            ; token id
    imul rax, r10                       ; rax = id*dim (source element offset)
    xor r11d, r11d                      ; inner index i = 0
e_copy:
    movss xmm0, DWORD PTR [rcx+rax*4]   ; table[id*dim + i]
    movss DWORD PTR [r8+r11*4], xmm0    ; out[token*dim + i]
    inc rax
    inc r11d
    cmp r11d, r10d
    jb e_copy

    shl r10, 2
    add r8, r10                         ; advance out by dim*4
    shr r10, 2
    add rdx, 4                          ; advance ids
    dec r9d
    jnz e_token

e_ok:
    xor eax, eax
    ret
e_bad:
    mov eax, -1
    ret
asm_pyre_embedding_lookup ENDP

END