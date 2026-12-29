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
    test rcx, rcx
    jz invalid
    test rdx, rdx
    jz invalid
    test r8, r8
    jz invalid
    test r9d, r9d
    jz invalid
    mov r12d, DWORD PTR [rsp+96]
    mov r13d, DWORD PTR [rsp+104]
    test r12d, r12d
    jz invalid
    test r13d, r13d
    jz invalid
    mov r14d, r9d
    mov r15, rcx
    mov rbx, rdx
    mov rsi, r8
    lea rdi, [r12*4]
row_loop:
    xor r10d, r10d
column_loop:
    mov eax, r12d
    sub eax, r10d
    cmp eax, 8
    jb scalar_column
    vxorps ymm0, ymm0, ymm0
    xor r11d, r11d
    lea rdx, [rbx+r10*4]
vector_k_loop:
    vbroadcastss ymm1, DWORD PTR [r15+r11*4]
    vmovups ymm2, YMMWORD PTR [rdx]
    vmulps ymm2, ymm2, ymm1
    vaddps ymm0, ymm0, ymm2
    add rdx, rdi
    inc r11d
    cmp r11d, r13d
    jb vector_k_loop
    vmovups YMMWORD PTR [rsi+r10*4], ymm0
    add r10d, 8
    cmp r10d, r12d
    jb column_loop
    jmp next_row
scalar_column:
    vxorps xmm0, xmm0, xmm0
    xor r11d, r11d
    lea rdx, [rbx+r10*4]
scalar_k_loop:
    vmovss xmm1, DWORD PTR [r15+r11*4]
    vmulss xmm1, xmm1, DWORD PTR [rdx]
    vaddss xmm0, xmm0, xmm1
    add rdx, rdi
    inc r11d
    cmp r11d, r13d
    jb scalar_k_loop
    vmovss DWORD PTR [rsi+r10*4], xmm0
    inc r10d
    cmp r10d, r12d
    jb column_loop
next_row:
    lea r15, [r15+r13*4]
    add rsi, rdi
    dec r14d
    jnz row_loop
    vzeroupper
    xor eax, eax
    jmp finish
invalid:
    mov eax, -1
finish:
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
