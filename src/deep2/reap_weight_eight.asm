; Windows x64 ABI, baseline SSE2, no imports or persistent storage.
; float ReapWeightEight(const uint8_t* packed, const float* activation,
;                       float scale, float minimum, unsigned highNibble,
;                       float initial);
; Eight consecutive bytes from a Q4_K 32-element nibble plane.
OPTION CASEMAP:NONE
.code
PUBLIC ReapWeightEight
ReapWeightEight PROC
    mov r9d, DWORD PTR [rsp+40]
    movss xmm0, DWORD PTR [rsp+48]
    xor r10d, r10d
eight_loop:
    movzx eax, BYTE PTR [rcx+r10]
    test r9d, r9d
    jz low_nibble
    shr eax, 4
low_nibble:
    and eax, 15
    cvtsi2ss xmm1, eax
    mulss xmm1, xmm2
    subss xmm1, xmm3
    mulss xmm1, DWORD PTR [rdx+r10*4]
    addss xmm0, xmm1
    inc r10d
    cmp r10d, 8
    jb eight_loop
    ret
ReapWeightEight ENDP
; uint32_t ReapWeightScaleMin(const uint8_t* scales, unsigned group)
; Result: scale in low byte, minimum in next byte; invalid group = -1.
PUBLIC ReapWeightScaleMin
ReapWeightScaleMin PROC
    cmp edx, 8
    jae invalid_group
    cmp edx, 4
    jae upper_group
    movzx eax, BYTE PTR [rcx+rdx]
    and eax, 63
    movzx r8d, BYTE PTR [rcx+rdx+4]
    and r8d, 63
    shl r8d, 8
    or eax, r8d
    ret
upper_group:
    movzx eax, BYTE PTR [rcx+rdx+4]
    mov r8d, eax
    and eax, 15
    shr r8d, 4
    movzx r9d, BYTE PTR [rcx+rdx-4]
    shr r9d, 6
    shl r9d, 4
    or eax, r9d
    movzx r9d, BYTE PTR [rcx+rdx]
    shr r9d, 6
    shl r9d, 4
    or r8d, r9d
    shl r8d, 8
    or eax, r8d
    ret
invalid_group:
    mov eax, -1
    ret
ReapWeightScaleMin ENDP
; float ReapWeightBlock(const uint8_t* scales, const uint8_t* packed,
;                       const float* activation, const float* factors);
; factors = {decoded block d, decoded block dmin, initial accumulator}.
PUBLIC ReapWeightBlock
ReapWeightBlock PROC FRAME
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
    sub rsp, 64
    .allocstack 64
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12, r9
    xor r13d, r13d
    movss xmm0, DWORD PTR [r12+8]
    movss DWORD PTR [rsp+48], xmm0
block_group:
    mov rcx, rbx
    mov edx, r13d
    call ReapWeightScaleMin
    mov edx, eax
    and eax, 255
    shr edx, 8
    cvtsi2ss xmm0, eax
    mulss xmm0, DWORD PTR [r12]
    movss DWORD PTR [rsp+52], xmm0
    cvtsi2ss xmm0, edx
    mulss xmm0, DWORD PTR [r12+4]
    movss DWORD PTR [rsp+56], xmm0
    mov r14d, r13d
    shr r14d, 1
    shl r14d, 5
    xor r15d, r15d
block_eight:
    lea rcx, [rsi+r14]
    add rcx, r15
    mov eax, r13d
    shl eax, 5
    add eax, r15d
    lea rdx, [rdi+rax*4]
    movss xmm2, DWORD PTR [rsp+52]
    movss xmm3, DWORD PTR [rsp+56]
    mov eax, r13d
    and eax, 1
    mov DWORD PTR [rsp+32], eax
    mov eax, DWORD PTR [rsp+48]
    mov DWORD PTR [rsp+40], eax
    call ReapWeightEight
    movss DWORD PTR [rsp+48], xmm0
    add r15d, 8
    cmp r15d, 32
    jb block_eight
    inc r13d
    cmp r13d, 8
    jb block_group
    movss xmm0, DWORD PTR [rsp+48]
    add rsp, 64
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ReapWeightBlock ENDP
; Half to float, including subnormals and special values, SSE2 only.
PUBLIC ReapWeightHalf
ReapWeightHalf PROC
    mov eax, ecx
    and eax, 8000h
    shl eax, 16
    mov edx, ecx
    and edx, 7c00h
    mov r8d, ecx
    and r8d, 3ffh
    test edx, edx
    jz half_small
    cmp edx, 7c00h
    je half_special
    shl edx, 13
    add edx, 38000000h
    jmp half_join
half_special:
    mov edx, 7f800000h
    jmp half_join
half_small:
    test r8d, r8d
    jz half_join
    mov edx, 38800000h
half_normalize:
    sub edx, 800000h
    shl r8d, 1
    test r8d, 400h
    jz half_normalize
    and r8d, 3ffh
half_join:
    shl r8d, 13
    or eax, edx
    or eax, r8d
    movd xmm0, eax
    ret
ReapWeightHalf ENDP
; float ReapWeightRow(packed, activation, blockCount)
PUBLIC ReapWeightRow
ReapWeightRow PROC FRAME
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp, 48
    .allocstack 48
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    mov edi, r8d
    mov DWORD PTR [rsp+40], 0
    test edi, edi
    jz row_done
row_block:
    movzx ecx, WORD PTR [rbx]
    call ReapWeightHalf
    movss DWORD PTR [rsp+32], xmm0
    movzx ecx, WORD PTR [rbx+2]
    call ReapWeightHalf
    movss DWORD PTR [rsp+36], xmm0
    lea rcx, [rbx+4]
    lea rdx, [rbx+16]
    mov r8, rsi
    lea r9, [rsp+32]
    call ReapWeightBlock
    movss DWORD PTR [rsp+40], xmm0
    add rbx, 144
    add rsi, 1024
    dec edi
    jnz row_block
row_done:
    movss xmm0, DWORD PTR [rsp+40]
    add rsp, 48
    pop rdi
    pop rsi
    pop rbx
    ret
ReapWeightRow ENDP
; void ReapWeightProjection(packed, activation, output, blocksPerRow, rows)
PUBLIC ReapWeightProjection
ReapWeightProjection PROC FRAME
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
    sub rsp, 32
    .allocstack 32
    .endprolog
    mov rbx, rcx
    mov rsi, rdx
    mov rdi, r8
    mov r12d, r9d
    mov r13d, DWORD PTR [rsp+112]
    test r13d, r13d
    jz projection_done
projection_row:
    mov rcx, rbx
    mov rdx, rsi
    mov r8d, r12d
    call ReapWeightRow
    movss DWORD PTR [rdi], xmm0
    imul rax, r12, 144
    add rbx, rax
    add rdi, 4
    dec r13d
    jnz projection_row
projection_done:
    add rsp, 32
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
ReapWeightProjection ENDP
END
