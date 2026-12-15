OPTION CASEMAP:NONE

; Expand binary16 bits in EAX into binary32 bits in EAX.
; Clobbers R10D/R11D only. No F16C dependency.
HALF_BITS MACRO
    LOCAL normal_half, special_half, sub_loop, half_done, half_zero
    mov r10d,eax
    and r10d,8000h
    shl r10d,16
    mov r11d,eax
    shr r11d,10
    and r11d,31
    and eax,03ffh
    cmp r11d,31
    je special_half
    test r11d,r11d
    jnz normal_half
    test eax,eax
    jz half_zero
    mov r11d,113
sub_loop:
    test eax,0400h
    jnz half_done
    shl eax,1
    dec r11d
    jmp sub_loop
normal_half:
    add r11d,112
    jmp half_done
special_half:
    mov r11d,255
half_done:
    and eax,03ffh
    shl eax,13
    shl r11d,23
    or eax,r11d
half_zero:
    or eax,r10d
ENDM

.CODE
; Private convention: RCX block, EDX group 0..7.
; Returns RAX packed pair pointer, XMM2 effective scale, XMM3 minimum.
; Preserves EDX; uses only volatile registers, no allocation.
weight_group_factors PROC
    cmp edx,4
    jae factors_upper
    movzx r8d,BYTE PTR [rcx+rdx+4]
    and r8d,63
    movzx r9d,BYTE PTR [rcx+rdx+8]
    and r9d,63
    jmp factors_convert
factors_upper:
    movzx r8d,BYTE PTR [rcx+rdx+8]
    mov r9d,r8d
    and r8d,15
    shr r9d,4
    movzx eax,BYTE PTR [rcx+rdx]
    shr eax,6
    shl eax,4
    or r8d,eax
    movzx eax,BYTE PTR [rcx+rdx+4]
    shr eax,6
    shl eax,4
    or r9d,eax
factors_convert:
    movzx eax,WORD PTR [rcx]
    HALF_BITS
    movd xmm2,eax
    cvtsi2ss xmm0,r8d
    mulss xmm2,xmm0
    movzx eax,WORD PTR [rcx+2]
    HALF_BITS
    movd xmm3,eax
    cvtsi2ss xmm0,r9d
    mulss xmm3,xmm0
    mov eax,edx
    shr eax,1
    shl eax,5
    lea rax,[rcx+rax+16]
    ret
weight_group_factors ENDP

; RCX = 144-byte Q4_K block, RDX = 256 FP32 output.
; Caller owns nonoverlapping buffers. Returns 1 or 0 (null).
reap_weight_q4k_block_scalar PROC FRAME PUBLIC
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp,32
    .allocstack 32
    .endprolog
    test rcx,rcx
    jz block_fail
    test rdx,rdx
    jz block_fail
    mov rsi,rcx
    mov rdi,rdx
    xor ebx,ebx
block_group:
    mov rcx,rsi
    mov edx,ebx
    call weight_group_factors
    mov r8,rax
    xor r9d,r9d
block_lane:
    movzx eax,BYTE PTR [r8+r9]
    test ebx,1
    jz block_low
    shr eax,4
block_low:
    and eax,15
    cvtsi2ss xmm0,eax
    mulss xmm0,xmm2
    subss xmm0,xmm3
    movss DWORD PTR [rdi+r9*4],xmm0
    inc r9d
    cmp r9d,32
    jb block_lane
    add rdi,128
    inc ebx
    cmp ebx,8
    jb block_group
    mov eax,1
    jmp block_exit
block_fail:
    xor eax,eax
block_exit:
    add rsp,32
    pop rdi
    pop rsi
    pop rbx
    ret
reap_weight_q4k_block_scalar ENDP
; RCX block, RDX 256 FP32 activations, R8 single FP32 result.
; Fixed ascending accumulation order, no materialized weight buffer.
reap_weight_q4k_dot_scalar PROC FRAME PUBLIC
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp,40
    .allocstack 40
    .endprolog
    test rcx,rcx
    jz dot_fail
    test rdx,rdx
    jz dot_fail
    test r8,r8
    jz dot_fail
    mov rsi,rcx
    mov rdi,rdx
    mov r12,r8
    xor ebx,ebx
    xorps xmm4,xmm4
dot_group:
    mov rcx,rsi
    mov edx,ebx
    call weight_group_factors
    mov r8,rax
    xor r9d,r9d
dot_lane:
    movzx eax,BYTE PTR [r8+r9]
    test ebx,1
    jz dot_low
    shr eax,4
dot_low:
    and eax,15
    cvtsi2ss xmm0,eax
    mulss xmm0,xmm2
    subss xmm0,xmm3
    mulss xmm0,DWORD PTR [rdi+r9*4]
    addss xmm4,xmm0
    inc r9d
    cmp r9d,32
    jb dot_lane
    add rdi,128
    inc ebx
    cmp ebx,8
    jb dot_group
    movss DWORD PTR [r12],xmm4
    mov eax,1
    jmp dot_exit
dot_fail:
    xor eax,eax
dot_exit:
    add rsp,40
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
reap_weight_q4k_dot_scalar ENDP
; RCX packed matrix, RDX activation vector, R8D rows,
; R9D blocks per row, [RSP+40] output FP32 rows.
; Contiguous row-major Q4_K blocks. Caller provides complete disjoint
; buffers (rows*blocks*144, blocks*1024, rows*4 bytes).
; Returns 0 on invalid geometry or null, 1 on completion.
reap_weight_q4k_gemv_scalar PROC FRAME PUBLIC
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
    sub rsp,48
    .allocstack 48
    .endprolog
    test rcx,rcx
    jz gemv_fail
    test rdx,rdx
    jz gemv_fail
    test r8d,r8d
    jz gemv_fail
    test r9d,r9d
    jz gemv_fail
    mov rdi,QWORD PTR [rsp+144]
    test rdi,rdi
    jz gemv_fail
    mov rsi,rcx
    mov r12,rdx
    mov r13d,r8d
    mov r14d,r9d
    mov eax,r13d
    mul r14
    mov r10,0E38E38E38E38E3h
    cmp rax,r10
    ja gemv_fail
    ; check matrix end does not wrap
    imul rax,144
    add rax,rsi
    jc gemv_fail
    mov eax,r14d
    shl rax,10
    add rax,r12
    jc gemv_fail
    mov eax,r13d
    shl rax,2
    add rax,rdi
    jc gemv_fail
gemv_row:
    mov r15,r12
    mov ebx,r14d
    mov DWORD PTR [rsp+36],0
gemv_block:
    mov rcx,rsi
    mov rdx,r15
    lea r8,[rsp+32]
    call reap_weight_q4k_dot_scalar
    test eax,eax
    jz gemv_fail
    movss xmm0,DWORD PTR [rsp+36]
    addss xmm0,DWORD PTR [rsp+32]
    movss DWORD PTR [rsp+36],xmm0
    add rsi,144
    add r15,1024
    dec ebx
    jnz gemv_block
    movss xmm0,DWORD PTR [rsp+36]
    movss DWORD PTR [rdi],xmm0
    add rdi,4
    dec r13d
    jnz gemv_row
    mov eax,1
    jmp gemv_exit
gemv_fail:
    xor eax,eax
gemv_exit:
    add rsp,48
    pop r15
    pop r14
    pop r13
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
reap_weight_q4k_gemv_scalar ENDP
; Public binary16 bit expansion, including signed zero and NaN payload.
; ECX low 16 bits input, EAX raw binary32 bits output.
reap_weight_half_bits PROC PUBLIC
    movzx eax,cx
    HALF_BITS
    ret
reap_weight_half_bits ENDP

; CPUID and OS state check. No AVX instructions before successful check.
reap_weight_avx2_supported PROC FRAME PUBLIC
    push rbx
    .pushreg rbx
    .endprolog
    xor eax,eax
    cpuid
    cmp eax,7
    jb no_avx2
    mov eax,1
    cpuid
    and ecx,18000000h
    cmp ecx,18000000h
    jne no_avx2
    xor ecx,ecx
    xgetbv
    and eax,6
    cmp eax,6
    jne no_avx2
    mov eax,7
    xor ecx,ecx
    cpuid
    bt ebx,5
    jnc no_avx2
    mov eax,1
    pop rbx
    ret
no_avx2:
    xor eax,eax
    pop rbx
    ret
reap_weight_avx2_supported ENDP
; Caller must establish AVX2 support. Same output as scalar block.
reap_weight_q4k_block_avx2 PROC FRAME PUBLIC
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    sub rsp,32
    .allocstack 32
    .endprolog
    test rcx,rcx
    jz vec_block_fail
    test rdx,rdx
    jz vec_block_fail
    mov rsi,rcx
    mov rdi,rdx
    xor ebx,ebx
vec_block_group:
    mov rcx,rsi
    mov edx,ebx
    call weight_group_factors
    mov r8,rax
    vbroadcastss ymm2,xmm2
    vbroadcastss ymm3,xmm3
    mov eax,15
    vmovd xmm4,eax
    vpbroadcastd ymm4,xmm4
    xor r9d,r9d
vec_block_lane:
    vpmovzxbd ymm0,QWORD PTR [r8+r9]
    test ebx,1
    jz vec_block_low
    vpsrld ymm0,ymm0,4
vec_block_low:
    vpand ymm0,ymm0,ymm4
    vcvtdq2ps ymm0,ymm0
    vmulps ymm0,ymm0,ymm2
    vsubps ymm0,ymm0,ymm3
    vmovups YMMWORD PTR [rdi+r9*4],ymm0
    add r9d,8
    cmp r9d,32
    jb vec_block_lane
    vzeroupper
    add rdi,128
    inc ebx
    cmp ebx,8
    jb vec_block_group
    mov eax,1
    jmp vec_block_exit
vec_block_fail:
    xor eax,eax
vec_block_exit:
    add rsp,32
    pop rdi
    pop rsi
    pop rbx
    ret
reap_weight_q4k_block_avx2 ENDP

; ABI-safe automatic dispatch; restore original arguments after CPUID.
reap_weight_q4k_block_auto PROC FRAME PUBLIC
    sub rsp,56
    .allocstack 56
    .endprolog
    mov QWORD PTR [rsp+32],rcx
    mov QWORD PTR [rsp+40],rdx
    call reap_weight_avx2_supported
    mov rcx,QWORD PTR [rsp+32]
    mov rdx,QWORD PTR [rsp+40]
    test eax,eax
    jz auto_block_scalar
    add rsp,56
    jmp reap_weight_q4k_block_avx2
auto_block_scalar:
    add rsp,56
    jmp reap_weight_q4k_block_scalar
reap_weight_q4k_block_auto ENDP
; RCX block, RDX activation vector, R8 output. AVX2 required.
; Vectorize weights/products but accumulate lanes in original scalar order.
reap_weight_q4k_dot_avx2 PROC FRAME PUBLIC
    push rbx
    .pushreg rbx
    push rsi
    .pushreg rsi
    push rdi
    .pushreg rdi
    push r12
    .pushreg r12
    sub rsp,40
    .allocstack 40
    .endprolog
    test rcx,rcx
    jz vec_dot_fail
    test rdx,rdx
    jz vec_dot_fail
    test r8,r8
    jz vec_dot_fail
    mov rsi,rcx
    mov rdi,rdx
    mov r12,r8
    xor ebx,ebx
    xorps xmm5,xmm5
vec_dot_group:
    mov rcx,rsi
    mov edx,ebx
    call weight_group_factors
    mov r8,rax
    vbroadcastss ymm2,xmm2
    vbroadcastss ymm3,xmm3
    mov eax,15
    vmovd xmm4,eax
    vpbroadcastd ymm4,xmm4
    xor r9d,r9d
vec_dot_lane:
    vpmovzxbd ymm0,QWORD PTR [r8+r9]
    test ebx,1
    jz vec_dot_low
    vpsrld ymm0,ymm0,4
vec_dot_low:
    vpand ymm0,ymm0,ymm4
    vcvtdq2ps ymm0,ymm0
    vmulps ymm0,ymm0,ymm2
    vsubps ymm0,ymm0,ymm3
    vmulps ymm0,ymm0,YMMWORD PTR [rdi+r9*4]
    vextractf128 xmm1,ymm0,1
    vaddss xmm5,xmm5,xmm0
    vshufps xmm0,xmm0,xmm0,39h
    vaddss xmm5,xmm5,xmm0
    vshufps xmm0,xmm0,xmm0,39h
    vaddss xmm5,xmm5,xmm0
    vshufps xmm0,xmm0,xmm0,39h
    vaddss xmm5,xmm5,xmm0
    vaddss xmm5,xmm5,xmm1
    vshufps xmm1,xmm1,xmm1,39h
    vaddss xmm5,xmm5,xmm1
    vshufps xmm1,xmm1,xmm1,39h
    vaddss xmm5,xmm5,xmm1
    vshufps xmm1,xmm1,xmm1,39h
    vaddss xmm5,xmm5,xmm1
    add r9d,8
    cmp r9d,32
    jb vec_dot_lane
    vzeroupper
    add rdi,128
    inc ebx
    cmp ebx,8
    jb vec_dot_group
    movss DWORD PTR [r12],xmm5
    mov eax,1
    jmp vec_dot_exit
vec_dot_fail:
    xor eax,eax
vec_dot_exit:
    add rsp,40
    pop r12
    pop rdi
    pop rsi
    pop rbx
    ret
reap_weight_q4k_dot_avx2 ENDP
; RCX block, RDX activations, R8 output.
reap_weight_q4k_dot_auto PROC FRAME PUBLIC
    sub rsp,56
    .allocstack 56
    .endprolog
    mov QWORD PTR [rsp+32],rcx
    mov QWORD PTR [rsp+40],rdx
    mov QWORD PTR [rsp+48],r8
    call reap_weight_avx2_supported
    mov rcx,QWORD PTR [rsp+32]
    mov rdx,QWORD PTR [rsp+40]
    mov r8,QWORD PTR [rsp+48]
    test eax,eax
    jz auto_dot_scalar
    add rsp,56
    jmp reap_weight_q4k_dot_avx2
auto_dot_scalar:
    add rsp,56
    jmp reap_weight_q4k_dot_scalar
reap_weight_q4k_dot_auto ENDP
END
