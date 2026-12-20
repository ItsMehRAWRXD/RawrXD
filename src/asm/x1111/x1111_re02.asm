OPTION CASEMAP:NONE
.code

; RCX=source, RDX=destination, R8=capacity. Returns X1111_*.
X1111_Q4K_Split PROC
    test rcx,rcx
    jz short q4_bad_null
    test rdx,rdx
    jz short q4_bad_null
    cmp r8,144
    jb short q4_bad_cap
    mov rax,rdx
    mov r9d,18
q4_loop:
    mov r10, qword ptr [rcx]
    mov qword ptr [rdx],r10
    add rcx,8
    add rdx,8
    dec r9d
    jnz q4_loop
    xor eax,eax
    ret
q4_bad_null: mov eax,1
    ret
q4_bad_cap: mov eax,2
    ret
X1111_Q4K_Split ENDP

X1111_Q4K_Join PROC
    jmp X1111_Q4K_Split
X1111_Q4K_Join ENDP

X1111_Q6K_Split PROC
    test rcx,rcx
    jz short q6_bad_null
    test rdx,rdx
    jz short q6_bad_null
    cmp r8,210
    jb short q6_bad_cap
    mov r9d,26
q6_loop:
    mov r10, qword ptr [rcx]
    mov qword ptr [rdx],r10
    add rcx,8
    add rdx,8
    dec r9d
    jnz q6_loop
    mov r10d,dword ptr [rcx]
    mov dword ptr [rdx],r10d
    xor eax,eax
    ret
q6_bad_null: mov eax,1
    ret
q6_bad_cap: mov eax,2
    ret
X1111_Q6K_Split ENDP

X1111_Q6K_Join PROC
    jmp X1111_Q6K_Split
X1111_Q6K_Join ENDP

; RCX=bits, RDX=sign*, R8=exponent*, R9=fraction*.
X1111_F32_Split PROC
    test rdx,rdx
    jz short f32_bad
    test r8,r8
    jz short f32_bad
    test r9,r9
    jz short f32_bad
    mov eax,ecx
    mov r10d,eax
    shr r10d,31
    mov dword ptr [rdx],r10d
    mov r10d,eax
    shr r10d,23
    and r10d,0ffh
    mov dword ptr [r8],r10d
    and eax,07fffffh
    mov dword ptr [r9],eax
    xor eax,eax
    ret
f32_bad: mov eax,1
    ret
X1111_F32_Split ENDP

; RCX=sign, RDX=exponent, R8=fraction. Returns original bits in EAX.
X1111_F32_Join PROC
    and ecx,1
    shl ecx,31
    and edx,0ffh
    shl edx,23
    and r8d,07fffffh
    mov eax,ecx
    or eax,edx
    or eax,r8d
    ret
X1111_F32_Join ENDP

; RCX=source, RDX=destination, R8=block count, R9=block size.
; Bounded byte transpose: block i byte j -> destination byte j block i.
X1111_Q4K_Transpose PROC
    test rcx,rcx
    jz short tr_bad
    test rdx,rdx
    jz short tr_bad
    test r8,r8
    jz short tr_done
    test r9,r9
    jz short tr_done
    xor r10d,r10d
tr_byte:
    xor r11d,r11d
tr_block:
    mov rax,r11
    imul rax,r9
    add rax,rcx
    add rax,r10
    movzx eax,byte ptr [rax]
    mov r12,r10
    imul r12,r8
    add r12,r11
    add r12,rdx
    mov byte ptr [r12],al
    inc r11
    cmp r11,r8
    jb short tr_block
    inc r10
    cmp r10,r9
    jb short tr_byte
tr_done:
    xor eax,eax
    ret
tr_bad: mov eax,1
    ret
X1111_Q4K_Transpose ENDP
X1111_Q4K_Untranspose PROC
    jmp X1111_Q4K_Transpose
X1111_Q4K_Untranspose ENDP
X1111_Q6K_Transpose PROC
    jmp X1111_Q4K_Transpose
X1111_Q6K_Transpose ENDP
X1111_Q6K_Untranspose PROC
    jmp X1111_Q4K_Transpose
X1111_Q6K_Untranspose ENDP
END
