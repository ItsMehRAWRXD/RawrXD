option casemap:none

.code
PUBLIC GB_Validate
GB_Validate PROC
    cmp rdx,448
    jb bad
    cmp dword ptr [rcx],464D4152h
    jne bad
    cmp dword ptr [rcx+4],00070004h
    jne bad
    cmp [rcx+20h],rdx
    jne bad
    cmp dword ptr [rcx+30h],448
    jne bad
    lea r8,[rcx+64]
    mov r9d,1
    mov r10d,448
loop1:
    cmp [r8],r9d
    jne bad
    mov rax,[r8+8]
    test al,63
    jnz bad
    cmp rax,r10
    jb bad
    add rax,[r8+16]
    jc bad
    cmp rax,rdx
    ja bad
    mov r10,rax
    add r8,48
    inc r9d
    cmp r9d,8
    jb loop1
    xor eax,eax
    ret
bad:
    mov eax,8
    ret
GB_Validate ENDP

END
