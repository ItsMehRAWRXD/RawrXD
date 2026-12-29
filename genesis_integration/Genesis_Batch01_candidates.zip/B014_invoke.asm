option casemap:none

.code
PUBLIC GB_Invoke
GB_Invoke PROC
    test rcx,rcx
    jz bad
    mov rax,rcx
    mov rcx,rdx
    mov rdx,r8
    mov r8,r9
    jmp rax
bad:
    mov eax,1
    ret
GB_Invoke ENDP

END
