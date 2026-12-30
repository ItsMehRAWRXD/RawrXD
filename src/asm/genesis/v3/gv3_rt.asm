option casemap:none
; Memory primitives the C compiler may call in freestanding code.
PUBLIC memcpy, memset
.code
memcpy PROC
    push rdi
    push rsi
    mov rax, rcx
    mov rdi, rcx
    mov rsi, rdx
    mov rcx, r8
    rep movsb
    pop rsi
    pop rdi
    ret
memcpy ENDP
memset PROC
    push rdi
    mov r9, rcx
    mov rdi, rcx
    mov eax, edx
    mov rcx, r8
    rep stosb
    mov rax, r9
    pop rdi
    ret
memset ENDP
END
