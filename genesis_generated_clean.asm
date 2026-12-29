option casemap:none

.code
PUBLIC genesis_generated

genesis_generated PROC FRAME
    sub rsp, 38h
    .allocstack 38h
    .endprolog
    xor r9d, r9d
    mov rax, rcx
    mov [rsp+r9*8], rax
    inc r9d
    mov rax, rdx
    mov [rsp+r9*8], rax
    inc r9d
    dec r9d
    mov r10, [rsp+r9*8]
    dec r9d
    mov rax, [rsp+r9*8]
    cmp rax, r10
    cmova rax, r10
    mov [rsp+r9*8], rax
    inc r9d
    mov rax, [rsp]
    add rsp, 38h
    ret
genesis_generated ENDP

END
