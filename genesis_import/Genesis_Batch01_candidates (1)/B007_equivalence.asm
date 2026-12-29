option casemap:none

.code
PUBLIC GB_EqualBytes
GB_EqualBytes PROC
    xor eax,eax
    test r8,r8
    jz equal
compareloop:
    mov r9b,[rcx]
    cmp r9b,[rdx]
    jne done
    inc rcx
    inc rdx
    dec r8
    jnz compareloop
equal:
    mov eax,1
done:
    ret
GB_EqualBytes ENDP

END
