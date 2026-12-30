option casemap:none

.code
PUBLIC GB_RestoreBytes
GB_RestoreBytes PROC
    test r8,r8
    jz done
copyloop:
    mov al,[rdx]
    mov [rcx],al
    inc rcx
    inc rdx
    dec r8
    jnz copyloop
done:
    xor eax,eax
    ret
GB_RestoreBytes ENDP

END
