option casemap:none

.code
PUBLIC GB_CheckModes
GB_CheckModes PROC
    test ecx,0FFFFF000h
    jnz bad
    mov eax,ecx
    and eax,208h
    cmp eax,208h
    je bad
    xor eax,eax
    ret
bad:
    mov eax,1
    ret
GB_CheckModes ENDP

END
