option casemap:none

.code
PUBLIC GB_Register
GB_Register PROC
    cmp edx,16
    jae bad
    test r8,r8
    jz bad
    xor eax,eax
    lock cmpxchg [rcx+rdx*8],r8
    jne bad
    ret
bad:
    mov eax,1
    ret
GB_Register ENDP

END
