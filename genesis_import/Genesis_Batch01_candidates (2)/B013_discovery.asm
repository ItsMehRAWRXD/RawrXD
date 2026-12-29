option casemap:none

.code
PUBLIC GB_Discover
GB_Discover PROC
    xor eax,eax
    cmp edx,16
    jae done
    mov rax,[rcx+rdx*8]
done:
    ret
GB_Discover ENDP

END
