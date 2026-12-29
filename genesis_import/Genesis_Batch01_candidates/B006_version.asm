option casemap:none

.code
PUBLIC GB_Version
GB_Version PROC
    cmp rdx,8
    jb bad
    cmp dword ptr [rcx],464D4152h
    jne bad
    movzx eax,word ptr [rcx+4]
    cmp eax,2
    jb bad
    cmp eax,4
    ja bad
    ret
bad:
    xor eax,eax
    ret
GB_Version ENDP

END
