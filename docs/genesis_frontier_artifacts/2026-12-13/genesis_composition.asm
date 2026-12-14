OPTION CASEMAP:NONE
PUBLIC Genesis_ComposeRgb
.code
Genesis_ComposeRgb PROC
    test r8,r8
    jz gc_done
    mov r10d,dword ptr [rsp+40]
gc_loop:
    mov eax,r10d
    cmp byte ptr [rcx],0
    cmovne eax,r9d
    mov word ptr [rdx],ax
    shr eax,16
    mov byte ptr [rdx+2],al
    inc rcx
    add rdx,3
    dec r8
    jnz gc_loop
gc_done:
    ret
Genesis_ComposeRgb ENDP
END
