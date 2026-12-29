OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B046_gguf_header
Genesis_B046_gguf_header PROC
    xor eax,eax
    cmp rdx,24
    jb done
    cmp dword ptr [rcx],46554747h
    jne done
    cmp dword ptr [rcx+4],2
    jb done
    cmp dword ptr [rcx+4],3
    ja done
    inc eax
done:
    ret
Genesis_B046_gguf_header ENDP
END
