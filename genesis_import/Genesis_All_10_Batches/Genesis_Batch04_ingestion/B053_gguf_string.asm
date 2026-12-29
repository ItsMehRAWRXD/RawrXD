OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B053_gguf_string
Genesis_B053_gguf_string PROC
    xor eax,eax
    cmp rdx,8
    jb done
    sub rdx,8
    mov r8,[rcx]
    cmp r8,rdx
    ja done
    lea rax,[r8+8]
done:
    ret
Genesis_B053_gguf_string ENDP
END
