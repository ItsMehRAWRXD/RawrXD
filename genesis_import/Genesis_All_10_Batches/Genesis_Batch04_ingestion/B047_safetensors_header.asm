OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B047_safetensors_header
Genesis_B047_safetensors_header PROC
    xor eax,eax
    cmp rdx,8
    jb done
    sub rdx,8
    mov r8,[rcx]
    cmp r8,2
    jb done
    cmp r8,rdx
    ja done
    cmp byte ptr [rcx+8],7Bh
    jne done
    mov rax,r8
done:
    ret
Genesis_B047_safetensors_header ENDP
END
