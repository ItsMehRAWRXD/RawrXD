OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B052_align_offset
Genesis_B052_align_offset PROC
    test rdx,rdx
    jz bad
    lea r8,[rdx-1]
    test rdx,r8
    jnz bad
    mov rax,rcx
    add rax,r8
    jc bad
    not r8
    and rax,r8
    jmp done
bad:
    mov rax,-1
done:
    ret
Genesis_B052_align_offset ENDP
END
