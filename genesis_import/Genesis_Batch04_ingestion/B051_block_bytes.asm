OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B051_block_bytes
Genesis_B051_block_bytes PROC
    mov r9,rdx
    test r9,r9
    jz bad
    mov rax,rcx
    xor edx,edx
    div r9
    test rdx,rdx
    jnz bad
    mul r8
    test rdx,rdx
    jz done
bad:
    xor eax,eax
done:
    ret
Genesis_B051_block_bytes ENDP
END
