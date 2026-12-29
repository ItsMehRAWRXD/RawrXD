OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B058_shard_lookup
Genesis_B058_shard_lookup PROC
    xor eax,eax
again:
    cmp rax,rdx
    jae bad
    mov r9,[rcx+rax*8]
    cmp r8,r9
    jb found
    sub r8,r9
    inc rax
    jmp again
found:
    mov rdx,r8
    jmp done
bad:
    mov rax,-1
done:
    ret
Genesis_B058_shard_lookup ENDP
END
