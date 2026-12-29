OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B059_token_match
Genesis_B059_token_match PROC
    xor eax,eax
    xor r9d,r9d
again:
    cmp r9,r8
    jae equalbytes
    mov r10b,[rcx+r9]
    cmp r10b,[rdx+r9]
    jne done
    inc r9
    jmp again
equalbytes:
    inc eax
done:
    ret
Genesis_B059_token_match ENDP
END
