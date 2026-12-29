OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA036_identifier_length
; RCX ASCII buffer, RDX length; RAX leading identifier length (letters underscore, then digits allowed)
Genesis_GA036_identifier_length PROC
xor eax,eax
scan: cmp rax,rdx
jae done
mov r8b,[rcx+rax]
cmp r8b,95
je accept_char
mov r9b,r8b
or r9b,32
cmp r9b,97
jb digit
cmp r9b,122
jbe accept_char
digit: test rax,rax
jz done
cmp r8b,48
jb done
cmp r8b,57
ja done
accept_char: inc rax
jmp scan
done:
ret
Genesis_GA036_identifier_length ENDP
END
