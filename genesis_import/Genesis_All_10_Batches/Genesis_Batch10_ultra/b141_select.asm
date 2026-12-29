OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B141_select
Genesis_B141_select PROC
test rdx,rdx
jz empty
xor eax,eax
mov r8,[rcx]
mov r9,1
scan:
cmp r9,rdx
jae done
mov r10,[rcx+r9*8]
cmp r10,r8
jbe skip
mov r8,r10
mov rax,r9
skip:
inc r9
jmp scan
empty:
mov rax,-1
done:
ret
Genesis_B141_select ENDP
END
