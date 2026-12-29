OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA023_abduction
Genesis_GA023_abduction PROC
mov rax,-1
mov r8d,-1
xor r9d,r9d
L1: cmp r9,rdx
jae L3
mov r10d,[rcx+r9*4]
cmp r10d,r8d
ja L2
je L4
jmp L5
L4: cmp rax,-1
jne L2
L5: mov r8d,r10d
mov rax,r9
L2: inc r9
jmp L1
L3: ret
Genesis_GA023_abduction ENDP
END
