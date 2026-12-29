; RCX QWORD SAD scores, RDX count -> RAX index of minimum, -1 empty; first tie
.code
PUBLIC B117_BestTemplate
B117_BestTemplate PROC
mov rax,-1
test rdx,rdx
jz done
xor eax,eax
mov r8,[rcx]
mov r9d,1
L1:
cmp r9,rdx
jae done
mov r10,[rcx+r9*8]
cmp r10,r8
jae L2
mov r8,r10
mov rax,r9
L2:
inc r9
jmp L1
done:
ret
B117_BestTemplate ENDP
END
