OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA068_algorithm
Genesis_GA068_algorithm PROC
 cmp r8d,2
 ja bad
 mov rax,rcx
 cmp r8d,2
 je xcase
 cmp r8d,1
 je maxcase
 cmp rax,rdx
 cmova rax,rdx
 jmp storeval
 maxcase: cmp rax,rdx
 cmovb rax,rdx
 jmp storeval
 xcase: xor rax,rdx
 storeval: mov [r9],rax
 mov eax,1
 ret
 bad: xor eax,eax
 ret
Genesis_GA068_algorithm ENDP
END
