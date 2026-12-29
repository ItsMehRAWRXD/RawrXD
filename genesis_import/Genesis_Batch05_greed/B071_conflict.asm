; RCX triples (3 qwords each), RDX count, R8 pointer to candidate triple; RAX first same subject/relation but different object or -1
option casemap:none
.code
PUBLIC GreedConflict
GreedConflict PROC
 xor eax,eax
loop1: cmp rax,rdx
 jae missing
 mov r9,[r8]
 cmp [rcx],r9
 jne next1
 mov r9,[r8+8]
 cmp [rcx+8],r9
 jne next1
 mov r9,[r8+16]
 cmp [rcx+16],r9
 jne done
next1: add rcx,24
 inc rax
 jmp loop1
missing: mov rax,-1
done: ret
GreedConflict ENDP
END
