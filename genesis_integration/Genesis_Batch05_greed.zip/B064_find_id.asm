; RCX qword IDs, RDX count, R8 ID; RAX index or -1
option casemap:none
.code
PUBLIC GreedFindId
GreedFindId PROC
 xor eax,eax
loop1: cmp rax,rdx
 jae missing
 cmp [rcx+rax*8],r8
 je done
 inc rax
 jmp loop1
missing: mov rax,-1
done: ret
GreedFindId ENDP
END
