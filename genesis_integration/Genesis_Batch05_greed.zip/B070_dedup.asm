; RCX sorted qword IDs, RDX count; RAX unique count, in-place
option casemap:none
.code
PUBLIC GreedDedupSorted
GreedDedupSorted PROC
 xor eax,eax
 test rdx,rdx
 jz done
 mov r8,[rcx]
 mov eax,1
 mov r9,1
loop1: cmp r9,rdx
 jae done
 mov r10,[rcx+r9*8]
 cmp r10,r8
 je next1
 mov [rcx+rax*8],r10
 mov r8,r10
 inc rax
next1: inc r9
 jmp loop1
done: ret
GreedDedupSorted ENDP
END
