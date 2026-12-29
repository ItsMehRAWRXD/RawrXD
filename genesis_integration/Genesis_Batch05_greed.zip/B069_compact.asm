; RCX qword IDs, RDX count, R8 byte keep mask; RAX retained count; in-place stable compaction
option casemap:none
.code
PUBLIC GreedCompact
GreedCompact PROC
 xor eax,eax
 xor r9d,r9d
loop1: cmp r9,rdx
 jae done
 cmp byte ptr [r8+r9],0
 je next1
 mov r10,[rcx+r9*8]
 mov [rcx+rax*8],r10
 inc rax
next1: inc r9
 jmp loop1
done: ret
GreedCompact ENDP
END
