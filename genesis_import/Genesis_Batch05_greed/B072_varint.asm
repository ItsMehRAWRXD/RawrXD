; RCX value, RDX output, R8 capacity; RAX bytes written or zero; no partial write on insufficient capacity
option casemap:none
.code
PUBLIC GreedVarint
GreedVarint PROC
 mov r9,rcx
 mov eax,1
size1: shr r9,7
 jz sized
 inc eax
 jmp size1
sized: cmp rax,r8
 ja fail
 xor r9d,r9d
loop1: mov r10b,cl
 and r10b,7Fh
 shr rcx,7
 jz last1
 or r10b,80h
 mov [rdx+r9],r10b
 inc r9
 jmp loop1
last1: mov [rdx+r9],r10b
 ret
fail: xor eax,eax
 ret
GreedVarint ENDP
END
