; RCX bytes, RDX length; RAX FNV-1a
option casemap:none
.code
PUBLIC GreedHash
GreedHash PROC
 mov rax,0CBF29CE484222325h
 mov r8,100000001B3h
 test rdx,rdx
 jz done
loop1: movzx r9d,byte ptr [rcx]
 xor rax,r9
 imul rax,r8
 inc rcx
 dec rdx
 jnz loop1
done: ret
GreedHash ENDP
END
