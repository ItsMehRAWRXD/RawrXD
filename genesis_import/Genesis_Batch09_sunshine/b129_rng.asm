; Xorshift64: RCX=nonzero state; RAX=new state.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B129_rng
Genesis_B129_rng PROC
mov rax,rcx
shl rcx,13
xor rax,rcx
mov rcx,rax
shr rcx,7
xor rax,rcx
mov rcx,rax
shl rcx,17
xor rax,rcx
ret
Genesis_B129_rng ENDP
END
