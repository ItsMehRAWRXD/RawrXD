; RCX bytes, RDX count -> EAX min | max<<8; empty returns FFFFFFFFh
.code
PUBLIC B110_MinMax
B110_MinMax PROC
test rdx,rdx
jz bad
mov r8d,255
xor r9d,r9d
L1:
movzx eax,byte ptr [rcx]
cmp eax,r8d
cmovb r8d,eax
cmp eax,r9d
cmova r9d,eax
inc rcx
dec rdx
jnz L1
shl r9d,8
mov eax,r8d
or eax,r9d
ret
bad:
mov eax,-1
ret
B110_MinMax ENDP
END
