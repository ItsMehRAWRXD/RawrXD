; RCX and RDX byte buffers, R8 count -> RAX sum absolute differences (count <= UINT64_MAX/255)
.code
PUBLIC B112_SAD
B112_SAD PROC
xor eax,eax
L1:
test r8,r8
jz L2
movzx r9d,byte ptr [rcx]
movzx r10d,byte ptr [rdx]
sub r9d,r10d
mov r11d,r9d
neg r11d
test r9d,r9d
cmovs r9d,r11d
add rax,r9
inc rcx
inc rdx
dec r8
jmp L1
L2:
ret
B112_SAD ENDP
END
