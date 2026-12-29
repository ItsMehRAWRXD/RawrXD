; RCX mask bytes, RDX count -> RAX nonzero count
.code
PUBLIC B113_MaskCount
B113_MaskCount PROC
xor eax,eax
L1:
test rdx,rdx
jz L2
cmp byte ptr [rcx],0
setne r8b
movzx r8d,r8b
add rax,r8
inc rcx
dec rdx
jmp L1
L2:
ret
B113_MaskCount ENDP
END
