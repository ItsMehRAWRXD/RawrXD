; RCX byte buffer, RDX count, R8B threshold -> in-place binary mask; RAX count
.code
PUBLIC B107_Threshold
B107_Threshold PROC
xor eax,eax
L1:
cmp rax,rdx
jae L2
cmp byte ptr [rcx+rax],r8b
setae r9b
neg r9b
mov [rcx+rax],r9b
inc rax
jmp L1
L2:
ret
B107_Threshold ENDP
END
