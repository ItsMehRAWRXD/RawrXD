; RCX bytes, RDX count -> RAX sum (count <= UINT64_MAX/255)
.code
PUBLIC B109_SumPixels
B109_SumPixels PROC
xor eax,eax
xor r8d,r8d
L1:
cmp r8,rdx
jae L2
movzx r9d,byte ptr [rcx+r8]
add rax,r9
inc r8
jmp L1
L2:
ret
B109_SumPixels ENDP
END
