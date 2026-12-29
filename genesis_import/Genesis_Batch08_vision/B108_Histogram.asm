; RCX bytes, RDX count, R8 256 zero-initialized QWORD bins; returns count
.code
PUBLIC B108_Histogram
B108_Histogram PROC
xor eax,eax
L1:
cmp rax,rdx
jae L2
movzx r9d,byte ptr [rcx+rax]
inc qword ptr [r8+r9*8]
inc rax
jmp L1
L2:
ret
B108_Histogram ENDP
END
