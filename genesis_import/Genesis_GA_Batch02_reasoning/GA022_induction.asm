OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA022_induction
Genesis_GA022_induction PROC
test edx,edx
jz L1
cmp ecx,edx
ja L1
mov r8d,edx
mov eax,ecx
imul rax,rax,10000
xor edx,edx
div r8
ret
L1: mov eax,-1
ret
Genesis_GA022_induction ENDP
END
