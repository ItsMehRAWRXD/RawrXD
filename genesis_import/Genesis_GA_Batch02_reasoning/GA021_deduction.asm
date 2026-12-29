OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA021_deduction
Genesis_GA021_deduction PROC
mov eax,ecx
and ecx,edx
cmp ecx,edx
jne L1
or eax,r8d
L1: ret
Genesis_GA021_deduction ENDP
END
