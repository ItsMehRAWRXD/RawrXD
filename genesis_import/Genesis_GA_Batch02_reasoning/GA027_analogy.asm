OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA027_analogy
Genesis_GA027_analogy PROC
and ecx,edx
xor eax,eax
L1: test ecx,ecx
jz L2
lea edx,[rcx-1]
and ecx,edx
inc eax
jmp L1
L2: ret
Genesis_GA027_analogy ENDP
END
