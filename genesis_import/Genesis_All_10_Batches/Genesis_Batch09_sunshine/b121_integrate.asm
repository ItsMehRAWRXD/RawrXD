; Position integration: RCX=position float[3], RDX=velocity float[3], XMM2=dt.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B121_integrate
Genesis_B121_integrate PROC
xor eax,eax
L1: movss xmm0,DWORD PTR [rdx+rax*4]
mulss xmm0,xmm2
addss xmm0,DWORD PTR [rcx+rax*4]
movss DWORD PTR [rcx+rax*4],xmm0
inc eax
cmp eax,3
jb L1
ret
Genesis_B121_integrate ENDP
END
