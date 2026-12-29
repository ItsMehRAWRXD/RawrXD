; Squared 3D distance: RCX,RDX float[3]; XMM0=result.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B124_distance
Genesis_B124_distance PROC
xorps xmm0,xmm0
xor eax,eax
L1: movss xmm1,DWORD PTR [rcx+rax*4]
subss xmm1,DWORD PTR [rdx+rax*4]
mulss xmm1,xmm1
addss xmm0,xmm1
inc eax
cmp eax,3
jb L1
ret
Genesis_B124_distance ENDP
END
