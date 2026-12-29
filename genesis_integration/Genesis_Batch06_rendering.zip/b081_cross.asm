OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Cross3
Genesis_B6_Cross3 PROC
 movss xmm0,DWORD PTR [rcx+4]
 mulss xmm0,DWORD PTR [rdx+8]
 movss xmm1,DWORD PTR [rcx+8]
 mulss xmm1,DWORD PTR [rdx+4]
 subss xmm0,xmm1
 movss DWORD PTR [r8],xmm0
 movss xmm0,DWORD PTR [rcx+8]
 mulss xmm0,DWORD PTR [rdx]
 movss xmm1,DWORD PTR [rcx]
 mulss xmm1,DWORD PTR [rdx+8]
 subss xmm0,xmm1
 movss DWORD PTR [r8+4],xmm0
 movss xmm0,DWORD PTR [rcx]
 mulss xmm0,DWORD PTR [rdx+4]
 movss xmm1,DWORD PTR [rcx+4]
 mulss xmm1,DWORD PTR [rdx]
 subss xmm0,xmm1
 movss DWORD PTR [r8+8],xmm0
 ret
Genesis_B6_Cross3 ENDP
END
