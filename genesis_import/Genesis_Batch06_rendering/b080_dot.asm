OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Dot3
Genesis_B6_Dot3 PROC
 movss xmm0,DWORD PTR [rcx]
 mulss xmm0,DWORD PTR [rdx]
 movss xmm1,DWORD PTR [rcx+4]
 mulss xmm1,DWORD PTR [rdx+4]
 addss xmm0,xmm1
 movss xmm1,DWORD PTR [rcx+8]
 mulss xmm1,DWORD PTR [rdx+8]
 addss xmm0,xmm1
 ret
Genesis_B6_Dot3 ENDP
END
