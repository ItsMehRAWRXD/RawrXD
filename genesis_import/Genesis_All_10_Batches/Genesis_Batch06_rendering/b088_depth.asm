OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_DepthTest
Genesis_B6_DepthTest PROC
 ucomiss xmm1,DWORD PTR [rcx]
 jp bad
 jae bad
 movss DWORD PTR [rcx],xmm1
 mov eax,1
 ret
 bad: xor eax,eax
 ret
Genesis_B6_DepthTest ENDP
END
