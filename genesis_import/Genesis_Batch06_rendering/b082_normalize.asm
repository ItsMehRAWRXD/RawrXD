OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Normalize3
Genesis_B6_Normalize3 PROC
 movss xmm0,DWORD PTR [rcx]
 movss xmm1,DWORD PTR [rcx+4]
 movss xmm2,DWORD PTR [rcx+8]
 movaps xmm3,xmm0
 mulss xmm3,xmm0
 movaps xmm4,xmm1
 mulss xmm4,xmm1
 addss xmm3,xmm4
 movaps xmm4,xmm2
 mulss xmm4,xmm2
 addss xmm3,xmm4
 movd eax,xmm3
 cmp eax,7f800000h
 jae bad
 test eax,eax
 jz bad
 sqrtss xmm3,xmm3
 divss xmm0,xmm3
 divss xmm1,xmm3
 divss xmm2,xmm3
 movss DWORD PTR [rdx],xmm0
 movss DWORD PTR [rdx+4],xmm1
 movss DWORD PTR [rdx+8],xmm2
 mov eax,1
 ret
 bad: xor eax,eax
 ret
Genesis_B6_Normalize3 ENDP
END
