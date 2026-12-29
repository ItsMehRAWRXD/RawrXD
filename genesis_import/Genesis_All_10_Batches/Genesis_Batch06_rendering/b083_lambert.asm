OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B6_Lambert
Genesis_B6_Lambert PROC
 xorps xmm1,xmm1
 maxss xmm0,xmm1
 mov eax,3f800000h
 movd xmm1,eax
 minss xmm0,xmm1
 ret
Genesis_B6_Lambert ENDP
END
