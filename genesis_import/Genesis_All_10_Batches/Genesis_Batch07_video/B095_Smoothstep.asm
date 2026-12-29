OPTION CASEMAP:NONE
.code
PUBLIC G7_Smoothstep
G7_Smoothstep PROC
mov eax,40400000h
movd xmm1,eax
movaps xmm2,xmm0
addss xmm2,xmm0
subss xmm1,xmm2
mulss xmm0,xmm0
mulss xmm0,xmm1
ret
G7_Smoothstep ENDP
END
