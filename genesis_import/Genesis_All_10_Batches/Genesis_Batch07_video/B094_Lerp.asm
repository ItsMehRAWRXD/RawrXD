OPTION CASEMAP:NONE
.code
PUBLIC G7_Lerp
G7_Lerp PROC
subss xmm1,xmm0
mulss xmm1,xmm2
addss xmm0,xmm1
ret
G7_Lerp ENDP
END
