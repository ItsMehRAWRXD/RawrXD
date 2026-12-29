OPTION CASEMAP:NONE
.code
PUBLIC G7_Acceleration
G7_Acceleration PROC
mulss xmm1,xmm2
addss xmm0,xmm1
ret
G7_Acceleration ENDP
END
