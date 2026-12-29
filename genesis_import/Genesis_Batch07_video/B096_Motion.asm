OPTION CASEMAP:NONE
.code
PUBLIC G7_Motion
G7_Motion PROC
mulss xmm1,xmm2
addss xmm0,xmm1
ret
G7_Motion ENDP
END
