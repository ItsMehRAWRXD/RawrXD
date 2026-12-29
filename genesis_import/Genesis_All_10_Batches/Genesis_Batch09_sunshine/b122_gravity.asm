; Velocity integration: XMM0=velocity, XMM1=acceleration, XMM2=dt; returns XMM0.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B122_gravity
Genesis_B122_gravity PROC
mulss xmm1,xmm2
addss xmm0,xmm1
ret
Genesis_B122_gravity ENDP
END
