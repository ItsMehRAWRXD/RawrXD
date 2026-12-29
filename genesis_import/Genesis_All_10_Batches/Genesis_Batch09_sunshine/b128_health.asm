; Damage: ECX=health, EDX=damage unsigned; EAX=remaining.
OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B128_health
Genesis_B128_health PROC
xor eax,eax
sub ecx,edx
cmovae eax,ecx
ret
Genesis_B128_health ENDP
END
