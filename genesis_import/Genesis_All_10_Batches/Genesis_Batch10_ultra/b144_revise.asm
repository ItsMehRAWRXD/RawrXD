OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B144_revise
Genesis_B144_revise PROC
xor eax,eax
sub ecx,edx
cmovae eax,ecx
ret
Genesis_B144_revise ENDP
END
