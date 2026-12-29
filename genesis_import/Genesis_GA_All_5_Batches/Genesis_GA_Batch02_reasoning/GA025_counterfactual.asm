OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA025_counterfactual
Genesis_GA025_counterfactual PROC
mov eax,edx
not eax
and eax,ecx
and r8d,edx
or eax,r8d
ret
Genesis_GA025_counterfactual ENDP
END
