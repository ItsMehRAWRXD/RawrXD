OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA015_acceptance_mask
Genesis_GA015_acceptance_mask PROC
mov rax,rdx
not rax
and rax,rcx
ret
Genesis_GA015_acceptance_mask ENDP
END
