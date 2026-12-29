OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA030_acceptance
Genesis_GA030_acceptance PROC
mov rax,rcx
not rax
and rax,rdx
ret
Genesis_GA030_acceptance ENDP
END
