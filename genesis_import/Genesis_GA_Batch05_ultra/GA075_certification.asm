OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA075_certification
Genesis_GA075_certification PROC
 mov rax,rdx
 not rax
 and rax,rcx
 ret
Genesis_GA075_certification ENDP
END
