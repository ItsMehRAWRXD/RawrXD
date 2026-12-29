OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B137_ready
Genesis_B137_ready PROC
and rcx,rdx
xor eax,eax
cmp rcx,rdx
sete al
ret
Genesis_B137_ready ENDP
END
