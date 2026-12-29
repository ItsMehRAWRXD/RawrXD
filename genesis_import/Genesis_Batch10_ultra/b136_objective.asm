OPTION CASEMAP:NONE
.code
PUBLIC Genesis_B136_objective
Genesis_B136_objective PROC
mov rax,rcx
not rax
and rax,rdx
ret
Genesis_B136_objective ENDP
END
