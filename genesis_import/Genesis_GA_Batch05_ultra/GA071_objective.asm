OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA071_objective
Genesis_GA071_objective PROC
 xor eax,eax
 test r8,r8
 jz done
 cmp rcx,rdx
 setb al
 done: ret
Genesis_GA071_objective ENDP
END
