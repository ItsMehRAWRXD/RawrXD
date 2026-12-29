OPTION CASEMAP:NONE
.code
PUBLIC Genesis_GA072_permissions
Genesis_GA072_permissions PROC
 xor eax,eax
 test rdx,r8
 jnz done
 and rcx,rdx
 cmp rcx,rdx
 sete al
 done: ret
Genesis_GA072_permissions ENDP
END
